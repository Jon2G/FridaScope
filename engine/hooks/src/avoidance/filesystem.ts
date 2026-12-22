import Java from "frida-java-bridge";
import { classifyPathProbe } from "../common/probes";
import {
  emitDetection,
  emitWarning,
  enterInternalFsBypass,
  findNativeExport,
  isDisposed,
  isFridaInternalCaller,
  isInternalFsBypass,
  leaveInternalFsBypass,
  registerTeardown,
  safeReadCStringFast,
  safeStr,
} from "../common/runtime";
import {
  getCachedSelfPackageName,
  getSelfPackageNameJava,
} from "./packages";
import { isHiddenRootOrFridaPath } from "./paths";

const MAX_PATH_READ_BYTES = 512;
export const FAKE_MISSING_PATH = "/system/bin/__fs_absent__";

// Module-scoped static allocation so Frida GC never reclaims the pointer while hooks are active.
let fakeMissingPathPtr: NativePointer | null = null;

export function getFakeMissingPathPtr(): NativePointer {
  if (fakeMissingPathPtr === null) {
    fakeMissingPathPtr = Memory.allocUtf8String(FAKE_MISSING_PATH);
  }
  return fakeMissingPathPtr;
}

export function isPlausibleUserPtr(
  p: NativePointer | null | undefined
): p is NativePointer {
  return p !== null && p !== undefined && !p.isNull() && p.compare(0x1000) >= 0;
}

function resolveJavaFilePath(fileObj: any): string {
  let rawPath = "";
  try {
    const p = fileObj.getPath();
    if (typeof p === "string") rawPath = p;
  } catch {
    return "";
  }
  if (rawPath.length > 0 && rawPath.charCodeAt(0) !== 0x2f) {
    try {
      const abs = fileObj.getAbsolutePath();
      if (typeof abs === "string" && abs.length > 0) {
        return abs;
      }
    } catch {
      // Fall back to rawPath.
    }
  }
  return rawPath;
}

export function installFilesystemJavaHooks(): void {
  try {
    const File = Java.use("java.io.File");

    // 1. Unified File.exists() hook (coordinates with profiles/detections.ts skipFileExists=true)
    try {
      const existsOv = File.exists.overload();
      existsOv.implementation = function () {
        const rawPath = resolveJavaFilePath(this);

        if (rawPath.length > 0) {
          try {
            const hidden = isHiddenRootOrFridaPath(
              rawPath,
              getSelfPackageNameJava()
            );
            if (hidden !== null) {
              emitDetection(hidden.kind, "File.exists", safeStr(rawPath, 512));
              return false;
            }
          } catch {
            // Fall through safely.
          }
        }

        const result: boolean = existsOv.call(this);
        if (rawPath.length > 0) {
          try {
            const probe = classifyPathProbe(rawPath, { includeProcMaps: false });
            if (probe !== null) {
              emitDetection(probe.kind, "File.exists", safeStr(rawPath, 512));
            }
          } catch {
            // Observe-only fallback.
          }
        }
        return result;
      };
      registerTeardown(() => {
        existsOv.implementation = null;
      });
    } catch (err) {
      emitWarning(`Failed to hook File.exists: ${safeStr(err, 180)}`);
    }

    // 2. Boolean attribute probes on java.io.File
    const boolMethods = [
      "canRead",
      "canWrite",
      "canExecute",
      "isFile",
      "isDirectory",
    ] as const;
    for (const methodName of boolMethods) {
      try {
        const ov = File[methodName].overload();
        ov.implementation = function () {
          try {
            const rawPath = resolveJavaFilePath(this);
            if (rawPath.length > 0) {
              const hidden = isHiddenRootOrFridaPath(
                rawPath,
                getSelfPackageNameJava()
              );
              if (hidden !== null) {
                emitDetection(
                  hidden.kind,
                  `File.${methodName}`,
                  safeStr(rawPath, 512)
                );
                return false;
              }
            }
          } catch {
            // Never disrupt normal calls.
          }
          return ov.call(this);
        };
        registerTeardown(() => {
          ov.implementation = null;
        });
      } catch {
        // Skip unavailable overload cleanly.
      }
    }

    // 3. File.length()
    try {
      const lengthOv = File.length.overload();
      lengthOv.implementation = function () {
        try {
          const rawPath = resolveJavaFilePath(this);
          if (rawPath.length > 0) {
            const hidden = isHiddenRootOrFridaPath(
              rawPath,
              getSelfPackageNameJava()
            );
            if (hidden !== null) {
              emitDetection(hidden.kind, "File.length", safeStr(rawPath, 512));
              return 0;
            }
          }
        } catch {
          // Fall through cleanly.
        }
        return lengthOv.call(this);
      };
      registerTeardown(() => {
        lengthOv.implementation = null;
      });
    } catch {
      // Optional degradation.
    }
  } catch (err) {
    emitWarning(`Failed to install java.io.File avoidance hooks: ${safeStr(err, 180)}`);
  }
}

function hasAsciiPrefix(ptr: NativePointer, prefix: string): boolean {
  for (let i = 0; i < prefix.length; i++) {
    const b = ptr.add(i).readU8();
    if (b !== prefix.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

export function maybeHiddenPathPtr(pathPtr: NativePointer): boolean {
  if (!isPlausibleUserPtr(pathPtr)) return false;
  const b0 = pathPtr.readU8();
  if (b0 !== 0x2f) return false; // Must start with '/'
  const b1 = pathPtr.add(1).readU8();
  if (b1 === 0) return false;
  // Fast-skip /proc/*, /sys/*, and high-volume non-root system library/font/cache prefixes
  if (b1 === 0x70) {
    if (hasAsciiPrefix(pathPtr, "/proc/")) return false;
    if (hasAsciiPrefix(pathPtr, "/product/overlay/")) return false;
  }
  if (b1 === 0x73) {
    if (hasAsciiPrefix(pathPtr, "/sys/")) return false;
    if (hasAsciiPrefix(pathPtr, "/system/lib")) return false;
    if (hasAsciiPrefix(pathPtr, "/system/fonts/")) return false;
  }
  if (b1 === 0x76 && hasAsciiPrefix(pathPtr, "/vendor/lib")) return false;
  if (b1 === 0x64) {
    if (hasAsciiPrefix(pathPtr, "/data/dalvik-cache/")) return false;
    if (hasAsciiPrefix(pathPtr, "/data/resource-cache/")) return false;
  }
  return true;
}

export function installFilesystemNativeHooks(): void {
  const missingPtr = getFakeMissingPathPtr();
  const seenAddrs = new Set<string>();

  // Note: open/open64/__open_2/openat/openat64/__openat/__openat_2 are handled by a single
  // unified Interceptor.attach listener in proc_masking.ts (so Frida 17 ARM64 always invokes onLeave).
  const targets: ReadonlyArray<{ name: string; pathIdx: number }> = [
    { name: "access", pathIdx: 0 },
    { name: "faccessat", pathIdx: 1 },
    { name: "stat", pathIdx: 0 },
    { name: "stat64", pathIdx: 0 },
    { name: "lstat", pathIdx: 0 },
    { name: "lstat64", pathIdx: 0 },
    { name: "fstatat", pathIdx: 1 },
    { name: "fstatat64", pathIdx: 1 },
    { name: "newfstatat", pathIdx: 1 },
    { name: "statx", pathIdx: 1 },
    { name: "fopen", pathIdx: 0 },
    { name: "opendir", pathIdx: 0 },
  ];

  for (const target of targets) {
    const addr = findNativeExport(["libc.so"], target.name);
    if (addr === null) continue;
    const addrKey = addr.toString();
    if (seenAddrs.has(addrKey)) continue;
    seenAddrs.add(addrKey);

    const pathIdx = target.pathIdx;
    const apiName = `libc.${target.name}`;
    const callsOpenInternally =
      target.name === "fopen" || target.name === "opendir";

    const handlePath = (args: NativePointer[]): void => {
      try {
        const pathPtr = args[pathIdx];
        if (!isPlausibleUserPtr(pathPtr)) return;
        if (!maybeHiddenPathPtr(pathPtr)) return;
        const filePath = safeReadCStringFast(pathPtr, MAX_PATH_READ_BYTES);
        if (!filePath) return;

        const hidden = isHiddenRootOrFridaPath(
          filePath,
          getCachedSelfPackageName()
        );
        if (hidden !== null) {
          emitDetection(hidden.kind, apiName, filePath);
          args[pathIdx] = missingPtr;
        }
      } catch {
        // Never destabilize native filesystem calls.
      }
    };

    try {
      if (callsOpenInternally) {
        Interceptor.attach(addr, {
          onEnter(args) {
            if (isDisposed()) return;
            const tid = this.threadId;
            if (isInternalFsBypass(tid)) return;
            if (isFridaInternalCaller(this.returnAddress)) {
              enterInternalFsBypass(tid);
              this._enteredFridaBypass = true;
              return;
            }
            handlePath(args);
          },
          onLeave() {
            if (this._enteredFridaBypass === true) {
              leaveInternalFsBypass(this.threadId);
              return;
            }
          },
        });
      } else {
        Interceptor.attach(addr, {
          onEnter(args) {
            if (isDisposed()) return;
            if (isInternalFsBypass(this.threadId)) return;
            if (isFridaInternalCaller(this.returnAddress)) return;
            handlePath(args);
          },
        });
      }
    } catch (err) {
      emitWarning(`Failed to attach ${apiName} avoidance hook: ${safeStr(err, 180)}`);
    }
  }
}
