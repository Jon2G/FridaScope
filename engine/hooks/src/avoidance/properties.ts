import Java from "frida-java-bridge";
import {
  emitDetection,
  emitWarning,
  findNativeExport,
  isDisposed,
  registerTeardown,
  safeReadCStringFast,
  safeStr,
} from "../common/runtime";
import { isPlausibleUserPtr } from "./filesystem";
import {
  SANITIZED_FINGERPRINT_PROPERTIES,
  SPOOFED_SYSTEM_PROPERTIES,
  sanitizeBuildFingerprint,
} from "./paths";

const MAX_PROP_NAME_BYTES = 128;
const PROP_VALUE_MAX_BYTES = 91; // Bionic PROP_VALUE_MAX (92) minus NUL terminator
const MAX_PROP_INFO_CACHE = 64;
const MAX_CALLBACK_FN_CACHE = 32;
const MAX_SANITIZED_FP_CACHE = 16;

const SPOOFED_SETTINGS_KEYS: ReadonlySet<string> = new Set<string>([
  "adb_enabled",
  "development_settings_enabled",
  "adb_wifi_enabled",
]);

interface SpoofedNativeProp {
  key: string;
  value: string;
  valuePtr: NativePointer;
  len: number;
}

type PropInfoTarget =
  | { kind: "static"; entry: SpoofedNativeProp }
  | { kind: "sanitize-fingerprint"; key: string };

type CallbackTrampolineState =
  | { mode: "static"; origCb: NativePointer; spoofedPtr: NativePointer }
  | { mode: "sanitize-fingerprint"; origCb: NativePointer; key: string };

// Module-scoped allocations kept alive for the lifetime of the agent (zero per-call allocation).
const spoofedNativeEntries = new Map<string, SpoofedNativeProp>();
const propInfoMap = new Map<string, PropInfoTarget>();
const callbackStates = new Map<number, CallbackTrampolineState>();
const activePropGetThreads = new Map<number, number>();
const origCallbackFnCache = new Map<string, NativeFunctionCallable>();
const sanitizedFingerprintPtrCache = new Map<string, NativePointer>();
let propCallbackTrampoline: NativePointer | null = null;

function truncateUtf8Bytes(
  text: string,
  maxBytes: number
): { text: string; byteLen: number } {
  let byteLen = 0;
  let i = 0;
  while (i < text.length) {
    const cu = text.charCodeAt(i);
    let step = 1;
    let cpBytes: number;
    if (cu < 0x80) {
      cpBytes = 1;
    } else if (cu < 0x800) {
      cpBytes = 2;
    } else if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        step = 2;
        cpBytes = 4;
      } else {
        cpBytes = 3;
      }
    } else {
      cpBytes = 3;
    }
    if (byteLen + cpBytes > maxBytes) {
      break;
    }
    byteLen += cpBytes;
    i += step;
  }
  return {
    text: i === text.length ? text : text.slice(0, i),
    byteLen,
  };
}

function ensureSpoofedNativeEntries(): void {
  if (spoofedNativeEntries.size > 0) return;
  for (const [key, value] of Object.entries(SPOOFED_SYSTEM_PROPERTIES)) {
    // Bionic PROP_VALUE_MAX is 92 bytes including NUL terminator.
    const { text: clamped, byteLen } = truncateUtf8Bytes(
      value,
      PROP_VALUE_MAX_BYTES
    );
    spoofedNativeEntries.set(key, {
      key,
      value: clamped,
      valuePtr: Memory.allocUtf8String(clamped),
      len: byteLen,
    });
  }
}

function resolvePropTarget(name: string): PropInfoTarget | undefined {
  const entry = spoofedNativeEntries.get(name);
  if (entry !== undefined) {
    return { kind: "static", entry };
  }
  if (SANITIZED_FINGERPRINT_PROPERTIES.has(name)) {
    return { kind: "sanitize-fingerprint", key: name };
  }
  return undefined;
}

function getOrAllocSanitizedFingerprintPtr(sanitized: string): NativePointer {
  let cached = sanitizedFingerprintPtrCache.get(sanitized);
  if (cached !== undefined) return cached;
  if (sanitizedFingerprintPtrCache.size >= MAX_SANITIZED_FP_CACHE) {
    const oldestKey = sanitizedFingerprintPtrCache.keys().next().value;
    if (oldestKey !== undefined) {
      sanitizedFingerprintPtrCache.delete(oldestKey);
    }
  }
  cached = Memory.allocUtf8String(sanitized);
  sanitizedFingerprintPtrCache.set(sanitized, cached);
  return cached;
}

function getOrCreateOrigCallbackFn(cbPtr: NativePointer): NativeFunctionCallable {
  const key = cbPtr.toString();
  let fn = origCallbackFnCache.get(key);
  if (fn !== undefined) return fn;
  if (origCallbackFnCache.size >= MAX_CALLBACK_FN_CACHE) {
    origCallbackFnCache.clear();
  }
  fn = new NativeFunction(cbPtr, "void", [
    "pointer",
    "pointer",
    "pointer",
    "uint32",
  ]);
  origCallbackFnCache.set(key, fn);
  return fn;
}

function getPropCallbackTrampoline(): NativePointer {
  if (propCallbackTrampoline === null) {
    propCallbackTrampoline = new NativeCallback(
      (
        cookie: NativePointer,
        namePtr: NativePointer,
        valuePtr: NativePointer,
        serial: number
      ): void => {
        const tid = Process.getCurrentThreadId();
        const state = callbackStates.get(tid);
        if (state === undefined) return;
        const origFn = getOrCreateOrigCallbackFn(state.origCb);
        if (isDisposed()) {
          try {
            origFn(cookie, namePtr, valuePtr, serial);
          } catch {
            // Best-effort passthrough during teardown.
          }
          return;
        }
        try {
          if (state.mode === "static") {
            origFn(cookie, namePtr, state.spoofedPtr, serial);
            return;
          }
          if (isPlausibleUserPtr(valuePtr)) {
            const realVal = safeReadCStringFast(valuePtr, 92);
            if (realVal.length > 0) {
              const rawSanitized = sanitizeBuildFingerprint(realVal);
              if (rawSanitized !== realVal) {
                const { text: sanitized } = truncateUtf8Bytes(
                  rawSanitized,
                  PROP_VALUE_MAX_BYTES
                );
                emitDetection(
                  "root-probe",
                  "libc.__system_property_read_callback",
                  state.key
                );
                const cachedPtr = getOrAllocSanitizedFingerprintPtr(sanitized);
                origFn(cookie, namePtr, cachedPtr, serial);
                return;
              }
            }
          }
          origFn(cookie, namePtr, valuePtr, serial);
        } catch {
          try {
            origFn(cookie, namePtr, valuePtr, serial);
          } catch {
            // Best-effort fallback.
          }
        }
      },
      "void",
      ["pointer", "pointer", "pointer", "uint32"]
    );
  }
  return propCallbackTrampoline;
}

export function installPropertiesJavaHooks(): void {
  // 1. android.os.Build static fields (defensive for Android 17 static-final immutability)
  try {
    const Build = Java.use("android.os.Build");
    const origTags = Build.TAGS.value;
    const origType = Build.TYPE.value;
    const origFingerprint = Build.FINGERPRINT.value;

    let mutatedTags = false;
    let mutatedType = false;
    let mutatedFp = false;

    try {
      if (origTags !== "release-keys") {
        Build.TAGS.value = "release-keys";
        mutatedTags = true;
      }
    } catch (err) {
      emitWarning(`Could not spoof Build.TAGS: ${safeStr(err, 160)}`);
    }

    try {
      if (origType !== "user") {
        Build.TYPE.value = "user";
        mutatedType = true;
      }
    } catch (err) {
      emitWarning(`Could not spoof Build.TYPE: ${safeStr(err, 160)}`);
    }

    try {
      if (typeof origFingerprint === "string") {
        const sanitized = sanitizeBuildFingerprint(origFingerprint);
        if (sanitized !== origFingerprint) {
          Build.FINGERPRINT.value = sanitized;
          mutatedFp = true;
        }
      }
    } catch (err) {
      emitWarning(`Could not sanitize Build.FINGERPRINT: ${safeStr(err, 160)}`);
    }

    if (mutatedTags || mutatedType || mutatedFp) {
      registerTeardown(() => {
        try {
          if (mutatedTags) Build.TAGS.value = origTags;
          if (mutatedType) Build.TYPE.value = origType;
          if (mutatedFp) Build.FINGERPRINT.value = origFingerprint;
        } catch {
          // Best-effort restore.
        }
      });
    }
  } catch (err) {
    emitWarning(`android.os.Build spoofing skipped: ${safeStr(err, 180)}`);
  }

  // 2. android.os.SystemProperties
  try {
    const SystemProperties = Java.use("android.os.SystemProperties");

    try {
      const get1 = SystemProperties.get.overload("java.lang.String");
      get1.implementation = function (key: any) {
        try {
          if (typeof key === "string") {
            const spoofed = SPOOFED_SYSTEM_PROPERTIES[key];
            if (spoofed !== undefined) {
              emitDetection("root-probe", "SystemProperties.get", key);
              return spoofed;
            }
            if (SANITIZED_FINGERPRINT_PROPERTIES.has(key)) {
              const realVal = get1.call(this, key);
              if (typeof realVal === "string" && realVal.length > 0) {
                const sanitized = sanitizeBuildFingerprint(realVal);
                if (sanitized !== realVal) {
                  emitDetection("root-probe", "SystemProperties.get", key);
                  return sanitized;
                }
              }
              return realVal;
            }
          }
        } catch {
          // Fall through cleanly.
        }
        return get1.call(this, key);
      };
      registerTeardown(() => {
        get1.implementation = null;
      });
    } catch {
      // Overload unavailable.
    }

    try {
      const get2 = SystemProperties.get.overload(
        "java.lang.String",
        "java.lang.String"
      );
      get2.implementation = function (key: any, defVal: any) {
        try {
          if (typeof key === "string") {
            const spoofed = SPOOFED_SYSTEM_PROPERTIES[key];
            if (spoofed !== undefined) {
              emitDetection("root-probe", "SystemProperties.get", key);
              return spoofed;
            }
            if (SANITIZED_FINGERPRINT_PROPERTIES.has(key)) {
              const realVal = get2.call(this, key, defVal);
              if (typeof realVal === "string" && realVal.length > 0) {
                const sanitized = sanitizeBuildFingerprint(realVal);
                if (sanitized !== realVal) {
                  emitDetection("root-probe", "SystemProperties.get", key);
                  return sanitized;
                }
              }
              return realVal;
            }
          }
        } catch {
          // Fall through cleanly.
        }
        return get2.call(this, key, defVal);
      };
      registerTeardown(() => {
        get2.implementation = null;
      });
    } catch {
      // Overload unavailable.
    }

    try {
      const getIntOv = SystemProperties.getInt.overload(
        "java.lang.String",
        "int"
      );
      getIntOv.implementation = function (key: any, defVal: number) {
        try {
          if (typeof key === "string") {
            const spoofed = SPOOFED_SYSTEM_PROPERTIES[key];
            if (spoofed !== undefined) {
              const parsed = parseInt(spoofed, 10);
              if (!Number.isNaN(parsed)) {
                emitDetection("root-probe", "SystemProperties.get", key);
                return parsed;
              }
            }
          }
        } catch {
          // Fall through cleanly.
        }
        return getIntOv.call(this, key, defVal);
      };
      registerTeardown(() => {
        getIntOv.implementation = null;
      });
    } catch {
      // Overload unavailable.
    }

    try {
      const getBoolOv = SystemProperties.getBoolean.overload(
        "java.lang.String",
        "boolean"
      );
      getBoolOv.implementation = function (key: any, defVal: boolean) {
        try {
          if (typeof key === "string") {
            const spoofed = SPOOFED_SYSTEM_PROPERTIES[key];
            if (spoofed !== undefined) {
              emitDetection("root-probe", "SystemProperties.get", key);
              return spoofed === "1" || spoofed === "true";
            }
          }
        } catch {
          // Fall through cleanly.
        }
        return getBoolOv.call(this, key, defVal);
      };
      registerTeardown(() => {
        getBoolOv.implementation = null;
      });
    } catch {
      // Overload unavailable.
    }
  } catch (err) {
    emitWarning(`SystemProperties hooks skipped: ${safeStr(err, 180)}`);
  }

  // 3. android.os.Debug anti-debug probes
  try {
    const Debug = Java.use("android.os.Debug");
    const debugMethods = ["isDebuggerConnected", "waitingForDebugger"] as const;
    for (const methodName of debugMethods) {
      try {
        const ov = Debug[methodName].overload();
        ov.implementation = function () {
          const realVal = Boolean(ov.call(this));
          if (realVal) {
            emitDetection("anti-debug-probe", `Debug.${methodName}`, "true");
            return false;
          }
          return realVal;
        };
        registerTeardown(() => {
          ov.implementation = null;
        });
      } catch {
        // Overload unavailable.
      }
    }
  } catch (err) {
    emitWarning(`android.os.Debug hooks skipped: ${safeStr(err, 180)}`);
  }

  // 4. android.provider.Settings$Global & Settings$Secure dev/ADB checks
  const settingsTargets: ReadonlyArray<{ className: string; shortName: string }> = [
    { className: "android.provider.Settings$Global", shortName: "Global" },
    { className: "android.provider.Settings$Secure", shortName: "Secure" },
  ];
  for (const target of settingsTargets) {
    try {
      const SettingsCls = Java.use(target.className);
      const shortName = target.shortName;

      try {
        const getInt2 = SettingsCls.getInt.overload(
          "android.content.ContentResolver",
          "java.lang.String"
        );
        getInt2.implementation = function (cr: any, name: any) {
          const result = getInt2.call(this, cr, name);
          try {
            if (
              typeof name === "string" &&
              SPOOFED_SETTINGS_KEYS.has(name) &&
              Number(result) !== 0
            ) {
              emitDetection("root-probe", `Settings.${shortName}.getInt`, name);
              return 0;
            }
          } catch {
            // Preserve original result on error.
          }
          return result;
        };
        registerTeardown(() => {
          getInt2.implementation = null;
        });
      } catch {
        // Overload unavailable.
      }

      try {
        const getInt3 = SettingsCls.getInt.overload(
          "android.content.ContentResolver",
          "java.lang.String",
          "int"
        );
        getInt3.implementation = function (cr: any, name: any, defVal: number) {
          const result = getInt3.call(this, cr, name, defVal);
          try {
            if (
              typeof name === "string" &&
              SPOOFED_SETTINGS_KEYS.has(name) &&
              Number(result) !== 0
            ) {
              emitDetection("root-probe", `Settings.${shortName}.getInt`, name);
              return 0;
            }
          } catch {
            // Preserve original result on error.
          }
          return result;
        };
        registerTeardown(() => {
          getInt3.implementation = null;
        });
      } catch {
        // Overload unavailable.
      }

      try {
        const getStr = SettingsCls.getString.overload(
          "android.content.ContentResolver",
          "java.lang.String"
        );
        getStr.implementation = function (cr: any, name: any) {
          const result = getStr.call(this, cr, name);
          try {
            if (
              typeof name === "string" &&
              SPOOFED_SETTINGS_KEYS.has(name) &&
              typeof result === "string" &&
              result === "1"
            ) {
              emitDetection(
                "root-probe",
                `Settings.${shortName}.getString`,
                name
              );
              return "0";
            }
          } catch {
            // Preserve original result on error.
          }
          return result;
        };
        registerTeardown(() => {
          getStr.implementation = null;
        });
      } catch {
        // Overload unavailable.
      }
    } catch (err) {
      emitWarning(
        `Settings.${target.shortName} hooks skipped: ${safeStr(err, 180)}`
      );
    }
  }
}

function maybeSpoofedPropNamePtr(namePtr: NativePointer): boolean {
  if (!isPlausibleUserPtr(namePtr)) return false;
  const b0 = namePtr.readU8();
  // Every key in SPOOFED_SYSTEM_PROPERTIES and SANITIZED_FINGERPRINT_PROPERTIES
  // starts with "ro." ('r'=0x72), "service." or "sys." ('s'=0x73).
  if (b0 === 0x72) {
    return namePtr.add(1).readU8() === 0x6f && namePtr.add(2).readU8() === 0x2e;
  }
  if (b0 === 0x73) {
    const b1 = namePtr.add(1).readU8();
    return b1 === 0x65 || b1 === 0x79;
  }
  return false;
}

export function installPropertiesNativeHooks(): void {
  ensureSpoofedNativeEntries();

  registerTeardown(() => {
    propInfoMap.clear();
  });

  // 1. libc!__system_property_get(const char *name, char *value)
  const propGetPtr = findNativeExport(["libc.so"], "__system_property_get");
  if (propGetPtr !== null) {
    try {
      Interceptor.attach(propGetPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          const tid = this.threadId;
          const prevDepth = activePropGetThreads.get(tid) ?? 0;
          activePropGetThreads.set(tid, prevDepth + 1);
          this._enteredPropGet = true;
          if (prevDepth > 0) return;
          try {
            const namePtr = args[0];
            if (!maybeSpoofedPropNamePtr(namePtr)) return;
            const name = safeReadCStringFast(namePtr, MAX_PROP_NAME_BYTES);
            const target = name ? resolvePropTarget(name) : undefined;
            if (target !== undefined) {
              this._propTarget = target;
              this._valuePtr = args[1];
            }
          } catch {
            // Ignore read failure.
          }
        },
        onLeave(retval) {
          if (this._enteredPropGet === true) {
            const tid = this.threadId;
            const cur = activePropGetThreads.get(tid) ?? 0;
            if (cur <= 1) {
              activePropGetThreads.delete(tid);
            } else {
              activePropGetThreads.set(tid, cur - 1);
            }
          }
          if (isDisposed()) return;
          const target = this._propTarget as PropInfoTarget | undefined;
          const valuePtr = this._valuePtr as NativePointer | undefined;
          if (target === undefined || !isPlausibleUserPtr(valuePtr)) {
            return;
          }
          try {
            if (target.kind === "static") {
              emitDetection(
                "root-probe",
                "libc.__system_property_get",
                target.entry.key
              );
              valuePtr.writeUtf8String(target.entry.value);
              retval.replace(ptr(target.entry.len));
            } else if (retval.toInt32() > 0) {
              const realVal = safeReadCStringFast(valuePtr, 92);
              if (realVal.length > 0) {
                const rawSanitized = sanitizeBuildFingerprint(realVal);
                if (rawSanitized !== realVal) {
                  const { text: sanitized, byteLen } = truncateUtf8Bytes(
                    rawSanitized,
                    PROP_VALUE_MAX_BYTES
                  );
                  emitDetection(
                    "root-probe",
                    "libc.__system_property_get",
                    target.key
                  );
                  valuePtr.writeUtf8String(sanitized);
                  retval.replace(ptr(byteLen));
                }
              }
            }
          } catch {
            // Leave original return value intact on write error.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.__system_property_get: ${safeStr(err, 180)}`
      );
    }
  }

  // 2. libc!__system_property_find(const char *name)
  const propFindPtr = findNativeExport(["libc.so"], "__system_property_find");
  if (propFindPtr !== null) {
    try {
      Interceptor.attach(propFindPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const namePtr = args[0];
            if (!maybeSpoofedPropNamePtr(namePtr)) return;
            const name = safeReadCStringFast(namePtr, MAX_PROP_NAME_BYTES);
            const target = name ? resolvePropTarget(name) : undefined;
            if (target !== undefined) {
              this._propTarget = target;
            }
          } catch {
            // Ignore read error.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const target = this._propTarget as PropInfoTarget | undefined;
          if (target === undefined || retval.isNull()) return;
          try {
            const key = retval.toString();
            if (propInfoMap.size >= MAX_PROP_INFO_CACHE && !propInfoMap.has(key)) {
              const oldestKey = propInfoMap.keys().next().value;
              if (oldestKey !== undefined) {
                propInfoMap.delete(oldestKey);
              }
            }
            propInfoMap.set(key, target);
          } catch {
            // Ignore cache error.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.__system_property_find: ${safeStr(err, 180)}`
      );
    }
  }

  // 3. libc!__system_property_read(const prop_info *pi, char *name, char *value)
  const propReadPtr = findNativeExport(["libc.so"], "__system_property_read");
  if (propReadPtr !== null) {
    try {
      Interceptor.attach(propReadPtr, {
        onEnter(args) {
          if (isDisposed() || propInfoMap.size === 0) return;
          if ((activePropGetThreads.get(this.threadId) ?? 0) > 0) return;
          try {
            if (args[0].isNull()) return;
            const target = propInfoMap.get(args[0].toString());
            if (target !== undefined) {
              this._propTarget = target;
              this._valuePtr = args[2];
            }
          } catch {
            // Ignore lookup error.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const target = this._propTarget as PropInfoTarget | undefined;
          const valuePtr = this._valuePtr as NativePointer | undefined;
          if (target === undefined || !isPlausibleUserPtr(valuePtr)) {
            return;
          }
          try {
            if (target.kind === "static") {
              emitDetection(
                "root-probe",
                "libc.__system_property_read",
                target.entry.key
              );
              valuePtr.writeUtf8String(target.entry.value);
              retval.replace(ptr(target.entry.len));
            } else if (retval.toInt32() > 0) {
              const realVal = safeReadCStringFast(valuePtr, 92);
              if (realVal.length > 0) {
                const rawSanitized = sanitizeBuildFingerprint(realVal);
                if (rawSanitized !== realVal) {
                  const { text: sanitized, byteLen } = truncateUtf8Bytes(
                    rawSanitized,
                    PROP_VALUE_MAX_BYTES
                  );
                  emitDetection(
                    "root-probe",
                    "libc.__system_property_read",
                    target.key
                  );
                  valuePtr.writeUtf8String(sanitized);
                  retval.replace(ptr(byteLen));
                }
              }
            }
          } catch {
            // Leave original return value intact on write error.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.__system_property_read: ${safeStr(err, 180)}`
      );
    }
  }

  // 4. libc!__system_property_read_callback(pi, cb, cookie) using a single static NativeCallback trampoline
  const propReadCbPtr = findNativeExport(
    ["libc.so"],
    "__system_property_read_callback"
  );
  if (propReadCbPtr !== null) {
    try {
      const trampoline = getPropCallbackTrampoline();
      Interceptor.attach(propReadCbPtr, {
        onEnter(args) {
          if (isDisposed() || propInfoMap.size === 0) return;
          if ((activePropGetThreads.get(this.threadId) ?? 0) > 0) return;
          try {
            if (args[0].isNull() || args[1].isNull()) return;
            const target = propInfoMap.get(args[0].toString());
            if (target === undefined) return;

            const tid = this.threadId;
            this._prevCbState = callbackStates.get(tid);
            this._replacedCb = true;
            if (target.kind === "static") {
              emitDetection(
                "root-probe",
                "libc.__system_property_read_callback",
                target.entry.key
              );
              callbackStates.set(tid, {
                mode: "static",
                origCb: args[1],
                spoofedPtr: target.entry.valuePtr,
              });
            } else {
              callbackStates.set(tid, {
                mode: "sanitize-fingerprint",
                origCb: args[1],
                key: target.key,
              });
            }
            args[1] = trampoline;
          } catch {
            this._replacedCb = false;
          }
        },
        onLeave() {
          if (!this._replacedCb) return;
          const tid = this.threadId;
          const prev = this._prevCbState as CallbackTrampolineState | undefined;
          if (prev !== undefined) {
            callbackStates.set(tid, prev);
          } else {
            callbackStates.delete(tid);
          }
        },
      });
    } catch (err) {
      emitWarning(
        `libc.__system_property_read_callback hook skipped (degrading cleanly): ${safeStr(err, 180)}`
      );
    }
  }
}
