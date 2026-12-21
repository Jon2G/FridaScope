import Java from "frida-java-bridge";
import {
  emitDetection,
  emitWarning,
  findNativeExport,
  isDisposed,
  registerTeardown,
  safeReadUtf8,
  safeStr,
} from "../common/runtime";
import {
  SPOOFED_SYSTEM_PROPERTIES,
  sanitizeBuildFingerprint,
} from "./paths";

const MAX_PROP_NAME_BYTES = 128;
const MAX_PROP_INFO_CACHE = 64;
const MAX_CALLBACK_FN_CACHE = 32;

interface SpoofedNativeProp {
  key: string;
  value: string;
  valuePtr: NativePointer;
  len: number;
}

interface CallbackTrampolineState {
  origCb: NativePointer;
  spoofedPtr: NativePointer;
}

// Module-scoped allocations kept alive for the lifetime of the agent (zero per-call allocation).
const spoofedNativeEntries = new Map<string, SpoofedNativeProp>();
const propInfoMap = new Map<string, SpoofedNativeProp>();
const callbackStates = new Map<number, CallbackTrampolineState>();
const origCallbackFnCache = new Map<string, NativeFunctionCallable>();
let propCallbackTrampoline: NativePointer | null = null;

function ensureSpoofedNativeEntries(): void {
  if (spoofedNativeEntries.size > 0) return;
  for (const [key, value] of Object.entries(SPOOFED_SYSTEM_PROPERTIES)) {
    // Bionic PROP_VALUE_MAX is 92 bytes including NUL terminator.
    const clamped = value.slice(0, 91);
    spoofedNativeEntries.set(key, {
      key,
      value: clamped,
      valuePtr: Memory.allocUtf8String(clamped),
      len: clamped.length,
    });
  }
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
        try {
          const origFn = getOrCreateOrigCallbackFn(state.origCb);
          origFn(cookie, namePtr, state.spoofedPtr, serial);
        } catch {
          try {
            const origFn = getOrCreateOrigCallbackFn(state.origCb);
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
}

function maybeSpoofedPropNamePtr(namePtr: NativePointer): boolean {
  if (namePtr.isNull()) return false;
  const b0 = namePtr.readU8();
  // Every key in SPOOFED_SYSTEM_PROPERTIES starts with "ro." ('r'=0x72), "service." or "sys." ('s'=0x73).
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

  // 1. libc!__system_property_get(const char *name, char *value)
  const propGetPtr = findNativeExport(["libc.so"], "__system_property_get");
  if (propGetPtr !== null) {
    try {
      Interceptor.attach(propGetPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const namePtr = args[0];
            if (!maybeSpoofedPropNamePtr(namePtr)) return;
            const name = safeReadUtf8(namePtr, MAX_PROP_NAME_BYTES);
            const entry = name ? spoofedNativeEntries.get(name) : undefined;
            if (entry !== undefined) {
              this._propEntry = entry;
              this._valuePtr = args[1];
            }
          } catch {
            // Ignore read failure.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const entry = this._propEntry as SpoofedNativeProp | undefined;
          const valuePtr = this._valuePtr as NativePointer | undefined;
          if (entry === undefined || valuePtr === undefined || valuePtr.isNull()) {
            return;
          }
          try {
            emitDetection(
              "root-probe",
              "libc.__system_property_get",
              entry.key
            );
            valuePtr.writeUtf8String(entry.value);
            retval.replace(ptr(entry.len));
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
            const name = safeReadUtf8(namePtr, MAX_PROP_NAME_BYTES);
            const entry = name ? spoofedNativeEntries.get(name) : undefined;
            if (entry !== undefined) {
              this._propEntry = entry;
            }
          } catch {
            // Ignore read error.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const entry = this._propEntry as SpoofedNativeProp | undefined;
          if (entry === undefined || retval.isNull()) return;
          try {
            const key = retval.toString();
            if (propInfoMap.size >= MAX_PROP_INFO_CACHE && !propInfoMap.has(key)) {
              const oldestKey = propInfoMap.keys().next().value;
              if (oldestKey !== undefined) {
                propInfoMap.delete(oldestKey);
              }
            }
            propInfoMap.set(key, entry);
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
          try {
            if (args[0].isNull()) return;
            const entry = propInfoMap.get(args[0].toString());
            if (entry !== undefined) {
              this._propEntry = entry;
              this._valuePtr = args[2];
            }
          } catch {
            // Ignore lookup error.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const entry = this._propEntry as SpoofedNativeProp | undefined;
          const valuePtr = this._valuePtr as NativePointer | undefined;
          if (entry === undefined || valuePtr === undefined || valuePtr.isNull()) {
            return;
          }
          try {
            emitDetection(
              "root-probe",
              "libc.__system_property_read",
              entry.key
            );
            valuePtr.writeUtf8String(entry.value);
            retval.replace(ptr(entry.len));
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
          try {
            if (args[0].isNull() || args[1].isNull()) return;
            const entry = propInfoMap.get(args[0].toString());
            if (entry === undefined) return;

            emitDetection(
              "root-probe",
              "libc.__system_property_read_callback",
              entry.key
            );
            const tid = this.threadId;
            this._prevCbState = callbackStates.get(tid);
            this._replacedCb = true;
            callbackStates.set(tid, {
              origCb: args[1],
              spoofedPtr: entry.valuePtr,
            });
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
