import { classifyPathProbe, isNoisyFilePath } from "../common/probes";
import {
  createRateLimiter,
  emitDetection,
  emitEvent,
  emitWarning,
  findNativeExport,
  isDisposed,
  safeReadUtf8,
  safeStr,
} from "../common/runtime";

const MAX_PATH_READ_BYTES = 512;

export function installFileNativeHooks(noiseFilter: boolean): void {
  const allowFileEvent = createRateLimiter(120);
  const activeThreads = new Set<number>();

  const handleOpenCall = (
    apiName: "libc.open" | "libc.openat",
    pathPtr: NativePointer,
    flags: number
  ): void => {
    if (pathPtr.isNull()) return;
    const filePath = safeReadUtf8(pathPtr, MAX_PATH_READ_BYTES);
    if (!filePath) return;

    // Always evaluate read-only root/Frida probes FIRST, even for paths excluded by noiseFilter
    // (such as /proc/self/maps or /system/xbin/su). Never mutate arguments or return values.
    const probe = classifyPathProbe(filePath, { includeProcMaps: true });
    if (probe !== null) {
      emitDetection(probe.kind, apiName, filePath);
    }

    if (noiseFilter && isNoisyFilePath(filePath)) {
      return;
    }

    if (!allowFileEvent()) return;

    emitEvent("file", apiName, {
      path: filePath,
      flags: `0x${(flags >>> 0).toString(16)}`,
    });
  };

  const openPtr = findNativeExport(["libc.so"], "open");
  if (openPtr !== null) {
    try {
      Interceptor.attach(openPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          const tid = this.threadId;
          if (activeThreads.has(tid)) {
            this._nested = true;
            return;
          }
          activeThreads.add(tid);
          this._nested = false;
          try {
            handleOpenCall("libc.open", args[0], args[1].toInt32());
          } catch {
            // Observe-only.
          }
        },
        onLeave() {
          if (!this._nested) {
            activeThreads.delete(this.threadId);
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach libc.open: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!open not found; libc.open hook skipped.");
  }

  const openatPtr = findNativeExport(["libc.so"], "openat");
  if (openatPtr !== null) {
    try {
      Interceptor.attach(openatPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          const tid = this.threadId;
          if (activeThreads.has(tid)) {
            this._nested = true;
            return;
          }
          activeThreads.add(tid);
          this._nested = false;
          try {
            handleOpenCall("libc.openat", args[1], args[2].toInt32());
          } catch {
            // Observe-only.
          }
        },
        onLeave() {
          if (!this._nested) {
            activeThreads.delete(this.threadId);
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach libc.openat: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!openat not found; libc.openat hook skipped.");
  }
}
