import { classifyPathProbe, isNoisyFilePath } from "../common/probes";
import {
  createRateLimiter,
  emitDetection,
  emitEvent,
  emitWarning,
  enterInternalFsBypass,
  findNativeExport,
  isDisposed,
  isFridaInternalCaller,
  isInternalFsBypass,
  leaveInternalFsBypass,
  safeReadCStringFast,
  safeStr,
} from "../common/runtime";

const MAX_PATH_READ_BYTES = 512;

export type FileOpenObserver = (
  apiName: "libc.open" | "libc.openat",
  filePath: string,
  flags: number
) => void;

export function createFileOpenObserver(noiseFilter: boolean): FileOpenObserver {
  const allowFileEvent = createRateLimiter(120);

  return (
    apiName: "libc.open" | "libc.openat",
    filePath: string,
    flags: number
  ): void => {
    if (!filePath || filePath === "/system/bin/__fs_absent__") return;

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
}

export function installFileNativeHooks(noiseFilter: boolean): void {
  const activeThreads = new Set<number>();
  const handleOpenPath = createFileOpenObserver(noiseFilter);

  const attachObserver = (
    ptrTarget: NativePointer,
    apiName: "libc.open" | "libc.openat",
    pathIdx: number,
    flagsIdx: number
  ): void => {
    Interceptor.attach(ptrTarget, {
      onEnter(args) {
        if (isDisposed()) return;
        const tid = this.threadId;
        if (isInternalFsBypass(tid)) return;
        if (isFridaInternalCaller(this.returnAddress)) {
          enterInternalFsBypass(tid);
          this._enteredFridaBypass = true;
          return;
        }
        if (activeThreads.has(tid)) {
          this._nested = true;
          return;
        }
        activeThreads.add(tid);
        this._nested = false;
        try {
          const pathPtr = args[pathIdx];
          if (!pathPtr.isNull()) {
            const filePath = safeReadCStringFast(pathPtr, MAX_PATH_READ_BYTES);
            if (filePath) {
              handleOpenPath(apiName, filePath, args[flagsIdx].toInt32());
            }
          }
        } catch {
          // Observe-only.
        }
      },
      onLeave() {
        if (this._enteredFridaBypass === true) {
          leaveInternalFsBypass(this.threadId);
          return;
        }
        if (this._nested === false) {
          activeThreads.delete(this.threadId);
        }
      },
    });
  };

  const openPtr = findNativeExport(["libc.so"], "open");
  if (openPtr !== null) {
    try {
      attachObserver(openPtr, "libc.open", 0, 1);
    } catch (err) {
      emitWarning(`Failed to attach libc.open: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!open not found; libc.open hook skipped.");
  }

  const openatPtr = findNativeExport(["libc.so"], "openat");
  if (openatPtr !== null) {
    try {
      attachObserver(openatPtr, "libc.openat", 1, 2);
    } catch (err) {
      emitWarning(`Failed to attach libc.openat: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!openat not found; libc.openat hook skipped.");
  }
}
