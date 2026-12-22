import Java from "frida-java-bridge";
import { classifyPathProbe } from "../common/probes";
import {
  emitDetection,
  emitWarning,
  findNativeExport,
  isDisposed,
  registerTeardown,
  safeStr,
} from "../common/runtime";

const PTRACE_TRACEME = 0;

function ptraceRequestLabel(req: number): string {
  switch (req) {
    case 0:
      return "PTRACE_TRACEME";
    case 16:
      return "PTRACE_ATTACH";
    case 17:
      return "PTRACE_DETACH";
    case 0x4206:
      return "PTRACE_SEIZE";
    default:
      return String(req);
  }
}

export function installDetectionJavaHooks(options?: {
  skipFileExists?: boolean;
}): void {
  if (options?.skipFileExists) {
    return;
  }
  try {
    const File = Java.use("java.io.File");
    const existsOverload = File.exists.overload();

    existsOverload.implementation = function () {
      const existsResult: boolean = existsOverload.call(this);
      try {
        const rawPath = this.getPath();
        if (typeof rawPath === "string" && rawPath.length > 0) {
          const probe = classifyPathProbe(rawPath, { includeProcMaps: false });
          if (probe !== null) {
            emitDetection(probe.kind, "File.exists", safeStr(rawPath, 512));
          }
        }
      } catch {
        // Observe-only; never alter return value or throw.
      }
      return existsResult;
    };

    registerTeardown(() => {
      existsOverload.implementation = null;
    });
  } catch (err) {
    emitWarning(`Failed to install File.exists detection observer: ${safeStr(err, 180)}`);
  }
}

export function installDetectionNativeHooks(options?: {
  skipPtrace?: boolean;
}): void {
  if (options?.skipPtrace) {
    return;
  }
  const ptracePtr = findNativeExport(["libc.so"], "ptrace");
  if (ptracePtr === null) {
    emitWarning("Native export libc.so!ptrace not found; ptrace detection observer skipped.");
    return;
  }

  try {
    Interceptor.attach(ptracePtr, {
      onEnter(args) {
        if (isDisposed()) return;
        try {
          this._request = args[0].toInt32();
          this._pid = args[1].toInt32();
        } catch {
          this._request = -1;
          this._pid = -1;
        }
      },
      onLeave(retval) {
        if (isDisposed()) return;
        try {
          const req = typeof this._request === "number" ? this._request : -1;
          const pid = typeof this._pid === "number" ? this._pid : -1;
          const ret = retval.toInt32();
          if (req === PTRACE_TRACEME || ret < 0) {
            emitDetection(
              "anti-debug-probe",
              "libc.ptrace",
              `request=${ptraceRequestLabel(req)}(${req}) pid=${pid} ret=${ret}`
            );
          }
        } catch {
          // Observe-only; never mutate retval.
        }
      },
    });
  } catch (err) {
    emitWarning(`Failed to attach libc.ptrace observer: ${safeStr(err, 180)}`);
  }
}
