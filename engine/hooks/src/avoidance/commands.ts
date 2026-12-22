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
  SPOOFED_SYSTEM_PROPERTIES,
  ShellProbeAction,
  TRACER_PID_ZERO_LINE,
  classifyShellProbe,
} from "./paths";

const MAX_CMD_READ_BYTES = 512;
const FILTER_MOUNT_SHELL_EXPR =
  "mount | /system/bin/grep -viE 'magisk|kernelsu|ksud|/data/adb|apatch|zygisk|frida'";

// Module-scoped static allocations so Frida GC never collects them while hooks are attached.
let fakeFalseCmdPtr: NativePointer | null = null;
let fakeFilterMountCmdPtr: NativePointer | null = null;
const staticEchoCmdPtrs = new Map<string, NativePointer>();

function initStaticCommandPtrs(): void {
  if (fakeFalseCmdPtr === null) {
    fakeFalseCmdPtr = Memory.allocUtf8String("/system/bin/false");
  }
  if (fakeFilterMountCmdPtr === null) {
    fakeFilterMountCmdPtr = Memory.allocUtf8String(FILTER_MOUNT_SHELL_EXPR);
  }
  if (staticEchoCmdPtrs.size === 0) {
    const uniqueValues = new Set<string>(Object.values(SPOOFED_SYSTEM_PROPERTIES));
    for (const val of uniqueValues) {
      // Values come strictly from our hardcoded safe SPOOFED_SYSTEM_PROPERTIES table.
      staticEchoCmdPtrs.set(
        val,
        Memory.allocUtf8String(`printf '%s\\n' '${val}'`)
      );
    }
    staticEchoCmdPtrs.set(
      TRACER_PID_ZERO_LINE,
      Memory.allocUtf8String("printf 'TracerPid:\\t0\\n'")
    );
  }
}

export function installCommandsJavaHooks(): void {
  try {
    const ProcessBuilder = Java.use("java.lang.ProcessBuilder");
    const ArrayList = Java.use("java.util.ArrayList");
    const IOException = Java.use("java.io.IOException");
    const startOv = ProcessBuilder.start.overload();
    const pbCtor = ProcessBuilder.$new.overload("java.util.List");
    const listAddOv = ArrayList.add.overload("java.lang.Object");

    const runReplacement = (cmdParts: string[]): any => {
      const list = ArrayList.$new();
      for (let i = 0; i < cmdParts.length; i++) {
        listAddOv.call(list, cmdParts[i]);
      }
      const pb = pbCtor.call(ProcessBuilder, list);
      return startOv.call(pb);
    };

    startOv.implementation = function () {
      let probe: ShellProbeAction | null = null;
      try {
        const cmdList = this.command();
        if (cmdList !== null && cmdList !== undefined) {
          const size = Number(cmdList.size());
          if (Number.isFinite(size) && size > 0) {
            const argv: string[] = [];
            const limit = Math.min(size, 64);
            for (let i = 0; i < limit; i++) {
              const item = cmdList.get(i);
              if (item !== null && item !== undefined) {
                argv.push(safeStr(item, 512));
              }
            }
            probe = classifyShellProbe(argv);
          }
        }
      } catch {
        probe = null;
      }

      if (probe === null) {
        return startOv.call(this);
      }

      emitDetection(
        probe.kind,
        "ProcessBuilder.start",
        safeStr(probe.detail, 512)
      );

      if (probe.action === "throw-enoent") {
        const prog = probe.detail.split(/\s+/)[0] || "su";
        throw IOException.$new(
          `Cannot run program "${prog}": error=2, No such file or directory`
        );
      }

      try {
        if (probe.action === "exit-1") {
          return runReplacement(["/system/bin/sh", "-c", "exit 1"]);
        }
        if (probe.action === "filter-mount") {
          return runReplacement([
            "/system/bin/sh",
            "-c",
            FILTER_MOUNT_SHELL_EXPR,
          ]);
        }
        if (probe.action === "echo-prop") {
          const shellCmd =
            probe.value === TRACER_PID_ZERO_LINE
              ? "printf 'TracerPid:\\t0\\n'"
              : `printf '%s\\n' '${probe.value}'`;
          return runReplacement(["/system/bin/sh", "-c", shellCmd]);
        }
      } catch (err) {
        emitWarning(
          `ProcessBuilder replacement failed (${safeStr(err, 140)}); falling back.`
        );
      }

      return startOv.call(this);
    };

    registerTeardown(() => {
      startOv.implementation = null;
    });
  } catch (err) {
    emitWarning(
      `Failed to install ProcessBuilder.start avoidance hook: ${safeStr(err, 180)}`
    );
  }
}

export function installCommandsNativeHooks(): void {
  initStaticCommandPtrs();
  const falsePtr = fakeFalseCmdPtr!;
  const filterMountPtr = fakeFilterMountCmdPtr!;

  const targets: ReadonlyArray<{ name: "popen" | "system"; allowStdoutMask: boolean }> = [
    { name: "popen", allowStdoutMask: true },
    { name: "system", allowStdoutMask: false },
  ];

  for (const target of targets) {
    const addr = findNativeExport(["libc.so"], target.name);
    if (addr === null) continue;
    const apiName = `libc.${target.name}`;
    const allowStdoutMask = target.allowStdoutMask;

    try {
      Interceptor.attach(addr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const cmdPtr = args[0];
            if (!isPlausibleUserPtr(cmdPtr)) return;
            const cmd = safeReadCStringFast(cmdPtr, MAX_CMD_READ_BYTES);
            if (!cmd) return;

            const probe = classifyShellProbe([cmd]);
            if (probe === null) return;

            emitDetection(probe.kind, apiName, safeStr(probe.detail, 512));

            if (allowStdoutMask) {
              if (probe.action === "filter-mount") {
                args[0] = filterMountPtr;
                return;
              }
              if (probe.action === "echo-prop") {
                const echoPtr = staticEchoCmdPtrs.get(probe.value);
                args[0] = echoPtr !== undefined ? echoPtr : falsePtr;
                return;
              }
            }
            args[0] = falsePtr;
          } catch {
            // Never destabilize native shell execution.
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach ${apiName} avoidance hook: ${safeStr(err, 180)}`);
    }
  }
}
