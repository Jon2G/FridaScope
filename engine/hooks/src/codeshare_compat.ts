import { emitEvent, flushEvents, safeStr } from "./common/runtime";

type CompatRecord = Record<string, unknown>;

const MEMORY_POINTER_DELEGATIONS: readonly string[] = [
  "readUtf8String",
  "readCString",
  "readByteArray",
  "writeUtf8String",
  "writeByteArray",
];

function installIfMissing(
  target: CompatRecord,
  key: string,
  impl: (...args: unknown[]) => unknown
): void {
  if (typeof target[key] !== "function") {
    try {
      target[key] = impl;
    } catch {
      // Ignore non-writable runtime globals.
    }
  }
}

/**
 * Prepares the Frida 17 GumJS global environment for classic & modern
 * Frida CodeShare scripts (exposes bundled `frida-java-bridge` as `globalThis.Java`
 * and shims removed Frida 16 `Module`/`Memory` helpers onto Frida 17 APIs).
 */
export function prepareCodeShareRuntime(javaBridge: unknown): void {
  const g = globalThis as CompatRecord;
  if (g.Java === undefined && javaBridge !== undefined) {
    try {
      g.Java = javaBridge;
    } catch {
      // Ignore read-only globalThis.Java.
    }
  }

  if (typeof Module !== "undefined" && Module !== null) {
    const modObj = Module as unknown as CompatRecord;
    installIfMissing(modObj, "findExportByName", (moduleName: unknown, exportName: unknown) => {
      const name = safeStr(exportName, 256);
      if (!name) return null;
      try {
        if (moduleName === null || moduleName === undefined || moduleName === "") {
          return typeof Module.findGlobalExportByName === "function"
            ? Module.findGlobalExportByName(name)
            : null;
        }
        const mod = Process.findModuleByName(safeStr(moduleName, 256));
        return mod ? mod.findExportByName(name) : null;
      } catch {
        return null;
      }
    });

    installIfMissing(modObj, "getExportByName", (moduleName: unknown, exportName: unknown) => {
      const finder = modObj.findExportByName as
        | ((m: unknown, e: unknown) => NativePointer | null)
        | undefined;
      const addr = typeof finder === "function" ? finder(moduleName, exportName) : null;
      if (addr === null || addr === undefined || addr.isNull()) {
        throw new Error(
          `Unable to find export '${safeStr(exportName, 128)}' in '${safeStr(moduleName ?? "global", 128)}'`
        );
      }
      return addr;
    });

    installIfMissing(modObj, "findBaseAddress", (moduleName: unknown) => {
      try {
        const mod = Process.findModuleByName(safeStr(moduleName, 256));
        return mod ? mod.base : null;
      } catch {
        return null;
      }
    });

    installIfMissing(modObj, "getBaseAddress", (moduleName: unknown) => {
      const mod = Process.findModuleByName(safeStr(moduleName, 256));
      if (!mod) {
        throw new Error(`Unable to find module '${safeStr(moduleName, 128)}'`);
      }
      return mod.base;
    });
  }

  if (typeof Memory !== "undefined" && Memory !== null) {
    const memObj = Memory as unknown as CompatRecord;
    for (const methodName of MEMORY_POINTER_DELEGATIONS) {
      installIfMissing(memObj, methodName, (address: unknown, ...rest: unknown[]) => {
        if (address === null || address === undefined) return null;
        const target = address as CompatRecord;
        const fn = target[methodName];
        if (typeof fn === "function") {
          return (fn as (...a: unknown[]) => unknown).apply(address, rest);
        }
        return null;
      });
    }
  }
}

export function notifyCodeShareStatus(
  slug: string,
  status: string,
  detail?: string
): void {
  const safeSlug = safeStr(slug, 160);
  const safeStatus = safeStr(status, 32) || "status";
  const args: Record<string, string> = { script: safeSlug };
  if (detail !== undefined && detail !== "") {
    args.detail = safeStr(detail, 512);
  }
  emitEvent("codeshare", `CodeShare.${safeStatus}`, args);
  flushEvents();
}
