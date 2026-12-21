export interface PathProbeMatch {
  kind: "root-probe" | "frida-probe";
  reason: string;
}

const FAST_PROBE_PRECHECK_RE =
  /su|magisk|ksu|frida|xposed|lsposed|busybox|linjector|\/maps$/i;

const FRIDA_PATH_RE =
  /frida-server|frida-agent|frida-gadget|frida-helper|re\.frida\.server|\/data\/local\/tmp\/frida|linjector|gum-js-loop/i;

const ROOT_PATH_RE =
  /(?:^|\/)su$|\/(?:bin|xbin|sbin|su)\/su(?:$|\/)|magisk|kernelsu|(?:^|\/)ksud?(?:$|\/|\.)|supersu|superuser|daemonsu|(?:^|\/)busybox(?:$|\/|\.)|xposed|lsposed|edxposed/i;

const PROC_MAPS_RE = /^\/proc\/(?:self|\d+)\/maps$/;

const NOISY_FILE_PREFIXES: readonly string[] = [
  "/proc/",
  "/sys/",
  "/dev/",
  "/apex/",
  "/system/framework/",
  "/data/misc/profiles/",
  "/vendor/",
];

const NOISY_FILE_SUFFIXES: readonly string[] = [
  ".art",
  ".oat",
  ".vdex",
  ".odex",
  ".ttf",
  ".otf",
];

export function classifyPathProbe(
  path: string,
  options?: { includeProcMaps?: boolean }
): PathProbeMatch | null {
  if (!path || !FAST_PROBE_PRECHECK_RE.test(path)) {
    return null;
  }

  if (FRIDA_PATH_RE.test(path)) {
    return { kind: "frida-probe", reason: "frida-artifact" };
  }

  if (options?.includeProcMaps && PROC_MAPS_RE.test(path)) {
    return { kind: "frida-probe", reason: "proc-maps-scan" };
  }

  if (ROOT_PATH_RE.test(path)) {
    return { kind: "root-probe", reason: "root-artifact" };
  }

  return null;
}

export function isNoisyFilePath(path: string): boolean {
  if (!path) return true;

  for (let i = 0; i < NOISY_FILE_PREFIXES.length; i++) {
    if (path.startsWith(NOISY_FILE_PREFIXES[i])) {
      return true;
    }
  }

  const lower = path.toLowerCase();
  for (let i = 0; i < NOISY_FILE_SUFFIXES.length; i++) {
    if (lower.endsWith(NOISY_FILE_SUFFIXES[i])) {
      return true;
    }
  }

  return false;
}
