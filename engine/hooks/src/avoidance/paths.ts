export interface HiddenPathMatch {
  kind: "root-probe" | "frida-probe";
  reason: string;
}

export type SensitiveProcKind =
  | "maps"
  | "smaps"
  | "mounts"
  | "status"
  | "task_comm"
  | "net_tcp";

export type ShellProbeAction =
  | { action: "throw-enoent"; kind: "root-probe"; detail: string }
  | { action: "exit-1"; kind: "root-probe" | "frida-probe"; detail: string }
  | { action: "filter-mount"; kind: "root-probe"; detail: string }
  | { action: "echo-prop"; value: string; kind: "root-probe"; detail: string };

export const SPOOFED_SYSTEM_PROPERTIES: Readonly<Record<string, string>> = Object.freeze(
  Object.assign(Object.create(null), {
    "ro.build.tags": "release-keys",
    "ro.build.type": "user",
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.adb.secure": "1",
    "ro.boot.verifiedbootstate": "green",
    "ro.boot.flash.locked": "1",
    "ro.boot.vbmeta.device_state": "locked",
    "ro.boot.veritymode": "enforcing",
    "ro.boot.warranty_bit": "0",
    "ro.warranty_bit": "0",
    "service.adb.root": "0",
    "sys.oem_unlock_allowed": "0",
  })
);

export const HIDDEN_ROOT_PACKAGES: ReadonlySet<string> = new Set<string>([
  // Magisk
  "com.topjohnwu.magisk",
  "io.github.vvb2060.magisk",
  "io.github.huskydg.magisk",
  "com.topjohnwu.magisk.alpha",
  // KernelSU
  "me.weishu.kernelsu",
  "com.rifsxd.ksunext",
  "com.sukisu.ultra",
  "sh.siava.kernelsu",
  // APatch
  "me.bmax.apatch",
  // LSPosed / Xposed
  "org.lsposed.manager",
  "org.lsposed.dirtysepolicy",
  "io.github.lsposed.manager",
  "de.robv.android.xposed.installer",
  "org.meowcat.edxposed.manager",
  "com.solohsu.android.edxp.manager",
  "com.saurik.substrate",
  // SuperSU / Superuser
  "eu.chainfire.supersu",
  "com.noshufou.android.su",
  "com.noshufou.android.su.elite",
  "com.koushikdutta.superuser",
  "com.thirdparty.superuser",
  "com.yellowes.su",
  "com.kingroot.kinguser",
  "com.kingo.root",
  "com.smedialink.oneclickroot",
  "com.zhiqupk.root.global",
  "com.alephzain.framaroot",
  // RootCloak / HideRoot / Checkers / BusyBox / Patchers
  "com.devadvance.rootcloak",
  "com.devadvance.rootcloak2",
  "com.devadvance.rootcloakplus",
  "com.zachspong.temprootremovejb",
  "com.ramdroid.appquarantine",
  "com.ramdroid.appquarantinepro",
  "com.formyhm.hideroot",
  "com.formyhm.hiderootpremium",
  "com.amphoras.hidemyroot",
  "com.amphoras.hidemyrootadfree",
  "com.koushikdutta.rommanager",
  "com.koushikdutta.rommanager.license",
  "com.dimonvideo.luckypatcher",
  "com.chelpus.lackypatch",
  "com.chelpus.luckypatcher",
  "com.blackmartalpha",
  "org.blackmart.market",
  "com.allinone.free",
  "com.repodroid.app",
  "org.creeplays.hack",
  "com.baseappfull.fwd",
  "com.zmapp",
  "com.dv.marketmod.installer",
  "org.mobilism.android",
  "cc.madkite.freedom",
  "com.joeykrim.rootcheck",
  "com.atominvention.rootchecker",
  "stericson.busybox",
  "stericson.busybox.donate",
]);

const ROOT_BINARY_BASENAMES: ReadonlySet<string> = new Set<string>([
  "su",
  "daemonsu",
  "ksud",
  "busybox",
  "magisk",
  "magisk64",
  "magisk32",
  "magiskinit",
  "magiskpolicy",
  "supolicy",
  "apd",
]);

const STANDARD_ROOT_BIN_DIR_PREFIXES: readonly string[] = [
  "/system/",
  "/vendor/",
  "/product/",
  "/odm/",
  "/sbin/",
  "/bin/",
  "/xbin/",
  "/su/",
  "/data/local/",
  "/data/adb/",
  "/debug_ramdisk/",
  "/apex/",
  "/root/",
  "/cache/",
  "/dev/",
  "/magisk/",
];

const EXACT_OR_PREFIX_ROOT_PATHS: readonly string[] = [
  "/data/adb/magisk",
  "/data/adb/ksu",
  "/data/adb/ksud",
  "/data/adb/ap",
  "/data/adb/modules",
  "/data/adb/lspd",
  "/data/adb/su",
  "/data/adb/post-fs-data.d",
  "/data/adb/service.d",
  "/sbin/.magisk",
  "/sbin/.core",
  "/debug_ramdisk/.magisk",
  "/debug_ramdisk/su",
  "/dev/.magisk.unblock",
  "/cache/.disable_magisk",
  "/cache/magisk.log",
  "/init.magisk.rc",
  "/system/app/Superuser.apk",
  "/system/priv-app/Superuser.apk",
  "/system/etc/init.d/99SuperSUDaemon",
  "/dev/com.koushikdutta.superuser.daemon",
  "/system/framework/XposedBridge.jar",
  "/data/misc/lspd",
  "/system/bin/.ext/.su",
  "/system/usr/we-need-root/su-backup",
  "/su",
];

const EXACT_OR_PREFIX_FRIDA_PATHS: readonly string[] = [
  "/data/local/tmp/frida-server",
  "/data/local/tmp/re.frida.server",
];

const CANDIDATE_ROOT_PARENT_DIRS: ReadonlySet<string> = new Set<string>([
  "/",
  "/system/bin",
  "/system/xbin",
  "/system/sbin",
  "/system/app",
  "/system/priv-app",
  "/system/framework",
  "/system/etc/init.d",
  "/system/bin/.ext",
  "/system/usr/we-need-root",
  "/vendor/bin",
  "/vendor/xbin",
  "/product/bin",
  "/odm/bin",
  "/sbin",
  "/bin",
  "/xbin",
  "/su",
  "/su/bin",
  "/su/xbin",
  "/data/adb",
  "/data/local",
  "/data/local/bin",
  "/data/local/xbin",
  "/data/local/tmp",
  "/data/misc",
  "/data/data",
  "/data/user/0",
  "/debug_ramdisk",
  "/cache",
  "/dev",
]);

const FAST_PATH_PRECHECK_RE =
  /su|magisk|ksu|busybox|apd|frida|xposed|lspd|linjector|\/+data\/+|\/+\.core/i;

const DATA_PKG_RE = /^\/data\/(?:data|user\/\d+|user_de\/\d+)\/([^/]+)(?:\/|$)/;

const PROC_MAPS_RE = /^\/proc\/(?:self|\d+)\/maps$/;
const PROC_SMAPS_RE = /^\/proc\/(?:self|\d+)\/smaps$/;
const PROC_MOUNTS_RE = /^\/proc\/(?:mounts|(?:self|\d+)\/(?:mounts|mountinfo))$/;
const PROC_STATUS_RE = /^\/proc\/(?:self|\d+)(?:\/task\/\d+)?\/status$/;
const PROC_TASK_COMM_RE = /^\/proc\/(?:self|\d+)\/task\/\d+\/comm$/;
const PROC_NET_TCP_RE = /^\/proc\/net\/tcp6?$/;

const SMAPS_HEADER_RE = /^[0-9a-fA-F]+-[0-9a-fA-F]+\s/;
const MAPS_FILTER_RE =
  /frida|gum-js-loop|gmain|linjector|re\.frida\.server|magisk|kernelsu|ksud|lsposed|riru|zygisk|edxposed|memfd:frida|\/data\/local\/tmp\/.*\.so/i;
const MOUNTS_FILTER_RE =
  /magisk|kernelsu|ksud|\bksu\b|\/data\/adb|apatch|zygisk|frida|overlay.*\s\/(?:system|vendor|product|odm)\b|\s\/(?:system|vendor|product|odm)(?:\/|\s).*-\s+overlay\b/i;
const STATUS_TRACER_RE = /^TracerPid:\s*\d+/gm;
const STATUS_FRIDA_NAME_RE =
  /^Name:\s*(?:gmain|gdbus|gum-js-loop|pool-frida|.*frida.*)$/gim;
const FRIDA_THREAD_NAME_RE = /^(?:gmain|gdbus|gum-js-loop|pool-frida)$|frida/i;
const NET_TCP_FRIDA_PORT_RE = /:69a[23]\b/i;
const READLINK_SUSPICIOUS_RE =
  /frida-agent|frida-server|frida-gadget|frida-helper|re\.frida\.server|memfd:frida|\/data\/local\/tmp\/frida|linjector|gum-js-loop|magisk|kernelsu|ksud|\/data\/adb\/(?:magisk|ksu|apatch)/i;

const SHELL_BIN_NAMES: ReadonlySet<string> = new Set<string>(["sh", "ash", "bash", "dash"]);
const PROBED_WHICH_TARGETS: ReadonlySet<string> = new Set<string>([
  "su",
  "daemonsu",
  "magisk",
  "magisk64",
  "magisk32",
  "ksud",
  "busybox",
  "apd",
  "frida-server",
  "frida",
]);

const MOUNT_GREP_ROOT_RE =
  /^\s*(?:(?:\/[^\s|]*\/)?mount|(?:\/[^\s|]*\/)?cat\s+\/proc\/(?:self|\d+)\/(?:mounts|mountinfo)|(?:\/[^\s|]*\/)?cat\s+\/proc\/mounts)\b[^|]*\|\s*(?:\/[^\s|]*\/)?(?:e?grep|awk|sed)\b[^\n]*?(?:magisk|ksu|kernelsu|ksud|overlay|\/data\/adb|apatch|zygisk|frida|\bsu\b)/i;

const MAPS_GREP_RE =
  /^\s*(?:\/[^\s|]*\/)?cat\s+\/proc\/(?:self|\d+)\/(?:maps|smaps)\b[^|]*\|\s*(?:\/[^\s|]*\/)?(?:e?grep|awk)\b[^\n]*?(?:frida|gum-js-loop|gmain|linjector|magisk|ksu|kernelsu|zygisk)/i;

const TRAILING_OR_TRUE_RE = /\s*\|\|\s*(?:true|:)\s*$/;
const SHELL_REDIR_RE =
  /(?:^|\s)(?:\d*>&\d+|\d*&?>>?\s*\S+|<\s*\S+)(?=\s|$)/g;

function matchesExactOrPrefix(normPath: string, prefix: string): boolean {
  return normPath === prefix || normPath.startsWith(prefix + "/");
}

function pathBasename(normPath: string): string {
  const idx = normPath.lastIndexOf("/");
  return idx >= 0 ? normPath.slice(idx + 1) : normPath;
}

export function normalizePath(rawPath: string): string {
  if (!rawPath) return "";
  if (
    !rawPath.includes("/.") &&
    !rawPath.includes("//") &&
    (rawPath.length <= 1 || !rawPath.endsWith("/")) &&
    rawPath !== "." &&
    rawPath !== ".."
  ) {
    return rawPath;
  }

  const isAbs = rawPath.charCodeAt(0) === 0x2f;
  const rawParts = rawPath.split("/");
  const stack: string[] = [];

  for (let i = 0; i < rawParts.length; i++) {
    const seg = rawParts[i];
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (stack.length > 0 && stack[stack.length - 1] !== "..") {
        stack.pop();
      } else if (!isAbs) {
        stack.push("..");
      }
    } else {
      stack.push(seg);
    }
  }

  if (isAbs) {
    return "/" + stack.join("/");
  }
  return stack.length > 0 ? stack.join("/") : ".";
}

export function isHiddenRootPackage(
  pkg: string,
  selfPkg?: string | null
): boolean {
  if (!pkg) return false;
  if (selfPkg && pkg === selfPkg) return false;
  return HIDDEN_ROOT_PACKAGES.has(pkg);
}

export function isCandidateRootParentDir(dirPath: string): boolean {
  if (!dirPath) return false;
  const norm = normalizePath(dirPath);
  if (CANDIDATE_ROOT_PARENT_DIRS.has(norm)) return true;
  return /^\/data\/user(?:_de)?\/\d+$/.test(norm);
}

export function isHiddenRootOrFridaPath(
  path: string,
  selfPkg?: string | null
): HiddenPathMatch | null {
  if (!path || !FAST_PATH_PRECHECK_RE.test(path)) {
    return null;
  }

  const norm = normalizePath(path);
  if (!norm) return null;

  // Never hide /proc/* or /sys/* paths here (handled separately by proc_masking).
  if (
    norm === "/proc" ||
    norm.startsWith("/proc/") ||
    norm === "/sys" ||
    norm.startsWith("/sys/")
  ) {
    return null;
  }

  // 1. Manager app data directories FIRST (/data/data/<pkg>, /data/user/<n>/<pkg>, /data/user_de/<n>/<pkg>)
  // so normal app files (e.g., /data/user/0/com.example.app/files/frida-server-docs.txt) are never falsely hidden.
  const pkgMatch = DATA_PKG_RE.exec(norm);
  if (pkgMatch !== null) {
    const pkg = pkgMatch[1];
    if (isHiddenRootPackage(pkg, selfPkg)) {
      return { kind: "root-probe", reason: "root-manager-data-dir" };
    }
    return null;
  }

  // 2. Frida artifacts under /data/local/tmp or Frida binary basenames
  for (let i = 0; i < EXACT_OR_PREFIX_FRIDA_PATHS.length; i++) {
    if (matchesExactOrPrefix(norm, EXACT_OR_PREFIX_FRIDA_PATHS[i])) {
      return { kind: "frida-probe", reason: "frida-path" };
    }
  }
  if (norm.startsWith("/data/local/tmp/frida-")) {
    return { kind: "frida-probe", reason: "frida-tmp-artifact" };
  }
  const base = pathBasename(norm);
  const lowerBase = base.toLowerCase();
  if (
    lowerBase.startsWith("frida-server") ||
    lowerBase.startsWith("frida-agent") ||
    lowerBase.startsWith("frida-gadget") ||
    lowerBase.startsWith("frida-helper") ||
    lowerBase === "re.frida.server" ||
    lowerBase.includes("linjector")
  ) {
    return { kind: "frida-probe", reason: "frida-binary" };
  }

  // 3. Exact or prefix root artifacts
  for (let i = 0; i < EXACT_OR_PREFIX_ROOT_PATHS.length; i++) {
    if (matchesExactOrPrefix(norm, EXACT_OR_PREFIX_ROOT_PATHS[i])) {
      return { kind: "root-probe", reason: "root-artifact-path" };
    }
  }

  // 4. Known root binary basenames under standard/root directories
  if (ROOT_BINARY_BASENAMES.has(base)) {
    if (norm === "/" + base) {
      return { kind: "root-probe", reason: "root-binary" };
    }
    for (let i = 0; i < STANDARD_ROOT_BIN_DIR_PREFIXES.length; i++) {
      if (norm.startsWith(STANDARD_ROOT_BIN_DIR_PREFIXES[i])) {
        return { kind: "root-probe", reason: "root-binary" };
      }
    }
  }

  return null;
}

export function sanitizeBuildFingerprint(fingerprint: string): string {
  if (!fingerprint) return fingerprint;
  return fingerprint
    .replace(/test-keys/g, "release-keys")
    .replace(/:userdebug\//g, ":user/")
    .replace(/:eng\//g, ":user/");
}

export function classifySensitiveProcPath(
  path: string
): SensitiveProcKind | null {
  if (!path || !path.includes("proc")) {
    return null;
  }
  const norm = normalizePath(path);
  if (!norm.startsWith("/proc/")) return null;

  if (PROC_MAPS_RE.test(norm)) return "maps";
  if (PROC_SMAPS_RE.test(norm)) return "smaps";
  if (PROC_MOUNTS_RE.test(norm)) return "mounts";
  if (PROC_STATUS_RE.test(norm)) return "status";
  if (PROC_TASK_COMM_RE.test(norm)) return "task_comm";
  if (PROC_NET_TCP_RE.test(norm)) return "net_tcp";
  return null;
}

function filterLines(text: string, dropRe: RegExp): string {
  if (!text) return text;
  const hasTrailingNewline = text.endsWith("\n");
  const lines = text.split("\n");
  if (hasTrailingNewline) {
    lines.pop();
  }
  const kept: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!dropRe.test(line)) {
      kept.push(line);
    }
  }
  if (kept.length === 0) return "";
  return hasTrailingNewline ? kept.join("\n") + "\n" : kept.join("\n");
}

function filterSmapsBlocks(text: string): string {
  if (!text) return text;
  const hasTrailingNewline = text.endsWith("\n");
  const lines = text.split("\n");
  if (hasTrailingNewline) {
    lines.pop();
  }
  const kept: string[] = [];
  let skipBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (SMAPS_HEADER_RE.test(line)) {
      skipBlock = MAPS_FILTER_RE.test(line);
    }
    if (!skipBlock) {
      kept.push(line);
    }
  }
  if (kept.length === 0) return "";
  return hasTrailingNewline ? kept.join("\n") + "\n" : kept.join("\n");
}

export function filterProcContent(
  kind: SensitiveProcKind,
  text: string
): string {
  if (!text) return text;
  switch (kind) {
    case "maps":
      return filterLines(text, MAPS_FILTER_RE);
    case "smaps":
      return filterSmapsBlocks(text);
    case "mounts":
      return filterLines(text, MOUNTS_FILTER_RE);
    case "status":
      return text
        .replace(STATUS_TRACER_RE, "TracerPid:\t0")
        .replace(STATUS_FRIDA_NAME_RE, "Name:\tBinder:0_0");
    case "task_comm": {
      const trimmed = text.trim();
      if (FRIDA_THREAD_NAME_RE.test(trimmed)) {
        return "Binder:0_0\n";
      }
      return text;
    }
    case "net_tcp":
      return filterLines(text, NET_TCP_FRIDA_PORT_RE);
    default:
      return text;
  }
}

export function isFridaThreadName(name: string): boolean {
  if (!name) return false;
  return FRIDA_THREAD_NAME_RE.test(name.trim());
}

function isPathOwnedBySelfPkg(normTarget: string, selfPkg: string): boolean {
  const pkgMatch = DATA_PKG_RE.exec(normTarget);
  if (pkgMatch !== null && pkgMatch[1] === selfPkg) {
    return true;
  }
  if (normTarget.startsWith("/data/app/")) {
    const segments = normTarget.split("/");
    const dashPrefix = selfPkg + "-";
    for (let i = 3; i < segments.length; i++) {
      const seg = segments[i];
      if (seg === selfPkg || seg.startsWith(dashPrefix)) {
        return true;
      }
    }
  }
  return false;
}

export function isSuspiciousReadlinkTarget(
  target: string,
  selfPkg?: string | null
): boolean {
  if (!target) return false;
  if (selfPkg && selfPkg.length > 0) {
    const norm = normalizePath(target);
    if (isPathOwnedBySelfPkg(norm, selfPkg)) {
      return false;
    }
  }
  return READLINK_SUSPICIOUS_RE.test(target);
}

function tokenizeSimpleShellCommand(expr: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function classifyDirectTokens(
  tokens: string[],
  detail: string
): ShellProbeAction | null {
  if (tokens.length === 0) return null;
  const bin = pathBasename(normalizePath(tokens[0]));

  if (bin === "su" || bin === "daemonsu") {
    return { action: "throw-enoent", kind: "root-probe", detail };
  }

  if (bin === "which" || bin === "type") {
    for (let i = 1; i < tokens.length; i++) {
      const arg = tokens[i];
      if (!arg || arg.startsWith("-")) continue;
      const target = pathBasename(normalizePath(arg)).toLowerCase();
      if (PROBED_WHICH_TARGETS.has(target)) {
        return {
          action: "exit-1",
          kind: target.includes("frida") ? "frida-probe" : "root-probe",
          detail,
        };
      }
    }
    return null;
  }

  if (bin === "command" && tokens.length >= 3 && tokens[1] === "-v") {
    const target = pathBasename(normalizePath(tokens[2])).toLowerCase();
    if (PROBED_WHICH_TARGETS.has(target)) {
      return {
        action: "exit-1",
        kind: target.includes("frida") ? "frida-probe" : "root-probe",
        detail,
      };
    }
    return null;
  }

  if (bin === "mount" && tokens.length === 1) {
    return { action: "filter-mount", kind: "root-probe", detail };
  }

  if (bin === "getprop" && tokens.length === 2) {
    const key = tokens[1];
    const spoofed = SPOOFED_SYSTEM_PROPERTIES[key];
    if (spoofed !== undefined) {
      return {
        action: "echo-prop",
        value: spoofed,
        kind: "root-probe",
        detail,
      };
    }
    return null;
  }

  return null;
}

function classifyShellExpression(
  expr: string,
  detail: string
): ShellProbeAction | null {
  const trimmed = expr.trim();
  if (!trimmed) return null;

  // Mount greps for root/Frida tokens must return exit-1 (empty stdout + exit code 1).
  if (MOUNT_GREP_ROOT_RE.test(trimmed)) {
    const isFrida = /\bfrida\b/i.test(trimmed) && !/\b(?:magisk|ksu|kernelsu|ksud|su)\b/i.test(trimmed);
    return {
      action: "exit-1",
      kind: isFrida ? "frida-probe" : "root-probe",
      detail,
    };
  }

  if (MAPS_GREP_RE.test(trimmed)) {
    return {
      action: "exit-1",
      kind: "frida-probe",
      detail,
    };
  }

  // Strip optional trailing "|| true" / "|| :" fallback and standalone shell redirections
  // (e.g., "2>/dev/null", ">/dev/null", "2>&1") before checking for composite operators.
  let simpleExpr = trimmed.replace(TRAILING_OR_TRUE_RE, "").trim();
  for (let pass = 0; pass < 3; pass++) {
    const next = simpleExpr.replace(SHELL_REDIR_RE, " ").trim();
    if (next === simpleExpr) break;
    simpleExpr = next;
  }

  // If the expression still contains pipes or command chains other than handled above,
  // avoid breaking unrelated composite shell pipelines.
  if (!simpleExpr || /[|;&`\n]/.test(simpleExpr)) {
    return null;
  }

  const tokens = tokenizeSimpleShellCommand(simpleExpr);
  return classifyDirectTokens(tokens, detail);
}

export function classifyShellProbe(argv: string[]): ShellProbeAction | null {
  if (!Array.isArray(argv) || argv.length === 0) {
    return null;
  }

  const cleaned: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const s = argv[i];
    if (typeof s === "string" && s.length > 0) {
      cleaned.push(s);
    }
  }
  if (cleaned.length === 0) return null;

  const detail = cleaned.join(" ");

  // Single-string command (e.g., from libc!popen / libc!system or Runtime.exec(String))
  if (cleaned.length === 1) {
    return classifyShellExpression(cleaned[0], detail);
  }

  // Shell-wrapped invocations: ["sh", "-c", "<expr>"], ["/system/bin/sh", "-c", "<expr>"],
  // or ["toybox", "sh", "-c", "<expr>"]
  const firstBin = pathBasename(normalizePath(cleaned[0]));
  if (SHELL_BIN_NAMES.has(firstBin)) {
    for (let i = 1; i < cleaned.length - 1; i++) {
      if (cleaned[i] === "-c" || cleaned[i] === "-lc") {
        return classifyShellExpression(cleaned[i + 1], detail);
      }
    }
  } else if (
    (firstBin === "toybox" || firstBin === "busybox") &&
    cleaned.length >= 4 &&
    SHELL_BIN_NAMES.has(pathBasename(normalizePath(cleaned[1]))) &&
    cleaned[2] === "-c"
  ) {
    return classifyShellExpression(cleaned[3], detail);
  }

  return classifyDirectTokens(cleaned, detail);
}
