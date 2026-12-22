import { classifyPathProbe } from "../common/probes";
import type { FileOpenObserver } from "../profiles/file";
import {
  decodeUtf8Bytes,
  emitDetection,
  emitWarning,
  encodeUtf8Bytes,
  enterInternalFsBypass,
  findNativeExport,
  isDisposed,
  isFridaInternalCaller,
  isInternalFsBypass,
  leaveInternalFsBypass,
  registerTeardown,
  safeReadBytesFast,
  safeReadCStringFast,
  safeStr,
} from "../common/runtime";
import {
  FAKE_MISSING_PATH,
  getFakeMissingPathPtr,
  isPlausibleUserPtr,
  maybeHiddenPathPtr,
} from "./filesystem";
import {
  getCachedSelfPackageName,
  setCachedSelfPackageName,
} from "./packages";
import {
  SensitiveProcKind,
  classifySensitiveProcPath,
  filterProcContent,
  isFridaThreadName,
  isHiddenRootOrFridaPath,
  isSuspiciousReadlinkTarget,
} from "./paths";

const AF_UNIX = 1;
const AF_INET = 2;
const AF_INET6 = 10;
const FRIDA_PORTS = new Set<number>([27042, 27043]);

const O_ACCMODE = 0x3;
const O_RDONLY = 0x0;
const O_RDWR = 0x2;
const O_CREAT = 0x40;
const O_TRUNC = 0x200;
const O_DIRECTORY_ARM64 = 0x4000;
const O_DIRECTORY_X86 = 0x10000;
const O_CLOEXEC = 0x80000;
const O_PATH = 0x200000;
const MFD_CLOEXEC = 1;
const AT_FDCWD = -100;
const SEEK_SET = 0;
const EINTR = 4;
const ENOENT = 2;
const PTRACE_TRACEME = 0;

const MAX_PATH_READ_BYTES = 512;
const PROC_READ_CHUNK_BYTES = 16384;
const PROC_READ_MAX_BYTES = 4 * 1024 * 1024;
const MAX_IO_ITERATIONS = 4096;
const MAX_CMDLINE_READ_ATTEMPTS = 8;

// Module-scoped static allocations so Frida GC never collects them while attached.
let negOnePtr: NativePointer | null = null;
let memfdNamePtr: NativePointer | null = null;
let cmdlinePathPtr: NativePointer | null = null;
let fakeInetAddrPtr: NativePointer | null = null;
let fakeInet6AddrPtr: NativePointer | null = null;
let fakeUnixAddrPtr: NativePointer | null = null;
let fakeUnixAddrLen = 0;

let fallbackFileSeq = 0;
let cmdlineReadAttempts = 0;
let procMaskingArmed = true;

export function setProcMaskingArmed(armed: boolean): void {
  procMaskingArmed = armed;
}

function toNum(v: any): number {
  if (typeof v === "number") return v;
  if (v !== null && v !== undefined && typeof v.toNumber === "function") {
    return v.toNumber();
  }
  return Number(v);
}

function initStaticAllocations(): void {
  if (negOnePtr === null) {
    // QuickJS rejects negative numbers in ptr(); bitwise NOT of 0 yields all-ones (-1).
    negOnePtr = ptr(0).not();
  }
  if (memfdNamePtr === null) {
    memfdNamePtr = Memory.allocUtf8String("proc_view");
  }
  if (cmdlinePathPtr === null) {
    cmdlinePathPtr = Memory.allocUtf8String("/proc/self/cmdline");
  }
  if (fakeInetAddrPtr === null) {
    // struct sockaddr_in: AF_INET (2), port 1 (network byte order), 127.0.0.1
    const buf = new Uint8Array(16);
    buf[0] = AF_INET & 0xff;
    buf[1] = (AF_INET >> 8) & 0xff;
    buf[2] = 0x00;
    buf[3] = 0x01;
    buf[4] = 127;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 1;
    fakeInetAddrPtr = Memory.alloc(16);
    fakeInetAddrPtr.writeByteArray(buf.buffer);
  }
  if (fakeInet6AddrPtr === null) {
    // struct sockaddr_in6: AF_INET6 (10), port 1, ::1
    const buf = new Uint8Array(28);
    buf[0] = AF_INET6 & 0xff;
    buf[1] = (AF_INET6 >> 8) & 0xff;
    buf[2] = 0x00;
    buf[3] = 0x01;
    buf[23] = 1;
    fakeInet6AddrPtr = Memory.alloc(28);
    fakeInet6AddrPtr.writeByteArray(buf.buffer);
  }
  if (fakeUnixAddrPtr === null) {
    // struct sockaddr_un: AF_UNIX (1) + "/system/bin/__fs_absent__\0"
    const pathBytes = encodeUtf8Bytes("/system/bin/__fs_absent__");
    const totalLen = 2 + pathBytes.length + 1;
    const buf = new Uint8Array(110);
    buf[0] = AF_UNIX & 0xff;
    buf[1] = (AF_UNIX >> 8) & 0xff;
    buf.set(pathBytes, 2);
    buf[2 + pathBytes.length] = 0;
    fakeUnixAddrPtr = Memory.alloc(110);
    fakeUnixAddrPtr.writeByteArray(buf.buffer);
    fakeUnixAddrLen = totalLen;
  }
}

function formatIpv6(bytes: Uint8Array): string {
  let isIpv4Mapped = true;
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) {
      isIpv4Mapped = false;
      break;
    }
  }
  if (isIpv4Mapped && bytes[10] === 0xff && bytes[11] === 0xff) {
    return `::ffff:${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
  }

  let isLoopback = true;
  for (let i = 0; i < 15; i++) {
    if (bytes[i] !== 0) {
      isLoopback = false;
      break;
    }
  }
  if (isLoopback && bytes[15] === 1) {
    return "::1";
  }

  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    const val = (bytes[i] << 8) | bytes[i + 1];
    groups.push(val.toString(16));
  }
  return groups.join(":");
}

function isLoopbackHost(host: string): boolean {
  return (
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "::ffff:127.0.0.1"
  );
}

function procDetectionKind(procKind: SensitiveProcKind): string {
  switch (procKind) {
    case "maps":
    case "smaps":
    case "task_comm":
    case "net_tcp":
    case "net_unix":
      return "frida-probe";
    case "mounts":
      return "root-probe";
    case "status":
      return "anti-debug-probe";
  }
}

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

function startsWithProcOrDoubleSlash(pathPtr: NativePointer): boolean {
  if (!isPlausibleUserPtr(pathPtr)) return false;
  const b0 = pathPtr.readU8();
  if (b0 !== 0x2f) return false; // '/'
  const b1 = pathPtr.add(1).readU8();
  if (b1 === 0x2f || b1 === 0x2e) return true; // '//', '/./', '/../' -> fall through to normalizePath
  if (b1 !== 0x70) return false; // 'p'
  if (pathPtr.add(2).readU8() !== 0x72) return false; // 'r'
  if (pathPtr.add(3).readU8() !== 0x6f) return false; // 'o'
  if (pathPtr.add(4).readU8() !== 0x63) return false; // 'c'
  return pathPtr.add(5).readU8() === 0x2f; // '/'
}

function shouldInspectReadlinkPath(pathPtr: NativePointer): boolean {
  if (!isPlausibleUserPtr(pathPtr)) return false;
  if (startsWithProcOrDoubleSlash(pathPtr)) return true;
  const b0 = pathPtr.readU8();
  if (b0 !== 0x2f) return false; // Must be absolute
  const b1 = pathPtr.add(1).readU8();
  if (b1 === 0) return false;
  // Fast-skip common high-volume startup symlink roots (/apex/, /vendor/, /odm/, /product/, /data/app/, /system/lib, /system/framework)
  if (b1 === 0x61 || b1 === 0x76 || b1 === 0x6f || b1 === 0x70) {
    return false;
  }
  if (
    b1 === 0x64 && // 'd'
    pathPtr.add(2).readU8() === 0x61 && // 'a'
    pathPtr.add(3).readU8() === 0x74 && // 't'
    pathPtr.add(4).readU8() === 0x61 && // 'a'
    pathPtr.add(5).readU8() === 0x2f && // '/'
    pathPtr.add(6).readU8() === 0x61 && // 'a'
    pathPtr.add(7).readU8() === 0x70 && // 'p'
    pathPtr.add(8).readU8() === 0x70 && // 'p'
    pathPtr.add(9).readU8() === 0x2f // '/'
  ) {
    return false;
  }
  const rawPath = safeReadCStringFast(pathPtr, MAX_PATH_READ_BYTES);
  if (!rawPath) return false;
  if (rawPath.includes("/proc/")) return true;
  return isHiddenRootOrFridaPath(rawPath, getCachedSelfPackageName()) !== null;
}

export function installProcMaskingNativeHooks(options?: {
  fileOpenObserver?: FileOpenObserver;
}): void {
  initStaticAllocations();
  const fridaJsThreadId = Process.getCurrentThreadId();
  const fileOpenObserver = options?.fileOpenObserver;
  const missingPathPtr = getFakeMissingPathPtr();

  const readAddr = findNativeExport(["libc.so"], "read");
  const writeAddr = findNativeExport(["libc.so"], "write");
  const lseekAddr = findNativeExport(["libc.so"], "lseek");
  const closeAddr = findNativeExport(["libc.so"], "close");
  const unlinkAddr = findNativeExport(["libc.so"], "unlink");
  const errnoAddr = findNativeExport(["libc.so"], "__errno");
  const memfdCreateAddr = findNativeExport(["libc.so"], "memfd_create");
  const rawOpenatAddr = findNativeExport(["libc.so"], "openat");
  const rawOpenAddr = findNativeExport(["libc.so"], "open");

  const readFn =
    readAddr !== null
      ? new NativeFunction(readAddr, "long", ["int", "pointer", "ulong"])
      : null;
  const writeFn =
    writeAddr !== null
      ? new NativeFunction(writeAddr, "long", ["int", "pointer", "ulong"])
      : null;
  const lseekFn =
    lseekAddr !== null
      ? new NativeFunction(lseekAddr, "long", ["int", "long", "int"])
      : null;
  const closeFn =
    closeAddr !== null ? new NativeFunction(closeAddr, "int", ["int"]) : null;
  const unlinkFn =
    unlinkAddr !== null
      ? new NativeFunction(unlinkAddr, "int", ["pointer"])
      : null;
  const errnoFn =
    errnoAddr !== null ? new NativeFunction(errnoAddr, "pointer", []) : null;
  const memfdCreateFn =
    memfdCreateAddr !== null
      ? new NativeFunction(memfdCreateAddr, "int", ["pointer", "uint"])
      : null;
  const openatFn =
    rawOpenatAddr !== null
      ? new NativeFunction(rawOpenatAddr, "int", ["int", "pointer", "int", "uint"])
      : null;
  const openFn =
    rawOpenAddr !== null
      ? new NativeFunction(rawOpenAddr, "int", ["pointer", "int", "uint"])
      : null;

  const getErrno = (): number => {
    if (errnoFn === null) return 0;
    try {
      const p = errnoFn() as NativePointer;
      return p.isNull() ? 0 : p.readS32();
    } catch {
      return 0;
    }
  };

  const setErrno = (code: number): void => {
    if (errnoFn === null) return;
    try {
      const p = errnoFn() as NativePointer;
      if (!p.isNull()) {
        p.writeS32(code);
      }
    } catch {
      // Ignore errno write failures.
    }
  };

  // Lazily resolve app package name from /proc/self/cmdline when called inside internal FS bypass.
  // Retries on early-spawn empty or "<pre-initialized>" cmdline until Zygote specializes the process.
  const resolveSelfPkgNative = (): string | null => {
    const cached = getCachedSelfPackageName();
    if (cached !== null) return cached;
    if (cmdlineReadAttempts >= MAX_CMDLINE_READ_ATTEMPTS) return null;
    if (readFn === null || closeFn === null || cmdlinePathPtr === null) {
      return null;
    }
    cmdlineReadAttempts += 1;
    let fd = -1;
    try {
      if (openatFn !== null) {
        fd = toNum(openatFn(AT_FDCWD, cmdlinePathPtr, O_RDONLY | O_CLOEXEC, 0));
      } else if (openFn !== null) {
        fd = toNum(openFn(cmdlinePathPtr, O_RDONLY | O_CLOEXEC, 0));
      }
      if (fd < 0) return null;
      const buf = Memory.alloc(256);
      const n = toNum(readFn(fd, buf, 255));
      if (n <= 0) return null;
      const raw = safeReadBytesFast(buf, Math.min(n, 255)).trim();
      if (!raw || raw === "<pre-initialized>") {
        return null;
      }
      const base = raw.split(":")[0].trim();
      if (/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/.test(base)) {
        setCachedSelfPackageName(base);
        return base;
      }
      // Non-package native binary name; no need to keep retrying.
      cmdlineReadAttempts = MAX_CMDLINE_READ_ATTEMPTS;
    } catch {
      // Best-effort only.
    } finally {
      if (fd >= 0) {
        try {
          closeFn(fd);
        } catch {
          // Ignore close failure.
        }
      }
    }
    return null;
  };

  const readAllBounded = (
    fd: number
  ): { bytes: Uint8Array; reachedEof: boolean } | null => {
    if (readFn === null) return null;
    const chunkBuf = Memory.alloc(PROC_READ_CHUNK_BYTES);
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    let reachedEof = false;

    for (let iter = 0; iter < MAX_IO_ITERATIONS; iter++) {
      const remaining = PROC_READ_MAX_BYTES - totalBytes;
      if (remaining <= 0) break;
      const toRead = Math.min(PROC_READ_CHUNK_BYTES, remaining);
      const n = toNum(readFn(fd, chunkBuf, toRead));
      if (n === 0) {
        reachedEof = true;
        break;
      }
      if (n < 0) {
        if (getErrno() === EINTR) {
          continue;
        }
        return null;
      }
      const ab = chunkBuf.readByteArray(n);
      if (ab === null) return null;
      chunks.push(new Uint8Array(ab));
      totalBytes += n;
    }

    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (let i = 0; i < chunks.length; i++) {
      merged.set(chunks[i], offset);
      offset += chunks[i].length;
    }
    return { bytes: merged, reachedEof };
  };

  const writeAllBounded = (fd: number, data: Uint8Array): boolean => {
    if (writeFn === null) return false;
    if (data.length === 0) return true;

    const writeBuf = Memory.alloc(data.length);
    // Always pass an exact-sized ArrayBuffer (never a larger backing buffer of a subarray view).
    const exactAb =
      data.byteOffset === 0 && data.byteLength === data.buffer.byteLength
        ? data.buffer
        : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
    writeBuf.writeByteArray(exactAb);
    let written = 0;

    for (let iter = 0; iter < MAX_IO_ITERATIONS && written < data.length; iter++) {
      const n = toNum(
        writeFn(fd, written === 0 ? writeBuf : writeBuf.add(written), data.length - written)
      );
      if (n < 0) {
        if (getErrno() === EINTR) {
          continue;
        }
        return false;
      }
      if (n === 0) {
        return false;
      }
      written += n;
    }

    return written === data.length;
  };

  const createReplacementFd = (callerFlags: number, tid: number): number => {
    const cloexec = (callerFlags & O_CLOEXEC) !== 0;

    // 1. Primary: memfd_create
    if (memfdCreateFn !== null && memfdNamePtr !== null) {
      try {
        const mfd = toNum(
          memfdCreateFn(memfdNamePtr, cloexec ? MFD_CLOEXEC : 0)
        );
        if (mfd >= 0) {
          return mfd;
        }
      } catch {
        // Fall through to unlinked cache-file fallback.
      }
    }

    // 2. Fallback: unlinked app-private cache file (zero leftover files on disk)
    const pkg = resolveSelfPkgNative();
    if (pkg !== null && unlinkFn !== null && (openatFn !== null || openFn !== null)) {
      try {
        fallbackFileSeq = (fallbackFileSeq + 1) & 0x7fffffff;
        const tmpPath = `/data/user/0/${pkg}/cache/.fs_pv_${tid}_${fallbackFileSeq}`;
        const tmpPathPtr = Memory.allocUtf8String(tmpPath);
        const openFlags =
          O_RDWR | O_CREAT | O_TRUNC | (cloexec ? O_CLOEXEC : 0);
        const fd =
          openatFn !== null
            ? toNum(openatFn(AT_FDCWD, tmpPathPtr, openFlags, 0o600))
            : toNum(openFn!(tmpPathPtr, openFlags, 0o600));
        if (fd >= 0) {
          // Immediately unlink while keeping fd open so zero files remain even on crash.
          try {
            unlinkFn(tmpPathPtr);
          } catch {
            // Best-effort unlink.
          }
          return fd;
        }
      } catch {
        // Fall through.
      }
    }

    return -1;
  };

  // =========================================================================
  // 1. Filtered /proc fd substitution on open / openat / __open_2 / __openat_2
  // =========================================================================
  let procWarnCount = 0;
  const emitProcWarning = (msg: string): void => {
    if (procWarnCount >= 12) return;
    procWarnCount += 1;
    emitWarning(msg);
  };

  if (readFn !== null && writeFn !== null && lseekFn !== null && closeFn !== null) {
    const seenOpenAddrs = new Set<string>();
    const activeOpenDepth = new Map<number, number>();
    const pendingProcOpens = new Map<
      number,
      {
        targetName: string;
        procKind: SensitiveProcKind;
        procPath: string;
        procFlags: number;
        procApi: "libc.open" | "libc.openat";
      }
    >();

    registerTeardown(() => {
      activeOpenDepth.clear();
      pendingProcOpens.clear();
    });

    const openTargets: ReadonlyArray<{
      name: string;
      pathIdx: number;
      flagsIdx: number;
      apiName: "libc.open" | "libc.openat";
      observeFileEvent: boolean;
    }> = [
      { name: "open", pathIdx: 0, flagsIdx: 1, apiName: "libc.open", observeFileEvent: true },
      { name: "open64", pathIdx: 0, flagsIdx: 1, apiName: "libc.open", observeFileEvent: true },
      { name: "__open_2", pathIdx: 0, flagsIdx: 1, apiName: "libc.open", observeFileEvent: true },
      { name: "openat", pathIdx: 1, flagsIdx: 2, apiName: "libc.openat", observeFileEvent: true },
      { name: "openat64", pathIdx: 1, flagsIdx: 2, apiName: "libc.openat", observeFileEvent: true },
      { name: "__openat", pathIdx: 1, flagsIdx: 2, apiName: "libc.openat", observeFileEvent: true },
      { name: "__openat_2", pathIdx: 1, flagsIdx: 2, apiName: "libc.openat", observeFileEvent: true },
    ];

    for (const target of openTargets) {
      const addr = findNativeExport(["libc.so"], target.name);
      if (addr === null) continue;
      const addrKey = addr.toString();
      if (seenOpenAddrs.has(addrKey)) continue;
      seenOpenAddrs.add(addrKey);

      const { pathIdx, flagsIdx, apiName, observeFileEvent } = target;

      try {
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
            const prevDepth = activeOpenDepth.get(tid) ?? 0;
            activeOpenDepth.set(tid, prevDepth + 1);
            this._enteredOpenDepth = true;
            if (prevDepth > 0) return;
            try {
              const pathPtr = args[pathIdx];
              if (!isPlausibleUserPtr(pathPtr)) return;
              const procFlags = args[flagsIdx] ? args[flagsIdx].toInt32() : 0;

              const shouldObserve =
                observeFileEvent && fileOpenObserver !== undefined;
              const maybeHidden = maybeHiddenPathPtr(pathPtr);
              const isReadOnlyRegular =
                (procFlags & O_ACCMODE) === O_RDONLY &&
                (procFlags & (O_PATH | O_DIRECTORY_ARM64 | O_DIRECTORY_X86)) === 0;
              const maybeProc =
                procMaskingArmed &&
                tid !== fridaJsThreadId &&
                !pendingProcOpens.has(tid) &&
                isReadOnlyRegular &&
                startsWithProcOrDoubleSlash(pathPtr);

              if (!shouldObserve && !maybeHidden && !maybeProc) {
                return;
              }

              // Read path ONCE per call without scanning /proc/self/maps.
              const rawPath = safeReadCStringFast(pathPtr, MAX_PATH_READ_BYTES);
              if (!rawPath || rawPath === FAKE_MISSING_PATH) return;

              // 1. Run observe-only file profile listener FIRST on unmodified path arguments.
              if (shouldObserve) {
                try {
                  fileOpenObserver!(apiName, rawPath, procFlags);
                } catch {
                  // Observe-only.
                }
              }

              // 2. Layer 1 filesystem hiding for hidden root/Frida paths on open/openat aliases.
              if (maybeHidden) {
                const hidden = isHiddenRootOrFridaPath(
                  rawPath,
                  getCachedSelfPackageName()
                );
                if (hidden !== null) {
                  emitDetection(hidden.kind, apiName, rawPath);
                  args[pathIdx] = missingPathPtr;
                  return;
                }
              }

              // 3. Layer 4 /proc fd substitution (skip during frida-java-bridge bootstrap,
              //    Frida's own JS thread, nested opens, and non-read-only/O_PATH/O_DIRECTORY opens).
              if (!maybeProc) return;

              const procKind = classifySensitiveProcPath(rawPath);
              if (procKind === null) return;

              pendingProcOpens.set(tid, {
                targetName: target.name,
                procKind,
                procPath: rawPath,
                procFlags,
                procApi: apiName,
              });
            } catch (err) {
              emitProcWarning(
                `proc_masking onEnter(${target.name}) error: ${safeStr(err, 160)}`
              );
            }
          },
          onLeave(retval) {
            const tid = this.threadId;
            if (this._enteredFridaBypass === true) {
              leaveInternalFsBypass(tid);
              return;
            }
            if (this._enteredOpenDepth === true) {
              const depth = activeOpenDepth.get(tid) ?? 0;
              if (depth <= 1) {
                activeOpenDepth.delete(tid);
              } else {
                activeOpenDepth.set(tid, depth - 1);
              }
            }
            const pending = pendingProcOpens.get(tid);
            if (pending === undefined || pending.targetName !== target.name) {
              return;
            }
            pendingProcOpens.delete(tid);
            try {
              if (isDisposed()) return;
              const origFd = retval.toInt32();
              if (origFd < 0) return;

              const { procKind, procPath, procFlags, procApi } = pending;

              // Emit factual detection verbatim before substituting the fd.
              emitDetection(procDetectionKind(procKind), procApi, procPath);

              enterInternalFsBypass(tid);
              try {
                const readResult = readAllBounded(origFd);
                if (readResult === null) {
                  emitProcWarning(
                    `proc_masking readAllBounded failed for ${safeStr(procPath, 96)} (errno=${getErrno()})`
                  );
                  try {
                    lseekFn(origFd, 0, SEEK_SET);
                  } catch {
                    // Best-effort rewind.
                  }
                  return;
                }

                const rawText = decodeUtf8Bytes(readResult.bytes);
                const filteredText = filterProcContent(procKind, rawText);
                if (readResult.reachedEof && filteredText === rawText) {
                  const seekRes = toNum(lseekFn(origFd, 0, SEEK_SET));
                  if (seekRes === 0) {
                    return;
                  }
                }
                const filteredBytes = encodeUtf8Bytes(filteredText);

                const newFd = createReplacementFd(procFlags, tid);
                if (newFd < 0) {
                  try {
                    lseekFn(origFd, 0, SEEK_SET);
                  } catch {
                    // Best-effort rewind.
                  }
                  emitProcWarning(
                    `Failed to allocate replacement fd for ${safeStr(procPath, 128)} (errno=${getErrno()}); keeping original fd.`
                  );
                  return;
                }

                if (!writeAllBounded(newFd, filteredBytes)) {
                  emitProcWarning(
                    `proc_masking writeAllBounded failed for ${safeStr(procPath, 96)} (len=${filteredBytes.length}, errno=${getErrno()})`
                  );
                  try {
                    closeFn(newFd);
                  } catch {
                    // Best-effort cleanup.
                  }
                  try {
                    lseekFn(origFd, 0, SEEK_SET);
                  } catch {
                    // Best-effort rewind.
                  }
                  return;
                }

                lseekFn(newFd, 0, SEEK_SET);
                closeFn(origFd);
                retval.replace(ptr(newFd));
              } finally {
                leaveInternalFsBypass(tid);
              }
            } catch (err) {
              emitProcWarning(
                `proc_masking onLeave(${target.name}, ${safeStr(pending.procPath, 96)}) error: ${safeStr(err, 160)}`
              );
            }
          },
        });
      } catch (err) {
        emitWarning(
          `Failed to attach proc masking on libc.${target.name}: ${safeStr(err, 180)}`
        );
      }
    }
  } else {
    emitWarning("Required libc I/O exports missing; /proc fd masking skipped.");
  }

  // =========================================================================
  // 2. Frida default port (27042/27043) & AF_UNIX socket masking on connect()
  // =========================================================================
  const connectAddr = findNativeExport(["libc.so"], "connect");
  if (connectAddr !== null) {
    try {
      Interceptor.attach(connectAddr, {
        onEnter(args) {
          if (isDisposed()) return;
          if (isFridaInternalCaller(this.returnAddress)) return;
          try {
            const addrPtr = args[1];
            const addrLen = args[2].toUInt32();
            if (!isPlausibleUserPtr(addrPtr) || addrLen < 2) return;

            const family = addrPtr.readU16();
            if (family === AF_INET && addrLen >= 8 && fakeInetAddrPtr !== null) {
              const port =
                (addrPtr.add(2).readU8() << 8) | addrPtr.add(3).readU8();
              if (!FRIDA_PORTS.has(port)) return;
              const host = `${addrPtr.add(4).readU8()}.${addrPtr.add(5).readU8()}.${addrPtr.add(6).readU8()}.${addrPtr.add(7).readU8()}`;
              if (isLoopbackHost(host)) {
                emitDetection("frida-probe", "libc.connect", `${host}:${port}`);
                args[1] = fakeInetAddrPtr;
                args[2] = ptr(16);
              }
            } else if (
              family === AF_INET6 &&
              addrLen >= 24 &&
              fakeInet6AddrPtr !== null
            ) {
              const port =
                (addrPtr.add(2).readU8() << 8) | addrPtr.add(3).readU8();
              if (!FRIDA_PORTS.has(port)) return;
              const rawAddr = addrPtr.add(8).readByteArray(16);
              if (rawAddr === null) return;
              const host = formatIpv6(new Uint8Array(rawAddr));
              if (isLoopbackHost(host)) {
                emitDetection("frida-probe", "libc.connect", `[${host}]:${port}`);
                args[1] = fakeInet6AddrPtr;
                args[2] = ptr(28);
              }
            } else if (
              family === AF_UNIX &&
              addrLen > 2 &&
              fakeUnixAddrPtr !== null
            ) {
              const pathMax = Math.min(addrLen - 2, 108);
              const firstByte = addrPtr.add(2).readU8();
              const isAbstract = firstByte === 0;
              const exactLen = isAbstract ? pathMax - 1 : pathMax;
              if (exactLen <= 0) return;
              const pathPtr = isAbstract ? addrPtr.add(3) : addrPtr.add(2);
              const unixPath = safeReadBytesFast(pathPtr, exactLen);
              if (!unixPath) return;

              const match =
                isHiddenRootOrFridaPath(unixPath, getCachedSelfPackageName()) ??
                classifyPathProbe(unixPath, { includeProcMaps: false });
              if (match !== null) {
                emitDetection(match.kind, "libc.connect", unixPath);
                args[1] = fakeUnixAddrPtr;
                args[2] = ptr(fakeUnixAddrLen);
              }
            }
          } catch {
            // Never disrupt normal socket connects.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.connect avoidance hook: ${safeStr(err, 180)}`
      );
    }
  }

  // =========================================================================
  // 3. Thread name masking on pthread_getname_np(pthread, buf, len)
  // =========================================================================
  const pthreadGetNameAddr = findNativeExport(["libc.so"], "pthread_getname_np");
  if (pthreadGetNameAddr !== null) {
    try {
      Interceptor.attach(pthreadGetNameAddr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const buf = args[1];
            const lenArg = args[2];
            if (buf.isNull() || lenArg.isNull()) return;
            const len = lenArg.compare(256) > 0 ? 256 : lenArg.toUInt32();
            if (len === 0) return;
            this._nameBuf = buf;
            this._nameLen = len;
          } catch {
            // Ignore.
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          const buf = this._nameBuf as NativePointer | undefined;
          const len = this._nameLen as number | undefined;
          if (buf === undefined || len === undefined || len <= 0) return;
          try {
            if (retval.toInt32() !== 0) return;
            const current = safeReadCStringFast(buf, len);
            if (!current || !isFridaThreadName(current)) return;

            emitDetection("frida-probe", "libc.pthread_getname_np", current);
            if (len === 1) {
              buf.writeU8(0);
            } else {
              const masked = "Binder:0_0".slice(0, len - 1);
              buf.writeUtf8String(masked);
            }
          } catch {
            // Never corrupt caller buffer on failure.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.pthread_getname_np: ${safeStr(err, 180)}`
      );
    }
  }

  // =========================================================================
  // 4. Symlink / /proc/self/fd target masking on readlink & readlinkat
  // =========================================================================
  const seenReadlinkAddrs = new Set<string>();
  const readlinkTargets: ReadonlyArray<{
    name: string;
    pathIdx: number;
    bufIdx: number;
    sizeIdx: number;
  }> = [
    { name: "readlink", pathIdx: 0, bufIdx: 1, sizeIdx: 2 },
    { name: "readlinkat", pathIdx: 1, bufIdx: 2, sizeIdx: 3 },
  ];

  for (const target of readlinkTargets) {
    const addr = findNativeExport(["libc.so"], target.name);
    if (addr === null) continue;
    const addrKey = addr.toString();
    if (seenReadlinkAddrs.has(addrKey)) continue;
    seenReadlinkAddrs.add(addrKey);

    const { pathIdx, bufIdx, sizeIdx } = target;
    const apiName = `libc.${target.name}`;

    try {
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
          if (tid === fridaJsThreadId) return;
          try {
            const pathPtr = args[pathIdx];
            if (pathPtr === undefined || !shouldInspectReadlinkPath(pathPtr)) {
              return;
            }
            const buf = args[bufIdx];
            const sizeArg = args[sizeIdx];
            if (buf.isNull() || sizeArg.isNull()) return;
            const bufsiz = sizeArg.compare(4096) > 0 ? 4096 : sizeArg.toUInt32();
            if (bufsiz === 0) return;
            this._rlBuf = buf;
            this._rlSize = bufsiz;
          } catch {
            // Ignore.
          }
        },
        onLeave(retval) {
          if (this._enteredFridaBypass === true) {
            leaveInternalFsBypass(this.threadId);
            return;
          }
          if (isDisposed()) return;
          const buf = this._rlBuf as NativePointer | undefined;
          const bufsiz = this._rlSize as number | undefined;
          if (buf === undefined || bufsiz === undefined || bufsiz <= 0) return;
          try {
            const n = retval.toInt32();
            if (n <= 0) return;
            const readLen = Math.min(n, bufsiz, 1024);
            const resolved = safeReadBytesFast(buf, readLen);
            if (
              !resolved ||
              !isSuspiciousReadlinkTarget(resolved, getCachedSelfPackageName())
            ) {
              return;
            }

            const lower = resolved.toLowerCase();
            const detKind =
              lower.includes("frida") || lower.includes("linjector")
                ? "frida-probe"
                : "root-probe";
            emitDetection(detKind, apiName, resolved);

            // Clear caller buffer, set errno = ENOENT, and return -1 via ptr(0).not().
            buf.writeByteArray(new Uint8Array(readLen).buffer);
            buf.writeU8(0);
            setErrno(ENOENT);
            retval.replace(negOnePtr!);
          } catch {
            // Leave original readlink result untouched on error.
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach ${apiName}: ${safeStr(err, 180)}`);
    }
  }

  // =========================================================================
  // 5. Safe PTRACE_TRACEME-only anti-debug handling on libc.so!ptrace
  // =========================================================================
  const ptraceAddr = findNativeExport(["libc.so"], "ptrace");
  if (ptraceAddr !== null) {
    try {
      Interceptor.attach(ptraceAddr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            this._ptraceReq = args[0].toInt32();
            this._ptracePid = args[1].toInt32();
          } catch {
            this._ptraceReq = -1;
            this._ptracePid = -1;
          }
        },
        onLeave(retval) {
          if (isDisposed()) return;
          try {
            const req =
              typeof this._ptraceReq === "number" ? this._ptraceReq : -1;
            const pid =
              typeof this._ptracePid === "number" ? this._ptracePid : -1;
            const ret = retval.toInt32();
            if (req === PTRACE_TRACEME || ret < 0) {
              emitDetection(
                "anti-debug-probe",
                "libc.ptrace",
                `request=${ptraceRequestLabel(req)}(${req}) pid=${pid} ret=${ret}`
              );
            }
            if (req === PTRACE_TRACEME && ret < 0) {
              setErrno(0);
              retval.replace(ptr(0));
            }
          } catch {
            // Never disrupt non-TRACEME ptrace calls or error handling.
          }
        },
      });
    } catch (err) {
      emitWarning(
        `Failed to attach libc.ptrace avoidance hook: ${safeStr(err, 180)}`
      );
    }
  }
}
