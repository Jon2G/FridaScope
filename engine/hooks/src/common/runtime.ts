import type { FridaScopeConfig } from "./frida-globals";

export interface HookEvent {
  kind: "event";
  t: number;
  category: string;
  api: string;
  args: Record<string, string>;
}

export type ProfileId =
  | "network"
  | "file"
  | "crypto"
  | "ipc"
  | "location"
  | "lifecycle";

export const ALL_PROFILES: readonly ProfileId[] = [
  "network",
  "file",
  "crypto",
  "ipc",
  "location",
  "lifecycle",
];

export interface ResolvedAgentConfig {
  profiles: ProfileId[];
  noiseFilter: boolean;
  detections: boolean;
  avoidRootDetection: boolean;
  captureNetworkBodies: boolean;
  unknownProfiles: string[];
}

export const MAX_IPC_ARG_LEN = 8192;
export const INLINE_BODY_PREVIEW_CHARS = 4096;
export const MAX_FULL_BODY_CAPTURE_BYTES = 512 * 1024;
export const FLUSH_INTERVAL_MS = 100;
export const MAX_BATCH_SIZE = 32;
export const MAX_EVENTS_PER_WINDOW = 200;

const DETECTION_COOLDOWN_MS = 1000;
const MAX_DETECTION_KEYS = 256;
const MAX_SAFE_NATIVE_READ_BYTES = 4096;
const PRINTABLE_ASCII_MIN_RATIO = 0.85;
const HTTP_LIKE_RE =
  /^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+\S+\s+HTTP\/|^HTTP\/\d(?:\.\d)?\s+\d{3}/;

const startedAtMs = Date.now();
const pendingEvents: HookEvent[] = [];
const teardownCallbacks: Array<() => void> = [];
const recentDetections = new Map<string, number>();
const internalFsBypassCounts = new Map<number, number>();

export function enterInternalFsBypass(tid: number): void {
  const prev = internalFsBypassCounts.get(tid) ?? 0;
  internalFsBypassCounts.set(tid, prev + 1);
}

export function leaveInternalFsBypass(tid: number): void {
  const prev = internalFsBypassCounts.get(tid) ?? 0;
  if (prev <= 1) {
    internalFsBypassCounts.delete(tid);
  } else {
    internalFsBypassCounts.set(tid, prev - 1);
  }
}

export function isInternalFsBypass(tid: number): boolean {
  return (internalFsBypassCounts.get(tid) ?? 0) > 0;
}

let javaTeardownRunner: ((fn: () => void) => void) | null = null;
let flushTimer: ReturnType<typeof setInterval> | null = null;
let disposed = false;

let windowStartMs = startedAtMs;
let eventsInWindow = 0;
let droppedSinceFlush = 0;
let bodyIdSeq = 0;

export function isDisposed(): boolean {
  return disposed;
}

export function elapsedSeconds(): number {
  return Math.max(0, Math.round(Date.now() - startedAtMs) / 1000);
}

export function safeStr(value: unknown, maxLen: number = MAX_IPC_ARG_LEN): string {
  try {
    if (value === null || value === undefined) return "";
    const text = String(value);
    if (text.length <= maxLen) return text;
    return text.slice(0, Math.max(8, maxLen - 3)) + "...";
  } catch {
    return "<unreadable>";
  }
}

export function readAgentConfig(): ResolvedAgentConfig {
  const raw: FridaScopeConfig | undefined =
    typeof globalThis !== "undefined"
      ? (globalThis as { __FRIDASCOPE_CONFIG__?: FridaScopeConfig }).__FRIDASCOPE_CONFIG__
      : undefined;

  const noiseFilter = raw?.noiseFilter !== false;
  const detections = raw?.detections !== false;
  const avoidRootDetection = raw?.avoidRootDetection === true;
  const captureNetworkBodies = raw?.captureNetworkBodies !== false;
  const unknownProfiles: string[] = [];

  if (!raw || raw.profiles === undefined || raw.profiles === null) {
    return {
      profiles: [...ALL_PROFILES],
      noiseFilter,
      detections,
      avoidRootDetection,
      captureNetworkBodies,
      unknownProfiles,
    };
  }

  if (!Array.isArray(raw.profiles)) {
    return {
      profiles: [...ALL_PROFILES],
      noiseFilter,
      detections,
      avoidRootDetection,
      captureNetworkBodies,
      unknownProfiles: ["<non-array-profiles>"],
    };
  }

  const validSet = new Set<string>(ALL_PROFILES);
  const selected = new Set<ProfileId>();

  for (const entry of raw.profiles) {
    const normalized = safeStr(entry, 64).trim().toLowerCase();
    if (!normalized) continue;
    if (normalized === "all") {
      for (const p of ALL_PROFILES) selected.add(p);
    } else if (normalized === "basic") {
      selected.add("lifecycle");
      selected.add("network");
    } else if (normalized === "detections") {
      // Detections are enabled by default; accept silently if listed explicitly.
    } else if (validSet.has(normalized)) {
      selected.add(normalized as ProfileId);
    } else {
      unknownProfiles.push(normalized);
    }
  }

  return {
    profiles: Array.from(selected),
    noiseFilter,
    detections,
    avoidRootDetection,
    captureNetworkBodies,
    unknownProfiles,
  };
}

export function recordDropped(count: number = 1): void {
  if (disposed || count <= 0) return;
  droppedSinceFlush += count;
}

export function createRateLimiter(maxPerSecond: number): () => boolean {
  let secStart = Date.now();
  let countInSec = 0;

  return (): boolean => {
    const now = Date.now();
    if (now - secStart >= 1000) {
      secStart = now;
      countInSec = 0;
    }
    if (countInSec >= maxPerSecond) {
      recordDropped(1);
      return false;
    }
    countInSec += 1;
    return true;
  };
}

export function flushEvents(): void {
  if (pendingEvents.length > 0) {
    const batch = pendingEvents.splice(0, pendingEvents.length);
    try {
      send({ kind: "batch", events: batch });
    } catch {
      // Ignore IPC errors during teardown.
    }
  }

  if (droppedSinceFlush > 0) {
    const count = droppedSinceFlush;
    droppedSinceFlush = 0;
    try {
      send({ kind: "dropped", count });
    } catch {
      // Ignore IPC errors during teardown.
    }
  }
}

export function emitEvent(
  category: string,
  api: string,
  args: Record<string, string>
): void {
  if (disposed) return;

  const now = Date.now();
  if (now - windowStartMs >= FLUSH_INTERVAL_MS) {
    windowStartMs = now;
    eventsInWindow = 0;
  }

  if (eventsInWindow >= MAX_EVENTS_PER_WINDOW) {
    droppedSinceFlush += 1;
    return;
  }
  eventsInWindow += 1;

  const safeArgs: Record<string, string> = {};
  for (const [k, v] of Object.entries(args)) {
    safeArgs[safeStr(k, 128)] = safeStr(v, MAX_IPC_ARG_LEN);
  }

  pendingEvents.push({
    kind: "event",
    t: elapsedSeconds(),
    category: safeStr(category, 64),
    api: safeStr(api, 128),
    args: safeArgs,
  });

  if (pendingEvents.length >= MAX_BATCH_SIZE) {
    flushEvents();
  }
}

export function emitDetection(
  detectionKind: string,
  signal: string,
  detail: string
): void {
  if (disposed) return;

  const safeKind = safeStr(detectionKind, 64);
  const safeSignal = safeStr(signal, 128);
  const safeDetail = safeStr(detail, 512);
  const dedupeKey = `${safeKind}|${safeSignal}|${safeDetail}`;

  const now = Date.now();
  const prevMs = recentDetections.get(dedupeKey);
  if (prevMs !== undefined && now - prevMs < DETECTION_COOLDOWN_MS) {
    return;
  }
  if (recentDetections.size >= MAX_DETECTION_KEYS) {
    recentDetections.clear();
  }
  recentDetections.set(dedupeKey, now);

  try {
    send({
      kind: "detection",
      detection_kind: safeKind,
      signal: safeSignal,
      detail: safeDetail,
    });
  } catch {
    // Ignore IPC errors during teardown.
  }
}

export function emitBodyBlob(
  bodyId: string,
  direction: "request" | "response",
  contentType: string,
  byteLen: number,
  text: string
): void {
  if (disposed || !bodyId || !text) return;
  try {
    send({
      kind: "body_blob",
      body_id: safeStr(bodyId, 64),
      direction,
      content_type: safeStr(contentType, 128),
      byte_len: Math.max(0, Math.floor(byteLen)),
      text: safeStr(text, MAX_FULL_BODY_CAPTURE_BYTES),
    });
  } catch {
    // Ignore IPC errors during teardown.
  }
}

const BINARY_MEDIA_PREFIXES = [
  "image/",
  "video/",
  "audio/",
  "font/",
];

const BINARY_MEDIA_EXACT = new Set<string>([
  "application/octet-stream",
  "application/pdf",
  "application/zip",
  "application/gzip",
  "application/x-gzip",
  "application/x-tar",
  "application/x-7z-compressed",
  "application/x-rar-compressed",
  "application/vnd.android.package-archive",
  "application/protobuf",
  "application/x-protobuf",
  "application/grpc",
  "application/wasm",
  "application/cbor",
  "application/msgpack",
]);

export function isBinaryMediaType(contentType: string): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(";")[0].trim().toLowerCase();
  if (!mediaType) return false;
  if (BINARY_MEDIA_EXACT.has(mediaType)) return true;
  for (let i = 0; i < BINARY_MEDIA_PREFIXES.length; i++) {
    if (mediaType.startsWith(BINARY_MEDIA_PREFIXES[i])) return true;
  }
  return false;
}

export function isPrintableTextBytes(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return true;
  const sampleLen = Math.min(bytes.length, 4096);
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (
      b === 0x09 ||
      b === 0x0a ||
      b === 0x0d ||
      (b >= 0x20 && b <= 0x7e) ||
      b >= 0x80
    ) {
      printable += 1;
    } else if (b === 0x00) {
      return false;
    }
  }
  return printable / sampleLen >= PRINTABLE_ASCII_MIN_RATIO;
}

export interface PreparedBodyCapture {
  preview: string;
  truncated: boolean;
  bodyId?: string;
}

export function prepareCapturedBody(
  bytes: Uint8Array,
  totalByteLen: number,
  contentType: string,
  direction: "request" | "response",
  emitBlob: (
    bodyId: string,
    dir: "request" | "response",
    ct: string,
    len: number,
    text: string
  ) => void = emitBodyBlob
): PreparedBodyCapture {
  const effectiveBytes =
    Number.isFinite(totalByteLen) && totalByteLen >= 0
      ? Math.floor(totalByteLen)
      : bytes.length;

  if (bytes.length === 0) {
    return { preview: "", truncated: false };
  }

  if (isBinaryMediaType(contentType) || !isPrintableTextBytes(bytes)) {
    const typeLabel = contentType ? `${contentType.split(";")[0].trim()}, ` : "";
    return {
      preview: `<binary: ${typeLabel}${effectiveBytes} bytes>`,
      truncated: false,
    };
  }

  const decoded = decodeUtf8Bytes(bytes);
  const exceedsPreview = decoded.length > INLINE_BODY_PREVIEW_CHARS;
  const exceedsCaptured = effectiveBytes > bytes.length;

  if (!exceedsPreview && !exceedsCaptured) {
    return { preview: decoded, truncated: false };
  }

  bodyIdSeq += 1;
  const bodyId = `b_${bodyIdSeq}_${(Date.now() & 0xffffff).toString(16)}`;
  emitBlob(bodyId, direction, contentType, effectiveBytes, decoded);

  const preview = exceedsPreview
    ? decoded.slice(0, INLINE_BODY_PREVIEW_CHARS - 3) + "..."
    : decoded;
  return {
    preview,
    truncated: true,
    bodyId,
  };
}

export function emitWarning(message: string): void {
  if (disposed) return;
  try {
    send({ kind: "warning", message: safeStr(message, 256) });
  } catch {
    // Ignore IPC errors during teardown.
  }
}

export function findNativeExport(
  moduleNames: readonly string[],
  exportName: string
): NativePointer | null {
  try {
    for (const modName of moduleNames) {
      try {
        const mod = Process.findModuleByName(modName);
        if (mod !== null && mod !== undefined && typeof mod.findExportByName === "function") {
          const addr = mod.findExportByName(exportName);
          if (addr !== null && addr !== undefined && !addr.isNull()) {
            return addr;
          }
        }
      } catch {
        // Continue to next module candidate.
      }
    }

    if (typeof Module !== "undefined" && typeof Module.findGlobalExportByName === "function") {
      const globalAddr = Module.findGlobalExportByName(exportName);
      if (globalAddr !== null && globalAddr !== undefined && !globalAddr.isNull()) {
        return globalAddr;
      }
    }

    // Legacy fallback if running under a Frida build that still exposes Module.findExportByName.
    if (typeof Module !== "undefined" && typeof Module.findExportByName === "function") {
      for (const modName of moduleNames) {
        try {
          const compatAddr = Module.findExportByName(modName, exportName);
          if (compatAddr !== null && compatAddr !== undefined && !compatAddr.isNull()) {
            return compatAddr;
          }
        } catch {
          // Ignore and try next.
        }
      }
      const compatGlobal = Module.findExportByName(null, exportName);
      if (compatGlobal !== null && compatGlobal !== undefined && !compatGlobal.isNull()) {
        return compatGlobal;
      }
    }
  } catch {
    // Graceful degradation on native lookup failure.
  }
  return null;
}

const UTF8_READ_CHUNK_BYTES = 64;

const UTF8_DECODE_CHUNK_UNITS = 4096;

export function decodeUtf8Bytes(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) return "";
  const parts: string[] = [];
  const chunk: number[] = [];
  let i = 0;

  while (i < len) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      chunk.push(b0);
      i += 1;
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < len) {
      const b1 = bytes[i + 1];
      if ((b1 & 0xc0) === 0x80) {
        const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        chunk.push(cp >= 0x80 ? cp : 0xfffd);
        i += 2;
      } else {
        chunk.push(0xfffd);
        i += 1;
      }
    } else if ((b0 & 0xf0) === 0xe0 && i + 2 < len) {
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
        const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        chunk.push(cp >= 0x800 ? cp : 0xfffd);
        i += 3;
      } else {
        chunk.push(0xfffd);
        i += 1;
      }
    } else if ((b0 & 0xf8) === 0xf0 && i + 3 < len) {
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      const b3 = bytes[i + 3];
      if (
        (b1 & 0xc0) === 0x80 &&
        (b2 & 0xc0) === 0x80 &&
        (b3 & 0xc0) === 0x80
      ) {
        const cp =
          ((b0 & 0x07) << 18) |
          ((b1 & 0x3f) << 12) |
          ((b2 & 0x3f) << 6) |
          (b3 & 0x3f);
        if (cp >= 0x10000 && cp <= 0x10ffff) {
          const adj = cp - 0x10000;
          chunk.push(0xd800 + (adj >> 10), 0xdc00 + (adj & 0x3ff));
        } else {
          chunk.push(0xfffd);
        }
        i += 4;
      } else {
        chunk.push(0xfffd);
        i += 1;
      }
    } else {
      chunk.push(0xfffd);
      i += 1;
    }

    if (chunk.length >= UTF8_DECODE_CHUNK_UNITS) {
      parts.push(String.fromCharCode.apply(null, chunk));
      chunk.length = 0;
    }
  }

  if (chunk.length > 0) {
    parts.push(String.fromCharCode.apply(null, chunk));
  }
  return parts.length === 1 ? parts[0] : parts.join("");
}

export function encodeUtf8Bytes(text: string): Uint8Array {
  const len = text.length;
  if (len === 0) return new Uint8Array(0);
  let cap = Math.max(64, len + (len >> 2));
  let buf = new Uint8Array(cap);
  let pos = 0;

  for (let i = 0; i < len; i++) {
    let cp = text.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < len) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }

    if (pos + 4 > cap) {
      cap = Math.max(cap * 2, pos + 4);
      const nextBuf = new Uint8Array(cap);
      nextBuf.set(buf.subarray(0, pos), 0);
      buf = nextBuf;
    }

    if (cp < 0x80) {
      buf[pos++] = cp;
    } else if (cp < 0x800) {
      buf[pos++] = 0xc0 | (cp >> 6);
      buf[pos++] = 0x80 | (cp & 0x3f);
    } else if (cp < 0x10000) {
      buf[pos++] = 0xe0 | (cp >> 12);
      buf[pos++] = 0x80 | ((cp >> 6) & 0x3f);
      buf[pos++] = 0x80 | (cp & 0x3f);
    } else {
      buf[pos++] = 0xf0 | (cp >> 18);
      buf[pos++] = 0x80 | ((cp >> 12) & 0x3f);
      buf[pos++] = 0x80 | ((cp >> 6) & 0x3f);
      buf[pos++] = 0x80 | (cp & 0x3f);
    }
  }
  return buf.subarray(0, pos);
}

function clampReadableBytes(ptr: NativePointer, requested: number): number {
  if (!Number.isFinite(requested) || requested <= 0) return 0;
  const hardClamped = Math.min(Math.floor(requested), MAX_SAFE_NATIVE_READ_BYTES);
  try {
    if (
      typeof Process !== "undefined" &&
      typeof Process.findRangeByAddress === "function"
    ) {
      const range = Process.findRangeByAddress(ptr);
      if (range !== null && range !== undefined) {
        if (typeof range.protection === "string" && !range.protection.includes("r")) {
          return 0;
        }
        if (
          range.base !== null &&
          range.base !== undefined &&
          typeof range.size === "number" &&
          typeof ptr.sub === "function"
        ) {
          if (typeof ptr.compare === "function" && ptr.compare(range.base) < 0) {
            return 0;
          }
          const delta = ptr.sub(range.base);
          const offset = Number(delta.toString());
          if (Number.isFinite(offset) && offset >= 0) {
            const remaining = range.size - offset;
            if (Number.isFinite(remaining)) {
              return Math.max(0, Math.min(hardClamped, remaining));
            }
          }
        }
      }
    }
  } catch {
    // Fall back to hardClamped bounded reads if Process.findRangeByAddress is unavailable.
  }
  return hardClamped;
}

export function safeReadBytesAsUtf8(
  ptr: NativePointer | null | undefined,
  exactLen: number
): string {
  try {
    if (ptr === null || ptr === undefined || ptr.isNull()) {
      return "";
    }
    const readLen = clampReadableBytes(ptr, exactLen);
    if (readLen <= 0) {
      return "";
    }
    const ab = ptr.readByteArray(readLen);
    if (ab === null || ab === undefined) {
      return "";
    }
    const bytes = new Uint8Array(ab);
    const nulIdx = bytes.indexOf(0);
    const slice = nulIdx >= 0 ? bytes.subarray(0, nulIdx) : bytes;
    return decodeUtf8Bytes(slice);
  } catch {
    return "";
  }
}

export function safeReadUtf8(
  ptr: NativePointer | null | undefined,
  maxBytes: number = 512
): string {
  try {
    if (ptr === null || ptr === undefined || ptr.isNull()) {
      return "";
    }
    const limit = clampReadableBytes(ptr, maxBytes);
    if (limit <= 0) {
      return "";
    }

    const collected: number[] = [];
    let offset = 0;

    while (offset < limit) {
      const chunkLen = Math.min(UTF8_READ_CHUNK_BYTES, limit - offset);
      const chunkPtr = offset === 0 ? ptr : ptr.add(offset);
      let ab: ArrayBuffer | null = null;
      try {
        ab = chunkPtr.readByteArray(chunkLen);
      } catch {
        // Guard-page fallback when range clamping is unavailable: read byte-by-byte up to chunkLen.
        for (let j = 0; j < chunkLen; j++) {
          try {
            const b = (j === 0 ? chunkPtr : chunkPtr.add(j)).readU8();
            if (b === 0) {
              return decodeUtf8Bytes(new Uint8Array(collected));
            }
            collected.push(b);
          } catch {
            return decodeUtf8Bytes(new Uint8Array(collected));
          }
        }
        offset += chunkLen;
        continue;
      }

      if (ab === null || ab === undefined) {
        break;
      }
      const chunk = new Uint8Array(ab);
      if (chunk.length === 0) {
        break;
      }

      const nulIdx = chunk.indexOf(0);
      const copyLen = nulIdx >= 0 ? nulIdx : chunk.length;
      for (let i = 0; i < copyLen; i++) {
        collected.push(chunk[i]);
      }
      if (nulIdx >= 0) {
        break;
      }
      offset += chunk.length;
    }

    return decodeUtf8Bytes(new Uint8Array(collected));
  } catch {
    return "";
  }
}

export function isHttpLikeText(text: string): boolean {
  return HTTP_LIKE_RE.test(text);
}

export function summarizeNativeBuffer(
  ptr: NativePointer | null | undefined,
  len: number,
  maxPreviewBytes: number = 256,
  requireHttpLike: boolean = false
): string {
  try {
    if (!Number.isFinite(len) || len <= 0) {
      return "";
    }
    const totalLen = Math.floor(len);
    if (ptr === null || ptr === undefined || ptr.isNull()) {
      return `<null:${totalLen} bytes>`;
    }

    const clampedMax = Math.max(16, Math.min(Math.floor(maxPreviewBytes), 2048));
    const readLen = Math.min(totalLen, clampedMax);
    const ab = ptr.readByteArray(readLen);
    if (ab === null || ab === undefined) {
      return `<binary:${totalLen} bytes>`;
    }

    const bytes = new Uint8Array(ab);
    if (bytes.length === 0) {
      return "";
    }

    let printable = 0;
    const chars: string[] = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e)) {
        printable += 1;
        chars.push(String.fromCharCode(b));
      } else {
        chars.push(".");
      }
    }

    if (printable / bytes.length < PRINTABLE_ASCII_MIN_RATIO) {
      return `<binary:${totalLen} bytes>`;
    }

    const preview = chars.join("");
    if (requireHttpLike && !isHttpLikeText(preview)) {
      return `<binary:${totalLen} bytes>`;
    }

    if (totalLen > readLen) {
      return `${preview}... (${totalLen} bytes)`;
    }
    return preview;
  } catch {
    return `<binary:${Math.max(0, Math.floor(len || 0))} bytes>`;
  }
}

export function setJavaTeardownRunner(runner: (fn: () => void) => void): void {
  javaTeardownRunner = runner;
}

export function registerTeardown(fn: () => void): void {
  teardownCallbacks.push(fn);
}

export function startRuntime(): void {
  if (flushTimer === null) {
    flushTimer = setInterval(() => {
      flushEvents();
    }, FLUSH_INTERVAL_MS);
  }

  recv("fridascope:dispose", () => {
    disposeAll();
  });
}

export function disposeAll(): void {
  if (disposed) return;
  disposed = true;

  if (flushTimer !== null) {
    clearInterval(flushTimer);
    flushTimer = null;
  }
  flushEvents();
  internalFsBypassCounts.clear();

  const callbacks = teardownCallbacks.splice(0, teardownCallbacks.length);
  const runCallbacks = () => {
    for (const cb of callbacks) {
      try {
        cb();
      } catch {
        // Best-effort clean restore.
      }
    }
  };

  if (callbacks.length > 0) {
    if (javaTeardownRunner !== null) {
      try {
        javaTeardownRunner(runCallbacks);
      } catch {
        runCallbacks();
      }
    } else {
      runCallbacks();
    }
  }

  try {
    Interceptor.detachAll();
  } catch {
    // Ignore if no native interceptors were attached.
  }

  try {
    send({ kind: "dispose-ack" });
  } catch {
    // Best-effort ack.
  }
}
