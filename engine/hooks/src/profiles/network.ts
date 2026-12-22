import Java from "frida-java-bridge";
import { classifyPathProbe } from "../common/probes";
import {
  createRateLimiter,
  emitDetection,
  emitEvent,
  emitWarning,
  findNativeExport,
  isBinaryMediaType,
  isDisposed,
  isFridaInternalCaller,
  MAX_FULL_BODY_CAPTURE_BYTES,
  prepareCapturedBody,
  registerTeardown,
  safeReadBytesFast,
  safeStr,
  summarizeNativeBuffer,
} from "../common/runtime";

const AF_UNIX = 1;
const AF_INET = 2;
const AF_INET6 = 10;
const FRIDA_DEFAULT_PORT = 27042;
const MAX_SANE_SEND_LEN = 64 * 1024 * 1024;
const MAX_HTTP_HEADERS = 32;
const MAX_TRACKED_HUC_CONNS = 256;
const MAX_STASHED_ENQUEUE_STACKS = 256;
const DEFAULT_STACK_MAX_FRAMES = 16;
const MAX_STACK_TRACE_CHARS = 2400;

export interface CapturedCallStack {
  callStack: string;
  threadName: string;
}

interface JavaNetworkContext {
  javaSystem: any;
  identityHashCode: (obj: any) => number;
  captureJavaCallStack: (maxFrames?: number) => CapturedCallStack;
}

interface StashedCallStack {
  callStack: string;
  threadName: string;
  reqTsMs: number;
}

interface HucConnState {
  url: string;
  host: string;
  method: string;
  startMs: number;
  reqTsMs: number;
  callStack: string;
  threadName: string;
  reqHeaders: string[];
  reqContentType: string;
  reqChunks: Uint8Array[];
  reqCapturedBytes: number;
  reqTotalBytes: number;
  status: string;
  statusMessage: string;
  resHeaders: string;
  resContentType: string;
  resContentEncoding: string;
  resChunks: Uint8Array[];
  resCapturedBytes: number;
  resTotalBytes: number;
  durationMs: number;
  emittedExchange: boolean;
}

const INTERNAL_STACK_FRAME_PREFIXES = [
  "dalvik.system.VMStack",
  "java.lang.Thread.getStackTrace",
  "android.util.Log.getStackTraceString",
  "com.fridascope.",
  "re.frida.",
  "java.lang.reflect.Method.invoke",
  "java.lang.reflect.Proxy",
];

function isInternalStackFrame(frame: string): boolean {
  for (let i = 0; i < INTERNAL_STACK_FRAME_PREFIXES.length; i++) {
    if (frame.startsWith(INTERNAL_STACK_FRAME_PREFIXES[i])) {
      return true;
    }
  }
  return false;
}

export function formatJavaStackTrace(
  rawStack: string,
  maxFrames: number = DEFAULT_STACK_MAX_FRAMES,
  maxChars: number = MAX_STACK_TRACE_CHARS
): string {
  if (!rawStack || typeof rawStack !== "string") return "";
  const frameCap =
    Number.isFinite(maxFrames) && maxFrames > 0
      ? Math.floor(maxFrames)
      : DEFAULT_STACK_MAX_FRAMES;
  const charCap =
    Number.isFinite(maxChars) && maxChars > 0
      ? Math.floor(maxChars)
      : MAX_STACK_TRACE_CHARS;

  const lines = rawStack.split(/\r?\n/);
  const frames: string[] = [];

  for (let i = 0; i < lines.length && frames.length < frameCap; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (
      /^(?:Caused by:\s*)?java\.lang\.(?:Throwable|Exception)(?::.*)?$/.test(trimmed) ||
      /^\.\.\.\s+\d+\s+more$/.test(trimmed)
    ) {
      continue;
    }
    const frame = trimmed.replace(/^at\s+/, "").trim();
    if (!frame) continue;
    if (isInternalStackFrame(frame)) continue;
    frames.push(frame);
  }

  if (frames.length === 0) return "";
  const joined = frames.join("\n");
  if (joined.length <= charCap) {
    return joined;
  }
  if (charCap <= 3) {
    return joined.slice(0, charCap);
  }
  return joined.slice(0, charCap - 3) + "...";
}

function safeJavaUse(className: string): any {
  try {
    return Java.use(className);
  } catch {
    return null;
  }
}

function createJavaNetworkContext(): JavaNetworkContext {
  // Cache core Java wrappers once at hook install time to avoid per-request Java.use overhead.
  const javaLog = safeJavaUse("android.util.Log");
  const javaThrowable = safeJavaUse("java.lang.Throwable");
  const javaThread = safeJavaUse("java.lang.Thread");
  const javaSystem = safeJavaUse("java.lang.System");

  let nextFallbackId = 1;
  const fallbackIds = new WeakMap<object, number>();

  const identityHashCode = (obj: any): number => {
    if (obj === null || obj === undefined) return 0;
    if (javaSystem !== null) {
      try {
        return Number(javaSystem.identityHashCode(obj));
      } catch {
        // Fall through to WeakMap fallback.
      }
    }
    if (typeof obj === "object") {
      let existing = fallbackIds.get(obj);
      if (existing === undefined) {
        existing = nextFallbackId++;
        fallbackIds.set(obj, existing);
      }
      return existing;
    }
    return 0;
  };

  const captureJavaCallStack = (
    maxFrames: number = DEFAULT_STACK_MAX_FRAMES
  ): CapturedCallStack => {
    let threadName = "";
    let rawStack = "";

    if (javaThread !== null) {
      try {
        const current = javaThread.currentThread();
        if (current !== null && current !== undefined) {
          try {
            const name = current.getName();
            if (name !== null && name !== undefined) {
              threadName = safeStr(name, 128);
            }
          } catch {
            // Best-effort thread name.
          }
        }
      } catch {
        // Best-effort thread lookup.
      }
    }

    // Primary path: android.util.Log.getStackTraceString(Throwable.$new())
    // Avoids object-array marshalling on Android 17 / API 37 ART.
    if (javaLog !== null && javaThrowable !== null) {
      try {
        const throwable = javaThrowable.$new();
        const traceStr = javaLog.getStackTraceString(throwable);
        if (traceStr !== null && traceStr !== undefined) {
          rawStack = String(traceStr);
        }
      } catch {
        // Fall through to Thread.currentThread().getStackTrace() fallback.
      }
    }

    if (!rawStack && javaThread !== null) {
      try {
        const current = javaThread.currentThread();
        if (current !== null && current !== undefined) {
          const elems = current.getStackTrace();
          if (elems !== null && elems !== undefined) {
            const len = Number(elems.length);
            if (Number.isFinite(len) && len > 0) {
              const lines: string[] = [];
              const scanLimit = Math.min(len, maxFrames + 16);
              for (let i = 0; i < scanLimit; i++) {
                try {
                  const el = elems[i];
                  if (el !== null && el !== undefined) {
                    lines.push(`at ${String(el.toString())}`);
                  }
                } catch {
                  // Skip unreadable stack frame element.
                }
              }
              rawStack = lines.join("\n");
            }
          }
        }
      } catch {
        // Best-effort fallback.
      }
    }

    return {
      callStack: formatJavaStackTrace(rawStack, maxFrames, MAX_STACK_TRACE_CHARS),
      threadName,
    };
  };

  return {
    javaSystem,
    identityHashCode,
    captureJavaCallStack,
  };
}

function attachCallStackArgs(
  args: Record<string, string>,
  callStack: string,
  threadName: string,
  reqTsMs: number
): void {
  if (Number.isFinite(reqTsMs) && reqTsMs > 0) {
    args.req_ts_ms = String(Math.floor(reqTsMs));
  }
  if (callStack) {
    args.call_stack = callStack;
  }
  if (threadName) {
    args.thread_name = threadName;
  }
}

export function extractHostFromUrlString(url: string): string {
  if (!url || typeof url !== "string") return "";
  const authMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(url.trim());
  if (!authMatch) return "";
  const authority = authMatch[1];
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  if (!hostPort) return "";
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    if (closeIdx <= 1) return "";
    return safeStr(hostPort.slice(1, closeIdx), 256);
  }
  const colonIdx = hostPort.indexOf(":");
  const host = colonIdx >= 0 ? hostPort.slice(0, colonIdx) : hostPort;
  return safeStr(host, 256);
}

function readJavaFieldOrGetter(
  obj: any,
  getterNames: string[],
  fieldNames: string[],
  maxLen: number
): string {
  if (obj === null || obj === undefined) return "";
  for (let i = 0; i < getterNames.length; i++) {
    const getter = getterNames[i];
    try {
      if (typeof obj[getter] === "function") {
        const val = obj[getter]();
        if (val !== null && val !== undefined) {
          const s = safeStr(val, maxLen);
          if (s) return s;
        }
      }
    } catch {
      // Try next getter.
    }
  }
  for (let i = 0; i < fieldNames.length; i++) {
    const field = fieldNames[i];
    try {
      const raw = obj[field];
      if (raw !== null && raw !== undefined) {
        const val = typeof raw === "object" && "value" in raw ? raw.value : raw;
        if (val !== null && val !== undefined) {
          const s = safeStr(val, maxLen);
          if (s) return s;
        }
      }
    } catch {
      // Try next field.
    }
  }
  return "";
}

export function parseHttpStatusLine(line: string): { status: string; message: string } {
  if (!line) return { status: "", message: "" };
  const match = /^HTTP\/\S+\s+(\d{3})(?:\s+(.*))?$/i.exec(line.trim());
  if (!match) return { status: "", message: "" };
  return {
    status: match[1],
    message: (match[2] ?? "").trim().slice(0, 64),
  };
}

function javaBytesToUint8Array(
  javaBytes: any,
  offset: number = 0,
  length?: number
): Uint8Array {
  if (javaBytes === null || javaBytes === undefined) {
    return new Uint8Array(0);
  }
  const totalLen = Number(javaBytes.length);
  if (!Number.isFinite(totalLen) || totalLen <= 0) {
    return new Uint8Array(0);
  }
  const safeOff = Math.max(0, Math.min(offset, totalLen));
  const rawLen = length === undefined ? totalLen - safeOff : length;
  const safeLen = Math.max(0, Math.min(rawLen, totalLen - safeOff));
  const out = new Uint8Array(safeLen);
  for (let i = 0; i < safeLen; i++) {
    out[i] = javaBytes[safeOff + i] & 0xff;
  }
  return out;
}

function concatUint8Arrays(chunks: Uint8Array[], totalLen: number): Uint8Array {
  if (chunks.length === 0 || totalLen <= 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1) {
    return chunks[0];
  }
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i];
    if (pos + chunk.length <= totalLen) {
      out.set(chunk, pos);
      pos += chunk.length;
    } else {
      const remaining = totalLen - pos;
      if (remaining > 0) {
        out.set(chunk.subarray(0, remaining), pos);
      }
      break;
    }
  }
  return out;
}

function attachCapturedBodyArgs(
  args: Record<string, string>,
  direction: "request" | "response",
  bytes: Uint8Array,
  totalByteLen: number,
  contentType: string
): void {
  const prefix = direction === "request" ? "request" : "response";
  if (contentType) {
    args[`${prefix}_content_type`] = safeStr(contentType, 128);
  }
  if (Number.isFinite(totalByteLen) && totalByteLen >= 0) {
    args[`${prefix}_body_bytes`] = String(Math.floor(totalByteLen));
  }
  if (bytes.length === 0) {
    return;
  }
  const prepared = prepareCapturedBody(bytes, totalByteLen, contentType, direction);
  if (prepared.preview) {
    args[`${prefix}_body`] = prepared.preview;
  }
  if (prepared.truncated) {
    args[`${prefix}_body_truncated`] = "true";
  }
  if (prepared.bodyId) {
    args[`${prefix}_body_id`] = prepared.bodyId;
  }
}

function extractUrlInfo(conn: any): { url: string; host: string } {
  try {
    const urlObj = conn.getURL();
    if (urlObj !== null && urlObj !== undefined) {
      return {
        url: safeStr(urlObj.toString(), 2048),
        host: safeStr(urlObj.getHost(), 256),
      };
    }
  } catch {
    // Fallback to empty metadata.
  }
  return { url: "", host: "" };
}

function extractOkHttpHeaders(headers: any): {
  formatted: string;
  contentType: string;
  contentEncoding: string;
} {
  let contentType = "";
  let contentEncoding = "";
  const lines: string[] = [];
  try {
    if (headers === null || headers === undefined) {
      return { formatted: "", contentType, contentEncoding };
    }
    const size = Number(headers.size());
    if (Number.isFinite(size) && size > 0) {
      const limit = Math.min(size, MAX_HTTP_HEADERS);
      for (let i = 0; i < limit; i++) {
        try {
          const name = safeStr(headers.name(i), 128);
          const val = safeStr(headers.value(i), 2048);
          if (name) {
            lines.push(`${name}: ${val}`);
            const lower = name.toLowerCase();
            if (lower === "content-type" && !contentType) {
              contentType = val;
            } else if (lower === "content-encoding" && !contentEncoding) {
              contentEncoding = val;
            }
          }
        } catch {
          // Skip unreadable header entry.
        }
      }
    }
  } catch {
    // Obfuscated headers() getter.
  }
  return {
    formatted: lines.join("\n"),
    contentType,
    contentEncoding,
  };
}

function extractOkHttpRequestArgs(
  callInstance: any,
  captureBodies: boolean
): Record<string, string> {
  const args: Record<string, string> = {};
  try {
    let req: any = null;
    try {
      req = callInstance.request();
    } catch {
      try {
        req = callInstance.originalRequest?.value ?? null;
      } catch {
        req = null;
      }
    }
    if (req === null || req === undefined) {
      return args;
    }

    try {
      const httpUrl = req.url();
      if (httpUrl !== null && httpUrl !== undefined) {
        args.url = safeStr(httpUrl.toString(), 2048);
        try {
          args.host = safeStr(httpUrl.host(), 256);
        } catch {
          // Obfuscated or unavailable host() getter.
        }
      }
    } catch {
      // Obfuscated url() getter.
    }

    try {
      const method = req.method();
      if (method !== null && method !== undefined) {
        args.method = safeStr(method, 32);
      }
    } catch {
      // Obfuscated method() getter.
    }

    let headerContentType = "";
    try {
      const hdrInfo = extractOkHttpHeaders(req.headers());
      if (hdrInfo.formatted) {
        args.request_headers = hdrInfo.formatted;
      }
      headerContentType = hdrInfo.contentType;
    } catch {
      // Obfuscated headers() getter.
    }

    if (captureBodies) {
      try {
        const body = req.body();
        if (body !== null && body !== undefined) {
          let contentType = headerContentType;
          try {
            const ct = body.contentType();
            if (ct !== null && ct !== undefined) {
              contentType = safeStr(ct.toString(), 128);
            }
          } catch {
            // Optional contentType().
          }

          let contentLength = -1;
          try {
            const cl = Number(body.contentLength());
            if (Number.isFinite(cl)) {
              contentLength = cl;
            }
          } catch {
            // Optional contentLength().
          }

          if (contentType) {
            args.request_content_type = contentType;
          }
          if (contentLength >= 0) {
            args.request_body_bytes = String(Math.floor(contentLength));
          }

          let oneShotOrDuplex = false;
          try {
            if (typeof body.isOneShot === "function" && body.isOneShot()) {
              oneShotOrDuplex = true;
            }
          } catch {
            // OkHttp 3 does not declare isOneShot().
          }
          try {
            if (!oneShotOrDuplex && typeof body.isDuplex === "function" && body.isDuplex()) {
              oneShotOrDuplex = true;
            }
          } catch {
            // OkHttp 3 does not declare isDuplex().
          }

          if (oneShotOrDuplex) {
            const sizeText = contentLength >= 0 ? `, ${Math.floor(contentLength)} bytes` : "";
            args.request_body = `<one-shot stream: ${contentType || "unknown"}${sizeText}>`;
          } else if (isBinaryMediaType(contentType)) {
            const sizeText = contentLength >= 0 ? `, ${Math.floor(contentLength)} bytes` : "";
            args.request_body = `<binary: ${contentType.split(";")[0].trim()}${sizeText}>`;
          } else if (contentLength > MAX_FULL_BODY_CAPTURE_BYTES) {
            args.request_body = `<payload too large: ${Math.floor(contentLength)} bytes>`;
          } else if (contentLength !== 0) {
            try {
              const OkioBuffer = Java.use("okio.Buffer");
              const buffer = OkioBuffer.$new();
              try {
                body.writeTo(buffer);
                const actualSize = Number(buffer.size());
                if (Number.isFinite(actualSize) && actualSize > 0) {
                  const readCount = Math.min(Math.floor(actualSize), MAX_FULL_BODY_CAPTURE_BYTES);
                  const rawJavaBytes = buffer.readByteArray.overload("long").call(buffer, readCount);
                  const bytes = javaBytesToUint8Array(rawJavaBytes, 0, readCount);
                  attachCapturedBodyArgs(
                    args,
                    "request",
                    bytes,
                    Math.floor(actualSize),
                    contentType
                  );
                }
              } finally {
                try {
                  buffer.close();
                } catch {
                  // Best-effort close.
                }
              }
            } catch {
              // Obfuscated okio.Buffer or non-replayable body; keep metadata safely.
            }
          }
        }
      } catch {
        // Obfuscated req.body().
      }
    }
  } catch {
    // Never disrupt target execution.
  }
  return args;
}

function attachOkHttpResponseArgs(
  args: Record<string, string>,
  response: any,
  captureBodies: boolean
): void {
  if (response === null || response === undefined) return;
  try {
    let statusCode = "";
    try {
      const code = response.code();
      if (code !== null && code !== undefined) {
        statusCode = safeStr(code, 16);
      }
    } catch {
      try {
        const fieldCode = response.code?.value;
        if (fieldCode !== null && fieldCode !== undefined) {
          statusCode = safeStr(fieldCode, 16);
        }
      } catch {
        // Obfuscated response.code().
      }
    }
    if (statusCode) {
      args.status = statusCode;
    }

    try {
      const msg = response.message();
      const safeMsg = msg !== null && msg !== undefined ? safeStr(msg, 64).trim() : "";
      if (safeMsg) {
        args.status_message = safeMsg;
      }
    } catch {
      try {
        const fieldMsg = response.message?.value;
        const safeMsg = fieldMsg !== null && fieldMsg !== undefined ? safeStr(fieldMsg, 64).trim() : "";
        if (safeMsg) {
          args.status_message = safeMsg;
        }
      } catch {
        // Optional response.message().
      }
    }

    let contentType = "";
    let contentEncoding = "";
    try {
      const hdrInfo = extractOkHttpHeaders(response.headers());
      if (hdrInfo.formatted) {
        args.response_headers = hdrInfo.formatted;
      }
      contentType = hdrInfo.contentType;
      contentEncoding = hdrInfo.contentEncoding;
    } catch {
      // Obfuscated response.headers().
    }

    if (!captureBodies) return;

    try {
      const resBody = response.body();
      if (resBody === null || resBody === undefined) return;

      if (!contentType) {
        try {
          const ct = resBody.contentType();
          if (ct !== null && ct !== undefined) {
            contentType = safeStr(ct.toString(), 128);
          }
        } catch {
          // Optional contentType().
        }
      }

      let contentLength = -1;
      try {
        const cl = Number(resBody.contentLength());
        if (Number.isFinite(cl)) {
          contentLength = cl;
        }
      } catch {
        // Optional contentLength().
      }

      if (contentType) {
        args.response_content_type = contentType;
      }
      if (contentLength >= 0) {
        args.response_body_bytes = String(Math.floor(contentLength));
      }

      const encLower = contentEncoding.trim().toLowerCase();
      if (encLower && encLower !== "identity") {
        const sizeText = contentLength >= 0 ? `, ${Math.floor(contentLength)} bytes` : "";
        args.response_body = `<compressed: ${encLower}${sizeText}>`;
        return;
      }

      if (isBinaryMediaType(contentType)) {
        const sizeText = contentLength >= 0 ? `, ${Math.floor(contentLength)} bytes` : "";
        args.response_body = `<binary: ${contentType.split(";")[0].trim()}${sizeText}>`;
        return;
      }

      if (contentLength === 0) return;

      try {
        // OkHttp built-in non-destructive peek: never consumes the stream read by the app.
        const peeked = response.peekBody.overload("long").call(
          response,
          MAX_FULL_BODY_CAPTURE_BYTES
        );
        if (peeked !== null && peeked !== undefined) {
          const rawJavaBytes = peeked.bytes();
          const bytes = javaBytesToUint8Array(rawJavaBytes);
          const totalLen =
            contentLength >= bytes.length ? Math.floor(contentLength) : bytes.length;
          attachCapturedBodyArgs(args, "response", bytes, totalLen, contentType);
        }
      } catch {
        // peekBody unavailable or body cannot be peeked; preserve headers/status cleanly.
      }
    } catch {
      // Obfuscated response.body().
    }
  } catch {
    // Observe-only.
  }
}

function extractHucResponseHeaders(conn: any): {
  formatted: string;
  contentType: string;
  contentEncoding: string;
  status: string;
  statusMessage: string;
} {
  let contentType = "";
  let contentEncoding = "";
  let status = "";
  let statusMessage = "";
  const lines: string[] = [];
  try {
    try {
      const ct = conn.getContentType();
      if (ct !== null && ct !== undefined) {
        contentType = safeStr(ct, 128);
      }
    } catch {
      // Optional getContentType().
    }
    try {
      const ce = conn.getContentEncoding();
      if (ce !== null && ce !== undefined) {
        contentEncoding = safeStr(ce, 64);
      }
    } catch {
      // Optional getContentEncoding().
    }

    for (let i = 0; i < MAX_HTTP_HEADERS + 1; i++) {
      try {
        const rawKey = conn.getHeaderFieldKey(i);
        const rawVal = conn.getHeaderField(i);
        if (rawKey === null && rawVal === null) {
          if (i > 0) break;
          continue;
        }
        if (rawKey === null || rawKey === undefined) {
          // Index 0 is the HTTP status line (e.g., "HTTP/1.1 200 OK"); parse status code without extra I/O.
          if (!status && rawVal !== null && rawVal !== undefined) {
            const parsed = parseHttpStatusLine(safeStr(rawVal, 128));
            if (parsed.status) {
              status = parsed.status;
              statusMessage = parsed.message;
            }
          }
          continue;
        }
        const name = safeStr(rawKey, 128);
        const val = safeStr(rawVal, 2048);
        if (!name) continue;
        lines.push(`${name}: ${val}`);
        const lower = name.toLowerCase();
        if (lower === "content-type" && !contentType) {
          contentType = val;
        } else if (lower === "content-encoding" && !contentEncoding) {
          contentEncoding = val;
        }
      } catch {
        break;
      }
    }
  } catch {
    // Optional header inspection.
  }
  return {
    formatted: lines.join("\n"),
    contentType,
    contentEncoding,
    status,
    statusMessage,
  };
}

function installHttpUrlConnectionHooks(
  captureBodies: boolean,
  javaCtx: JavaNetworkContext
): void {
  const hucStates = new Map<number, HucConnState>();

  const getOrCreateConnState = (conn: any): { id: number; state: HucConnState } => {
    const id = javaCtx.identityHashCode(conn);
    let state = hucStates.get(id);
    if (!state) {
      if (hucStates.size >= MAX_TRACKED_HUC_CONNS) {
        const oldestKey = hucStates.keys().next().value;
        if (oldestKey !== undefined) {
          hucStates.delete(oldestKey);
        }
      }
      const info = extractUrlInfo(conn);
      const now = Date.now();
      const captured = javaCtx.captureJavaCallStack();
      state = {
        url: info.url,
        host: info.host,
        method: "",
        startMs: now,
        reqTsMs: now,
        callStack: captured.callStack,
        threadName: captured.threadName,
        reqHeaders: [],
        reqContentType: "",
        reqChunks: [],
        reqCapturedBytes: 0,
        reqTotalBytes: 0,
        status: "",
        statusMessage: "",
        resHeaders: "",
        resContentType: "",
        resContentEncoding: "",
        resChunks: [],
        resCapturedBytes: 0,
        resTotalBytes: 0,
        durationMs: -1,
        emittedExchange: false,
      };
      hucStates.set(id, state);
    } else if (!state.url) {
      const info = extractUrlInfo(conn);
      state.url = info.url;
      state.host = info.host;
    }
    return { id, state };
  };

  const emitHucExchange = (connId: number, state: HucConnState): void => {
    if (state.emittedExchange) return;
    state.emittedExchange = true;
    hucStates.delete(connId);

    const args: Record<string, string> = {};
    if (state.url) args.url = state.url;
    if (state.host) args.host = state.host;
    if (state.method) args.method = state.method;
    if (state.status) args.status = state.status;
    if (state.statusMessage) args.status_message = state.statusMessage;
    if (state.durationMs >= 0) args.duration_ms = String(state.durationMs);
    attachCallStackArgs(args, state.callStack, state.threadName, state.reqTsMs);
    if (state.reqHeaders.length > 0) {
      args.request_headers = state.reqHeaders.join("\n");
    }
    if (state.resHeaders) {
      args.response_headers = state.resHeaders;
    }

    if (captureBodies && state.reqTotalBytes > 0) {
      const reqBytes = concatUint8Arrays(state.reqChunks, state.reqCapturedBytes);
      attachCapturedBodyArgs(
        args,
        "request",
        reqBytes,
        state.reqTotalBytes,
        state.reqContentType
      );
    }

    if (captureBodies && state.resTotalBytes > 0) {
      const encLower = state.resContentEncoding.trim().toLowerCase();
      if (encLower && encLower !== "identity") {
        if (state.resContentType) {
          args.response_content_type = safeStr(state.resContentType, 128);
        }
        args.response_body_bytes = String(state.resTotalBytes);
        args.response_body = `<compressed: ${encLower}, ${state.resTotalBytes} bytes>`;
      } else {
        const resBytes = concatUint8Arrays(state.resChunks, state.resCapturedBytes);
        attachCapturedBodyArgs(
          args,
          "response",
          resBytes,
          state.resTotalBytes,
          state.resContentType
        );
      }
    }

    emitEvent("network", "HttpURLConnection.exchange", args);
  };

  interface TeeOutEntry {
    delegate: any;
    connState: HucConnState;
  }
  interface TeeInEntry {
    delegate: any;
    connId: number;
    connState: HucConnState;
  }
  const teeOutMap = new Map<number, TeeOutEntry>();
  const teeInMap = new Map<number, TeeInEntry>();
  let TeeOutputStreamCls: any = null;
  let TeeInputStreamCls: any = null;

  if (captureBodies) {
    try {
      TeeOutputStreamCls = Java.registerClass({
        name: "com.fridascope.internal.TeeOutputStream",
        superClass: Java.use("java.io.OutputStream"),
        methods: {
          write: [
            {
              returnType: "void",
              argumentTypes: ["int"],
              implementation: function (b: number) {
                const entry = teeOutMap.get(javaCtx.identityHashCode(this));
                if (entry) {
                  try {
                    const st = entry.connState;
                    st.reqTotalBytes += 1;
                    if (
                      !isBinaryMediaType(st.reqContentType) &&
                      st.reqCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                    ) {
                      st.reqChunks.push(new Uint8Array([b & 0xff]));
                      st.reqCapturedBytes += 1;
                    }
                  } catch {
                    // Observe-only.
                  }
                  entry.delegate.write.overload("int").call(entry.delegate, b);
                }
              },
            },
            {
              returnType: "void",
              argumentTypes: ["[B"],
              implementation: function (buf: any) {
                const entry = teeOutMap.get(javaCtx.identityHashCode(this));
                if (entry) {
                  try {
                    const len = buf ? Number(buf.length) : 0;
                    if (Number.isFinite(len) && len > 0) {
                      const st = entry.connState;
                      st.reqTotalBytes += len;
                      if (
                        !isBinaryMediaType(st.reqContentType) &&
                        st.reqCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                      ) {
                        const remain = MAX_FULL_BODY_CAPTURE_BYTES - st.reqCapturedBytes;
                        const copyLen = Math.min(len, remain);
                        if (copyLen > 0) {
                          st.reqChunks.push(javaBytesToUint8Array(buf, 0, copyLen));
                          st.reqCapturedBytes += copyLen;
                        }
                      }
                    }
                  } catch {
                    // Observe-only.
                  }
                  entry.delegate.write.overload("[B").call(entry.delegate, buf);
                }
              },
            },
            {
              returnType: "void",
              argumentTypes: ["[B", "int", "int"],
              implementation: function (buf: any, off: number, len: number) {
                const entry = teeOutMap.get(javaCtx.identityHashCode(this));
                if (entry) {
                  try {
                    if (buf && len > 0) {
                      const st = entry.connState;
                      st.reqTotalBytes += len;
                      if (
                        !isBinaryMediaType(st.reqContentType) &&
                        st.reqCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                      ) {
                        const remain = MAX_FULL_BODY_CAPTURE_BYTES - st.reqCapturedBytes;
                        const copyLen = Math.min(len, remain);
                        if (copyLen > 0) {
                          st.reqChunks.push(javaBytesToUint8Array(buf, off, copyLen));
                          st.reqCapturedBytes += copyLen;
                        }
                      }
                    }
                  } catch {
                    // Observe-only.
                  }
                  entry.delegate.write.overload("[B", "int", "int").call(
                    entry.delegate,
                    buf,
                    off,
                    len
                  );
                }
              },
            },
          ],
          flush: {
            returnType: "void",
            argumentTypes: [],
            implementation: function () {
              const entry = teeOutMap.get(javaCtx.identityHashCode(this));
              if (entry) {
                entry.delegate.flush();
              }
            },
          },
          close: {
            returnType: "void",
            argumentTypes: [],
            implementation: function () {
              const id = javaCtx.identityHashCode(this);
              const entry = teeOutMap.get(id);
              teeOutMap.delete(id);
              if (entry) {
                entry.delegate.close();
              }
            },
          },
        },
      });

      TeeInputStreamCls = Java.registerClass({
        name: "com.fridascope.internal.TeeInputStream",
        superClass: Java.use("java.io.InputStream"),
        methods: {
          read: [
            {
              returnType: "int",
              argumentTypes: [],
              implementation: function () {
                const entry = teeInMap.get(javaCtx.identityHashCode(this));
                if (!entry) return -1;
                const b = entry.delegate.read.overload().call(entry.delegate);
                try {
                  if (b >= 0) {
                    const st = entry.connState;
                    st.resTotalBytes += 1;
                    if (
                      !isBinaryMediaType(st.resContentType) &&
                      st.resCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                    ) {
                      st.resChunks.push(new Uint8Array([b & 0xff]));
                      st.resCapturedBytes += 1;
                    }
                  } else {
                    emitHucExchange(entry.connId, entry.connState);
                  }
                } catch {
                  // Observe-only.
                }
                return b;
              },
            },
            {
              returnType: "int",
              argumentTypes: ["[B"],
              implementation: function (buf: any) {
                const entry = teeInMap.get(javaCtx.identityHashCode(this));
                if (!entry) return -1;
                const n = entry.delegate.read.overload("[B").call(entry.delegate, buf);
                try {
                  if (n > 0) {
                    const st = entry.connState;
                    st.resTotalBytes += n;
                    if (
                      !isBinaryMediaType(st.resContentType) &&
                      st.resCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                    ) {
                      const remain = MAX_FULL_BODY_CAPTURE_BYTES - st.resCapturedBytes;
                      const copyLen = Math.min(n, remain);
                      if (copyLen > 0) {
                        st.resChunks.push(javaBytesToUint8Array(buf, 0, copyLen));
                        st.resCapturedBytes += copyLen;
                      }
                    }
                  } else if (n < 0) {
                    emitHucExchange(entry.connId, entry.connState);
                  }
                } catch {
                  // Observe-only.
                }
                return n;
              },
            },
            {
              returnType: "int",
              argumentTypes: ["[B", "int", "int"],
              implementation: function (buf: any, off: number, len: number) {
                const entry = teeInMap.get(javaCtx.identityHashCode(this));
                if (!entry) return -1;
                const n = entry.delegate.read.overload("[B", "int", "int").call(
                  entry.delegate,
                  buf,
                  off,
                  len
                );
                try {
                  if (n > 0) {
                    const st = entry.connState;
                    st.resTotalBytes += n;
                    if (
                      !isBinaryMediaType(st.resContentType) &&
                      st.resCapturedBytes < MAX_FULL_BODY_CAPTURE_BYTES
                    ) {
                      const remain = MAX_FULL_BODY_CAPTURE_BYTES - st.resCapturedBytes;
                      const copyLen = Math.min(n, remain);
                      if (copyLen > 0) {
                        st.resChunks.push(javaBytesToUint8Array(buf, off, copyLen));
                        st.resCapturedBytes += copyLen;
                      }
                    }
                  } else if (n < 0) {
                    emitHucExchange(entry.connId, entry.connState);
                  }
                } catch {
                  // Observe-only.
                }
                return n;
              },
            },
          ],
          available: {
            returnType: "int",
            argumentTypes: [],
            implementation: function () {
              const entry = teeInMap.get(javaCtx.identityHashCode(this));
              return entry ? entry.delegate.available() : 0;
            },
          },
          skip: {
            returnType: "long",
            argumentTypes: ["long"],
            implementation: function (n: number) {
              const entry = teeInMap.get(javaCtx.identityHashCode(this));
              return entry ? entry.delegate.skip(n) : 0;
            },
          },
          close: {
            returnType: "void",
            argumentTypes: [],
            implementation: function () {
              const id = javaCtx.identityHashCode(this);
              const entry = teeInMap.get(id);
              teeInMap.delete(id);
              try {
                if (entry) {
                  emitHucExchange(entry.connId, entry.connState);
                }
              } catch {
                // Observe-only.
              }
              if (entry) {
                entry.delegate.close();
              }
            },
          },
        },
      });
    } catch (err) {
      TeeOutputStreamCls = null;
      TeeInputStreamCls = null;
      emitWarning(`HttpURLConnection tee stream registration skipped: ${safeStr(err, 180)}`);
    }
  }

  registerTeardown(() => {
    hucStates.clear();
    teeOutMap.clear();
    teeInMap.clear();
  });

  try {
    const URL = Java.use("java.net.URL");
    try {
      const openConnection = URL.openConnection.overload();
      openConnection.implementation = function () {
        try {
          const captured = javaCtx.captureJavaCallStack();
          const args: Record<string, string> = {
            url: safeStr(this.toString(), 2048),
            host: safeStr(this.getHost(), 256),
          };
          attachCallStackArgs(args, captured.callStack, captured.threadName, Date.now());
          emitEvent("network", "URL.openConnection", args);
        } catch {
          // Observe-only.
        }
        return openConnection.call(this);
      };
      registerTeardown(() => {
        openConnection.implementation = null;
      });
    } catch (err) {
      emitWarning(`Skipped URL.openConnection(): ${safeStr(err, 180)}`);
    }

    try {
      const openWithProxy = URL.openConnection.overload("java.net.Proxy");
      openWithProxy.implementation = function (proxy: unknown) {
        try {
          const captured = javaCtx.captureJavaCallStack();
          const args: Record<string, string> = {
            url: safeStr(this.toString(), 2048),
            host: safeStr(this.getHost(), 256),
            proxy: safeStr(proxy, 128),
          };
          attachCallStackArgs(args, captured.callStack, captured.threadName, Date.now());
          emitEvent("network", "URL.openConnection", args);
        } catch {
          // Observe-only.
        }
        return openWithProxy.call(this, proxy);
      };
      registerTeardown(() => {
        openWithProxy.implementation = null;
      });
    } catch {
      // Optional Proxy overload; skip silently if unavailable.
    }
  } catch (err) {
    emitWarning(`Skipped java.net.URL hooks: ${safeStr(err, 180)}`);
  }

  // Hook only the first matching concrete implementation (HttpURLConnectionImpl handles both HTTP
  // and delegated HTTPS calls on Android OkHttp HUC; hooking both would double-count HTTPS headers).
  const headerTargetClasses = [
    "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
    "com.android.okhttp.internal.huc.DelegatingHttpsURLConnection",
    "java.net.URLConnection",
  ];
  let hookedHeaderClass = false;
  for (const clsName of headerTargetClasses) {
    try {
      const cls = Java.use(clsName);
      let hookedOnThisClass = false;
      for (const methodName of ["setRequestProperty", "addRequestProperty"] as const) {
        try {
          const overload = cls[methodName].overload(
            "java.lang.String",
            "java.lang.String"
          );
          overload.implementation = function (key: string, value: string) {
            try {
              const info = extractUrlInfo(this);
              const safeKey = safeStr(key, 128);
              const safeVal = safeStr(value, 2048);
              const { state } = getOrCreateConnState(this);
              if (safeKey && state.reqHeaders.length < MAX_HTTP_HEADERS) {
                state.reqHeaders.push(`${safeKey}: ${safeVal}`);
                if (safeKey.toLowerCase() === "content-type" && !state.reqContentType) {
                  state.reqContentType = safeVal;
                }
              }
              emitEvent("network", `HttpURLConnection.${methodName}`, {
                url: info.url,
                host: info.host,
                header: safeKey,
                value: safeVal,
              });
            } catch {
              // Observe-only.
            }
            return overload.call(this, key, value);
          };
          registerTeardown(() => {
            overload.implementation = null;
          });
          hookedOnThisClass = true;
        } catch {
          // Overload not declared on this concrete class; continue gracefully.
        }
      }
      if (hookedOnThisClass) {
        hookedHeaderClass = true;
        break;
      }
    } catch {
      // Class unavailable on this Android runtime; fall back cleanly.
    }
  }
  if (!hookedHeaderClass) {
    emitWarning("No HttpURLConnection header class matched on this runtime.");
  }

  const responseTargetClasses = [
    "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
    "com.android.okhttp.internal.huc.DelegatingHttpsURLConnection",
    "java.net.HttpURLConnection",
  ];
  for (const clsName of responseTargetClasses) {
    try {
      const cls = Java.use(clsName);
      const getResponseCode = cls.getResponseCode.overload();
      getResponseCode.implementation = function () {
        try {
          getOrCreateConnState(this);
        } catch {
          // Observe-only.
        }
        let code: any;
        try {
          code = getResponseCode.call(this);
        } catch (err) {
          try {
            const info = extractUrlInfo(this);
            const { state } = getOrCreateConnState(this);
            const method = safeStr(this.getRequestMethod(), 16) || state.method;
            state.url = info.url || state.url;
            state.host = info.host || state.host;
            state.method = method;
            state.durationMs = Math.max(0, Date.now() - state.startMs);
            const errArgs: Record<string, string> = {
              url: state.url,
              host: state.host,
              method,
              duration_ms: String(state.durationMs),
              error: safeStr(err, 256),
            };
            attachCallStackArgs(errArgs, state.callStack, state.threadName, state.reqTsMs);
            if (state.reqHeaders.length > 0) {
              errArgs.request_headers = state.reqHeaders.join("\n");
            }
            emitEvent("network", "HttpURLConnection.getResponseCode", errArgs);
          } catch {
            // Observe-only.
          }
          throw err;
        }
        try {
          const info = extractUrlInfo(this);
          const method = safeStr(this.getRequestMethod(), 16);
          const statusStr = safeStr(code, 16);
          const hdrInfo = extractHucResponseHeaders(this);
          const { state } = getOrCreateConnState(this);
          state.url = info.url || state.url;
          state.host = info.host || state.host;
          state.method = method || state.method;
          state.status = statusStr;
          let statusMsg = hdrInfo.statusMessage;
          if (!statusMsg) {
            try {
              const rawMsg = this.getResponseMessage();
              if (rawMsg !== null && rawMsg !== undefined) {
                statusMsg = safeStr(rawMsg, 64).trim();
              }
            } catch {
              // Optional getResponseMessage().
            }
          }
          state.statusMessage = statusMsg;
          state.resHeaders = hdrInfo.formatted;
          state.resContentType = hdrInfo.contentType;
          state.resContentEncoding = hdrInfo.contentEncoding;
          state.durationMs = Math.max(0, Date.now() - state.startMs);

          const eventArgs: Record<string, string> = {
            url: info.url,
            host: info.host,
            method,
            status: statusStr,
            duration_ms: String(state.durationMs),
          };
          attachCallStackArgs(eventArgs, state.callStack, state.threadName, state.reqTsMs);
          if (statusMsg) {
            eventArgs.status_message = statusMsg;
          }
          if (state.reqHeaders.length > 0) {
            eventArgs.request_headers = state.reqHeaders.join("\n");
          }
          if (hdrInfo.formatted) {
            eventArgs.response_headers = hdrInfo.formatted;
          }
          if (captureBodies && state.reqTotalBytes > 0) {
            const reqBytes = concatUint8Arrays(state.reqChunks, state.reqCapturedBytes);
            attachCapturedBodyArgs(
              eventArgs,
              "request",
              reqBytes,
              state.reqTotalBytes,
              state.reqContentType
            );
          }

          emitEvent("network", "HttpURLConnection.getResponseCode", eventArgs);
        } catch {
          // Observe-only.
        }
        return code;
      };
      registerTeardown(() => {
        getResponseCode.implementation = null;
      });

      try {
        const connectOverload = cls.connect.overload();
        connectOverload.implementation = function () {
          try {
            getOrCreateConnState(this);
          } catch {
            // Observe-only.
          }
          try {
            return connectOverload.call(this);
          } catch (err) {
            try {
              const info = extractUrlInfo(this);
              const { state } = getOrCreateConnState(this);
              const method = safeStr(this.getRequestMethod(), 16) || state.method;
              state.url = info.url || state.url;
              state.host = info.host || state.host;
              state.method = method;
              state.durationMs = Math.max(0, Date.now() - state.startMs);
              const errArgs: Record<string, string> = {
                url: state.url,
                host: state.host,
                method,
                duration_ms: String(state.durationMs),
                error: safeStr(err, 256),
              };
              attachCallStackArgs(errArgs, state.callStack, state.threadName, state.reqTsMs);
              if (state.reqHeaders.length > 0) {
                errArgs.request_headers = state.reqHeaders.join("\n");
              }
              emitEvent("network", "HttpURLConnection.connect", errArgs);
            } catch {
              // Observe-only.
            }
            throw err;
          }
        };
        registerTeardown(() => {
          connectOverload.implementation = null;
        });
      } catch {
        // Optional connect() hook.
      }

      try {
        const getOutputStream = cls.getOutputStream.overload();
        getOutputStream.implementation = function () {
          try {
            getOrCreateConnState(this);
          } catch {
            // Observe-only.
          }
          let rawOut: any;
          try {
            rawOut = getOutputStream.call(this);
          } catch (err) {
            try {
              const info = extractUrlInfo(this);
              const { state } = getOrCreateConnState(this);
              const method = safeStr(this.getRequestMethod(), 16) || state.method;
              state.url = info.url || state.url;
              state.host = info.host || state.host;
              state.method = method;
              state.durationMs = Math.max(0, Date.now() - state.startMs);
              const errArgs: Record<string, string> = {
                url: state.url,
                host: state.host,
                method,
                duration_ms: String(state.durationMs),
                error: safeStr(err, 256),
              };
              attachCallStackArgs(errArgs, state.callStack, state.threadName, state.reqTsMs);
              if (state.reqHeaders.length > 0) {
                errArgs.request_headers = state.reqHeaders.join("\n");
              }
              emitEvent("network", "HttpURLConnection.getOutputStream", errArgs);
            } catch {
              // Observe-only.
            }
            throw err;
          }
          if (rawOut === null || rawOut === undefined) return rawOut;
          if (!captureBodies || TeeOutputStreamCls === null) return rawOut;
          try {
            const { state } = getOrCreateConnState(this);
            const wrapped = TeeOutputStreamCls.$new();
            const wrappedId = javaCtx.identityHashCode(wrapped);
            teeOutMap.set(wrappedId, { delegate: rawOut, connState: state });
            return wrapped;
          } catch {
            return rawOut;
          }
        };
        registerTeardown(() => {
          getOutputStream.implementation = null;
        });
      } catch {
        // Optional getOutputStream() hook.
      }

      if (captureBodies && TeeOutputStreamCls !== null && TeeInputStreamCls !== null) {
        for (const streamMethod of ["getInputStream", "getErrorStream"] as const) {
          try {
            const streamOverload = cls[streamMethod].overload();
            streamOverload.implementation = function () {
              try {
                getOrCreateConnState(this);
              } catch {
                // Observe-only.
              }
              let rawIn: any;
              try {
                rawIn = streamOverload.call(this);
              } catch (err) {
                if (streamMethod === "getInputStream") {
                  try {
                    const info = extractUrlInfo(this);
                    const { state } = getOrCreateConnState(this);
                    const method = safeStr(this.getRequestMethod(), 16) || state.method;
                    state.url = info.url || state.url;
                    state.host = info.host || state.host;
                    state.method = method;
                    state.durationMs = Math.max(0, Date.now() - state.startMs);
                    const errArgs: Record<string, string> = {
                      url: state.url,
                      host: state.host,
                      method,
                      duration_ms: String(state.durationMs),
                      error: safeStr(err, 256),
                    };
                    attachCallStackArgs(errArgs, state.callStack, state.threadName, state.reqTsMs);
                    emitEvent("network", "HttpURLConnection.getInputStream", errArgs);
                  } catch {
                    // Observe-only.
                  }
                }
                throw err;
              }
              if (rawIn === null || rawIn === undefined) return rawIn;
              try {
                const { id, state } = getOrCreateConnState(this);
                if (!state.status) {
                  try {
                    state.method = safeStr(this.getRequestMethod(), 16);
                    const hdrInfo = extractHucResponseHeaders(this);
                    if (hdrInfo.status) state.status = hdrInfo.status;
                    if (hdrInfo.statusMessage) state.statusMessage = hdrInfo.statusMessage;
                    if (hdrInfo.formatted) state.resHeaders = hdrInfo.formatted;
                    if (hdrInfo.contentType) state.resContentType = hdrInfo.contentType;
                    if (hdrInfo.contentEncoding) state.resContentEncoding = hdrInfo.contentEncoding;
                    if (state.durationMs < 0) {
                      state.durationMs = Math.max(0, Date.now() - state.startMs);
                    }
                  } catch {
                    // Best-effort metadata fill.
                  }
                }
                const wrapped = TeeInputStreamCls.$new();
                const wrappedId = javaCtx.identityHashCode(wrapped);
                teeInMap.set(wrappedId, { delegate: rawIn, connId: id, connState: state });
                return wrapped;
              } catch {
                return rawIn;
              }
            };
            registerTeardown(() => {
              streamOverload.implementation = null;
            });
          } catch {
            // Optional stream hook.
          }
        }
      }
      break;
    } catch {
      // Try next fallback class.
    }
  }
}

function installOkHttpHooks(
  captureBodies: boolean,
  javaCtx: JavaNetworkContext
): void {
  const realCallCandidates = [
    "okhttp3.internal.connection.RealCall",
    "okhttp3.RealCall",
  ];

  const enqueueStacks = new Map<number, StashedCallStack>();
  registerTeardown(() => {
    enqueueStacks.clear();
  });

  const stashEnqueueStack = (call: any): void => {
    const id = javaCtx.identityHashCode(call);
    if (enqueueStacks.size >= MAX_STASHED_ENQUEUE_STACKS && !enqueueStacks.has(id)) {
      const oldestKey = enqueueStacks.keys().next().value;
      if (oldestKey !== undefined) {
        enqueueStacks.delete(oldestKey);
      }
    }
    const captured = javaCtx.captureJavaCallStack();
    enqueueStacks.set(id, {
      callStack: captured.callStack,
      threadName: captured.threadName,
      reqTsMs: Date.now(),
    });
  };

  const popOrCaptureCallStack = (call: any, fallbackTsMs: number): StashedCallStack => {
    const id = javaCtx.identityHashCode(call);
    const stashed = enqueueStacks.get(id);
    if (stashed !== undefined) {
      enqueueStacks.delete(id);
      return stashed;
    }
    const captured = javaCtx.captureJavaCallStack();
    return {
      callStack: captured.callStack,
      threadName: captured.threadName,
      reqTsMs: fallbackTsMs,
    };
  };

  let hookedOkHttp = false;

  for (const clsName of realCallCandidates) {
    try {
      const RealCall = Java.use(clsName);
      let hookedUnified = false;

      // Primary: hooking getResponseWithInterceptorChain captures BOTH sync execute()
      // and async enqueue() after transparent gzip decoding, with zero double-counting.
      const chainCandidates = [
        "getResponseWithInterceptorChain$okhttp",
        "getResponseWithInterceptorChain",
      ];
      for (const methodName of chainCandidates) {
        try {
          if (!RealCall[methodName]) continue;
          const chainOverload = RealCall[methodName].overload();
          chainOverload.implementation = function () {
            const startMs = Date.now();
            const stackInfo = popOrCaptureCallStack(this, startMs);
            const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
            attachCallStackArgs(
              reqArgs,
              stackInfo.callStack,
              stackInfo.threadName,
              stackInfo.reqTsMs
            );
            try {
              const response = chainOverload.call(this);
              try {
                reqArgs.duration_ms = String(Math.max(0, Date.now() - startMs));
                attachOkHttpResponseArgs(reqArgs, response, captureBodies);
                emitEvent("network", "OkHttp.request", reqArgs);
              } catch {
                // Observe-only.
              }
              return response;
            } catch (err) {
              try {
                reqArgs.duration_ms = String(Math.max(0, Date.now() - startMs));
                reqArgs.error = safeStr(err, 256);
                emitEvent("network", "OkHttp.request", reqArgs);
              } catch {
                // Observe-only.
              }
              throw err;
            }
          };
          registerTeardown(() => {
            chainOverload.implementation = null;
          });
          hookedUnified = true;
          break;
        } catch {
          // Try next chain candidate.
        }
      }

      if (hookedUnified) {
        // Stash originating caller thread stack on enqueue() without emitting a duplicate event.
        try {
          if (RealCall.enqueue) {
            const enqueueStashOverload = RealCall.enqueue.overload("okhttp3.Callback");
            enqueueStashOverload.implementation = function (callback: unknown) {
              try {
                stashEnqueueStack(this);
              } catch {
                // Observe-only.
              }
              return enqueueStashOverload.call(this, callback);
            };
            registerTeardown(() => {
              enqueueStashOverload.implementation = null;
            });
          }
        } catch {
          // Optional enqueue(okhttp3.Callback) stashing; worker/sync capture still succeeds.
        }
        hookedOkHttp = true;
        break;
      }

      // Fallback when getResponseWithInterceptorChain is absent or obfuscated.
      let hookedOnClass = false;
      try {
        const executeOverload = RealCall.execute.overload();
        executeOverload.implementation = function () {
          const startMs = Date.now();
          const stackInfo = popOrCaptureCallStack(this, startMs);
          const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
          attachCallStackArgs(
            reqArgs,
            stackInfo.callStack,
            stackInfo.threadName,
            stackInfo.reqTsMs
          );
          try {
            const response = executeOverload.call(this);
            try {
              reqArgs.duration_ms = String(Math.max(0, Date.now() - startMs));
              attachOkHttpResponseArgs(reqArgs, response, captureBodies);
              emitEvent("network", "OkHttp.execute", reqArgs);
            } catch {
              // Observe-only.
            }
            return response;
          } catch (err) {
            try {
              reqArgs.duration_ms = String(Math.max(0, Date.now() - startMs));
              reqArgs.error = safeStr(err, 256);
              emitEvent("network", "OkHttp.execute", reqArgs);
            } catch {
              // Observe-only.
            }
            throw err;
          }
        };
        registerTeardown(() => {
          executeOverload.implementation = null;
        });
        hookedOnClass = true;
      } catch {
        // execute() missing or obfuscated on this candidate.
      }

      try {
        const enqueueOverload = RealCall.enqueue.overload("okhttp3.Callback");
        enqueueOverload.implementation = function (callback: unknown) {
          try {
            const captured = javaCtx.captureJavaCallStack();
            const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
            attachCallStackArgs(
              reqArgs,
              captured.callStack,
              captured.threadName,
              Date.now()
            );
            emitEvent("network", "OkHttp.enqueue", reqArgs);
          } catch {
            // Observe-only.
          }
          return enqueueOverload.call(this, callback);
        };
        registerTeardown(() => {
          enqueueOverload.implementation = null;
        });
        hookedOnClass = true;
      } catch {
        // enqueue(okhttp3.Callback) missing or obfuscated on this candidate.
      }

      if (hookedOnClass) {
        hookedOkHttp = true;
        break;
      }
    } catch {
      // Class not loaded or obfuscated; try next candidate.
    }
  }

  if (!hookedOkHttp) {
    emitWarning(
      "OkHttp RealCall class unavailable (absent or obfuscated); OkHttp hooks skipped."
    );
  }
}

function installCronetAndHttpEngineHooks(javaCtx: JavaNetworkContext): void {
  // Target concrete builder implementations only (never abstract UrlRequest$Builder).
  const concreteBuilders: Array<{ className: string; api: string }> = [
    {
      className: "org.chromium.net.impl.UrlRequestBuilderImpl",
      api: "Cronet.request",
    },
    {
      className: "android.net.http.UrlRequestBuilderImpl",
      api: "HttpEngine.request",
    },
  ];

  let hookedCronetBuilder = false;

  for (const target of concreteBuilders) {
    try {
      const BuilderCls = Java.use(target.className);
      if (!BuilderCls || !BuilderCls.build) continue;
      const buildOverload = BuilderCls.build.overload();
      buildOverload.implementation = function () {
        try {
          const captured = javaCtx.captureJavaCallStack();
          const args: Record<string, string> = {};
          const url = readJavaFieldOrGetter(
            this,
            ["getUrl"],
            ["mUrl", "url"],
            2048
          );
          if (url) {
            args.url = url;
            const host = extractHostFromUrlString(url);
            if (host) args.host = host;
          }
          const method = readJavaFieldOrGetter(
            this,
            ["getHttpMethod", "getMethod"],
            ["mMethod", "mHttpMethod", "method"],
            32
          );
          if (method) {
            args.method = method;
          }
          attachCallStackArgs(
            args,
            captured.callStack,
            captured.threadName,
            Date.now()
          );
          emitEvent("network", target.api, args);
        } catch {
          // Observe-only.
        }
        return buildOverload.call(this);
      };
      registerTeardown(() => {
        buildOverload.implementation = null;
      });
      if (target.api === "Cronet.request") {
        hookedCronetBuilder = true;
      }
    } catch {
      // Silent no-op when Cronet / HttpEngine concrete builder is absent.
    }
  }

  // Fallback for Cronet runtimes without UrlRequestBuilderImpl: concrete engine classes.
  if (!hookedCronetBuilder) {
    const concreteCronetEngines = [
      "org.chromium.net.impl.CronetUrlRequestContext",
      "org.chromium.net.impl.JavaCronetEngine",
    ];
    for (const engineClsName of concreteCronetEngines) {
      try {
        const EngineCls = Java.use(engineClsName);
        if (!EngineCls || !EngineCls.newUrlRequestBuilder) continue;
        const newBuilderOverload = EngineCls.newUrlRequestBuilder.overload(
          "java.lang.String",
          "org.chromium.net.UrlRequest$Callback",
          "java.util.concurrent.Executor"
        );
        newBuilderOverload.implementation = function (
          url: string,
          callback: unknown,
          executor: unknown
        ) {
          try {
            const captured = javaCtx.captureJavaCallStack();
            const safeUrl = safeStr(url, 2048);
            const args: Record<string, string> = {};
            if (safeUrl) {
              args.url = safeUrl;
              const host = extractHostFromUrlString(safeUrl);
              if (host) args.host = host;
            }
            attachCallStackArgs(
              args,
              captured.callStack,
              captured.threadName,
              Date.now()
            );
            emitEvent("network", "Cronet.request", args);
          } catch {
            // Observe-only.
          }
          return newBuilderOverload.call(this, url, callback, executor);
        };
        registerTeardown(() => {
          newBuilderOverload.implementation = null;
        });
        break;
      } catch {
        // Silent no-op when concrete Cronet engine class is absent.
      }
    }
  }
}

function formatIpv6(bytes: Uint8Array): string {
  // Check IPv4-mapped IPv6 (::ffff:a.b.c.d)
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

  // Check IPv6 loopback (::1)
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

export function installNetworkJavaHooks(captureNetworkBodies: boolean = true): void {
  const javaCtx = createJavaNetworkContext();
  installHttpUrlConnectionHooks(captureNetworkBodies, javaCtx);
  installOkHttpHooks(captureNetworkBodies, javaCtx);
  installCronetAndHttpEngineHooks(javaCtx);
}

export function installNetworkNativeHooks(): void {
  const connectPtr = findNativeExport(["libc.so"], "connect");
  if (connectPtr !== null) {
    try {
      const allowConnect = createRateLimiter(120);
      Interceptor.attach(connectPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          if (isFridaInternalCaller(this.returnAddress)) return;
          try {
            const fd = args[0].toInt32();
            const addrPtr = args[1];
            const addrLen = args[2].toUInt32();
            if (addrPtr.isNull() || addrLen < 2) return;

            const family = addrPtr.readU16();

            if (family === AF_INET && addrLen >= 8) {
              const port = (addrPtr.add(2).readU8() << 8) | addrPtr.add(3).readU8();
              const b0 = addrPtr.add(4).readU8();
              const b1 = addrPtr.add(5).readU8();
              const b2 = addrPtr.add(6).readU8();
              const b3 = addrPtr.add(7).readU8();
              const host = `${b0}.${b1}.${b2}.${b3}`;

              if (port === FRIDA_DEFAULT_PORT && isLoopbackHost(host)) {
                emitDetection("frida-probe", "libc.connect", `${host}:${port}`);
              }

              if (!allowConnect()) return;
              emitEvent("network", "libc.connect", {
                family: "AF_INET",
                host,
                port: String(port),
                fd: String(fd),
              });
            } else if (family === AF_INET6 && addrLen >= 24) {
              const port = (addrPtr.add(2).readU8() << 8) | addrPtr.add(3).readU8();
              const rawAddr = addrPtr.add(8).readByteArray(16);
              if (rawAddr === null) return;
              const host = formatIpv6(new Uint8Array(rawAddr));

              if (port === FRIDA_DEFAULT_PORT && isLoopbackHost(host)) {
                emitDetection("frida-probe", "libc.connect", `[${host}]:${port}`);
              }

              if (!allowConnect()) return;
              emitEvent("network", "libc.connect", {
                family: "AF_INET6",
                host,
                port: String(port),
                fd: String(fd),
              });
            } else if (family === AF_UNIX && addrLen > 2) {
              // Skip routine AF_UNIX sockets, but still inspect path read-only for Frida/root probes.
              const pathMax = Math.min(addrLen - 2, 108);
              const firstByte = addrPtr.add(2).readU8();
              const isAbstract = firstByte === 0;
              const exactLen = isAbstract ? pathMax - 1 : pathMax;
              if (exactLen > 0) {
                const pathPtr = isAbstract ? addrPtr.add(3) : addrPtr.add(2);
                const unixPath = safeReadBytesFast(pathPtr, exactLen);
                const probe = classifyPathProbe(unixPath, { includeProcMaps: false });
                if (probe !== null) {
                  emitDetection(probe.kind, "libc.connect", unixPath);
                }
              }
            }
          } catch {
            // Observe-only; never destabilize target socket calls.
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach libc.connect: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!connect not found; native connect hook skipped.");
  }

  const sendPtr = findNativeExport(["libc.so"], "send");
  if (sendPtr !== null) {
    try {
      const allowSend = createRateLimiter(60);
      Interceptor.attach(sendPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const fd = args[0].toInt32();
            const bufPtr = args[1];
            const lenArg = args[2];
            // Guard 64-bit size_t before toUInt32() so values >= 2^32 cannot truncate past MAX_SANE_SEND_LEN.
            if (
              bufPtr.isNull() ||
              lenArg.isNull() ||
              lenArg.compare(MAX_SANE_SEND_LEN) > 0
            ) {
              return;
            }
            const rawLen = lenArg.toUInt32();
            if (rawLen === 0 || rawLen > MAX_SANE_SEND_LEN) {
              return;
            }
            if (!allowSend()) return;

            const preview = summarizeNativeBuffer(bufPtr, rawLen, 1024, true);
            emitEvent("network", "libc.send", {
              fd: String(fd),
              len: String(rawLen),
              preview,
            });
          } catch {
            // Observe-only.
          }
        },
      });
    } catch (err) {
      emitWarning(`Failed to attach libc.send: ${safeStr(err, 180)}`);
    }
  } else {
    emitWarning("Native export libc.so!send not found; native send hook skipped.");
  }
}
