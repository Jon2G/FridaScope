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

interface HucConnState {
  url: string;
  host: string;
  method: string;
  startMs: number;
  reqHeaders: string[];
  reqContentType: string;
  reqChunks: Uint8Array[];
  reqCapturedBytes: number;
  reqTotalBytes: number;
  status: string;
  resHeaders: string;
  resContentType: string;
  resContentEncoding: string;
  resChunks: Uint8Array[];
  resCapturedBytes: number;
  resTotalBytes: number;
  durationMs: number;
  emittedExchange: boolean;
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
    try {
      args.status = safeStr(response.code(), 16);
    } catch {
      // Obfuscated response.code().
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
} {
  let contentType = "";
  let contentEncoding = "";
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
          // Index 0 is the HTTP status line (null key); skip cleanly.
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
  };
}

function installHttpUrlConnectionHooks(captureBodies: boolean): void {
  const JavaSystem = Java.use("java.lang.System");
  const hucStates = new Map<number, HucConnState>();

  const getOrCreateConnState = (conn: any): { id: number; state: HucConnState } => {
    const id = Number(JavaSystem.identityHashCode(conn));
    let state = hucStates.get(id);
    if (!state) {
      if (hucStates.size >= MAX_TRACKED_HUC_CONNS) {
        const oldestKey = hucStates.keys().next().value;
        if (oldestKey !== undefined) {
          hucStates.delete(oldestKey);
        }
      }
      const info = extractUrlInfo(conn);
      state = {
        url: info.url,
        host: info.host,
        method: "",
        startMs: Date.now(),
        reqHeaders: [],
        reqContentType: "",
        reqChunks: [],
        reqCapturedBytes: 0,
        reqTotalBytes: 0,
        status: "",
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
    if (state.durationMs >= 0) args.duration_ms = String(state.durationMs);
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
                const entry = teeOutMap.get(Number(JavaSystem.identityHashCode(this)));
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
                const entry = teeOutMap.get(Number(JavaSystem.identityHashCode(this)));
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
                const entry = teeOutMap.get(Number(JavaSystem.identityHashCode(this)));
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
              const entry = teeOutMap.get(Number(JavaSystem.identityHashCode(this)));
              if (entry) {
                entry.delegate.flush();
              }
            },
          },
          close: {
            returnType: "void",
            argumentTypes: [],
            implementation: function () {
              const id = Number(JavaSystem.identityHashCode(this));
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
                const entry = teeInMap.get(Number(JavaSystem.identityHashCode(this)));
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
                const entry = teeInMap.get(Number(JavaSystem.identityHashCode(this)));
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
                const entry = teeInMap.get(Number(JavaSystem.identityHashCode(this)));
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
              const entry = teeInMap.get(Number(JavaSystem.identityHashCode(this)));
              return entry ? entry.delegate.available() : 0;
            },
          },
          skip: {
            returnType: "long",
            argumentTypes: ["long"],
            implementation: function (n: number) {
              const entry = teeInMap.get(Number(JavaSystem.identityHashCode(this)));
              return entry ? entry.delegate.skip(n) : 0;
            },
          },
          close: {
            returnType: "void",
            argumentTypes: [],
            implementation: function () {
              const id = Number(JavaSystem.identityHashCode(this));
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
          emitEvent("network", "URL.openConnection", {
            url: safeStr(this.toString(), 2048),
            host: safeStr(this.getHost(), 256),
          });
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
          emitEvent("network", "URL.openConnection", {
            url: safeStr(this.toString(), 2048),
            host: safeStr(this.getHost(), 256),
            proxy: safeStr(proxy, 128),
          });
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
        const code = getResponseCode.call(this);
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

      if (captureBodies && TeeOutputStreamCls !== null && TeeInputStreamCls !== null) {
        try {
          const getOutputStream = cls.getOutputStream.overload();
          getOutputStream.implementation = function () {
            const rawOut = getOutputStream.call(this);
            if (rawOut === null || rawOut === undefined) return rawOut;
            try {
              const { state } = getOrCreateConnState(this);
              const wrapped = TeeOutputStreamCls.$new();
              const wrappedId = Number(JavaSystem.identityHashCode(wrapped));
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

        for (const streamMethod of ["getInputStream", "getErrorStream"] as const) {
          try {
            const streamOverload = cls[streamMethod].overload();
            streamOverload.implementation = function () {
              const rawIn = streamOverload.call(this);
              if (rawIn === null || rawIn === undefined) return rawIn;
              try {
                const { id, state } = getOrCreateConnState(this);
                if (!state.status) {
                  try {
                    state.method = safeStr(this.getRequestMethod(), 16);
                    const hdrInfo = extractHucResponseHeaders(this);
                    if (hdrInfo.formatted) state.resHeaders = hdrInfo.formatted;
                    if (hdrInfo.contentType) state.resContentType = hdrInfo.contentType;
                    if (hdrInfo.contentEncoding) state.resContentEncoding = hdrInfo.contentEncoding;
                  } catch {
                    // Best-effort metadata fill.
                  }
                }
                const wrapped = TeeInputStreamCls.$new();
                const wrappedId = Number(JavaSystem.identityHashCode(wrapped));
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

function installOkHttpHooks(captureBodies: boolean): void {
  const realCallCandidates = [
    "okhttp3.internal.connection.RealCall",
    "okhttp3.RealCall",
  ];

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
            const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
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
        hookedOkHttp = true;
        break;
      }

      // Fallback when getResponseWithInterceptorChain is absent or obfuscated.
      let hookedOnClass = false;
      try {
        const executeOverload = RealCall.execute.overload();
        executeOverload.implementation = function () {
          const startMs = Date.now();
          const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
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
            const reqArgs = extractOkHttpRequestArgs(this, captureBodies);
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
  installHttpUrlConnectionHooks(captureNetworkBodies);
  installOkHttpHooks(captureNetworkBodies);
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
