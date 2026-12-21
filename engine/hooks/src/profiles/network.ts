import Java from "frida-java-bridge";
import { classifyPathProbe } from "../common/probes";
import {
  createRateLimiter,
  emitDetection,
  emitEvent,
  emitWarning,
  findNativeExport,
  isDisposed,
  registerTeardown,
  safeReadBytesAsUtf8,
  safeStr,
  summarizeNativeBuffer,
} from "../common/runtime";

const AF_UNIX = 1;
const AF_INET = 2;
const AF_INET6 = 10;
const FRIDA_DEFAULT_PORT = 27042;
const MAX_SANE_SEND_LEN = 64 * 1024 * 1024;
const MAX_OKHTTP_HEADERS = 24;

function extractUrlInfo(conn: any): { url: string; host: string } {
  try {
    const urlObj = conn.getURL();
    if (urlObj !== null && urlObj !== undefined) {
      return {
        url: safeStr(urlObj.toString()),
        host: safeStr(urlObj.getHost(), 256),
      };
    }
  } catch {
    // Fallback to empty metadata.
  }
  return { url: "", host: "" };
}

function extractOkHttpRequestArgs(callInstance: any): Record<string, string> {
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
        args.url = safeStr(httpUrl.toString());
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

    try {
      const headers = req.headers();
      if (headers !== null && headers !== undefined) {
        const size = Number(headers.size());
        if (Number.isFinite(size) && size > 0) {
          const limit = Math.min(size, MAX_OKHTTP_HEADERS);
          const lines: string[] = [];
          for (let i = 0; i < limit; i++) {
            try {
              const name = safeStr(headers.name(i), 128);
              const val = safeStr(headers.value(i));
              if (name) {
                lines.push(`${name}: ${val}`);
              }
            } catch {
              // Skip unreadable header entry.
            }
          }
          if (lines.length > 0) {
            args.headers = lines.join("\n");
          }
        }
      }
    } catch {
      // Obfuscated headers() getter.
    }
  } catch {
    // Never disrupt target execution.
  }
  return args;
}

function installHttpUrlConnectionHooks(): void {
  try {
    const URL = Java.use("java.net.URL");
    try {
      const openConnection = URL.openConnection.overload();
      openConnection.implementation = function () {
        try {
          emitEvent("network", "URL.openConnection", {
            url: safeStr(this.toString()),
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
            url: safeStr(this.toString()),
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
              emitEvent("network", `HttpURLConnection.${methodName}`, {
                url: info.url,
                host: info.host,
                header: safeStr(key, 128),
                value: safeStr(value),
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
          emitEvent("network", "HttpURLConnection.getResponseCode", {
            url: info.url,
            host: info.host,
            method: safeStr(this.getRequestMethod(), 16),
            status: safeStr(code, 16),
          });
        } catch {
          // Observe-only.
        }
        return code;
      };
      registerTeardown(() => {
        getResponseCode.implementation = null;
      });
      break;
    } catch {
      // Try next fallback class.
    }
  }
}

function installOkHttpHooks(): void {
  const realCallCandidates = [
    "okhttp3.internal.connection.RealCall",
    "okhttp3.RealCall",
  ];

  let hookedOkHttp = false;

  for (const clsName of realCallCandidates) {
    try {
      const RealCall = Java.use(clsName);
      let hookedOnClass = false;

      try {
        const executeOverload = RealCall.execute.overload();
        executeOverload.implementation = function () {
          const reqArgs = extractOkHttpRequestArgs(this);
          const response = executeOverload.call(this);
          try {
            if (response !== null && response !== undefined) {
              try {
                reqArgs.status = safeStr(response.code(), 16);
              } catch {
                // Obfuscated response.code().
              }
            }
            emitEvent("network", "OkHttp.execute", reqArgs);
          } catch {
            // Observe-only.
          }
          return response;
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
            const reqArgs = extractOkHttpRequestArgs(this);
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

export function installNetworkJavaHooks(): void {
  installHttpUrlConnectionHooks();
  installOkHttpHooks();
}

export function installNetworkNativeHooks(): void {
  const connectPtr = findNativeExport(["libc.so"], "connect");
  if (connectPtr !== null) {
    try {
      const allowConnect = createRateLimiter(120);
      Interceptor.attach(connectPtr, {
        onEnter(args) {
          if (isDisposed()) return;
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
                const unixPath = safeReadBytesAsUtf8(pathPtr, exactLen);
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

            const preview = summarizeNativeBuffer(bufPtr, rawLen, 256, true);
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
