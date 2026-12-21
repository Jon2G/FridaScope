import Java from "frida-java-bridge";
import {
  createRateLimiter,
  emitEvent,
  emitWarning,
  findNativeExport,
  isDisposed,
  registerTeardown,
  safeStr,
  summarizeNativeBuffer,
} from "../common/runtime";

const MAX_KEY_HEX_BYTES = 64;
const MAX_SANE_SSL_LEN = 16 * 1024 * 1024;
const CRYPTO_MODULES = ["libcrypto.so", "libboringssl.so", "libconscrypt_jni.so"] as const;
const SSL_MODULES = ["libssl.so", "libboringssl.so", "libconscrypt_jni.so"] as const;

function javaBytesToHex(javaBytes: any, offset: number = 0, length?: number): string {
  try {
    if (javaBytes === null || javaBytes === undefined) return "";
    const total = Number(javaBytes.length);
    if (!Number.isFinite(total) || total <= 0) return "";
    const safeOff = Math.max(0, Math.min(offset, total));
    const reqLen = length === undefined ? total - safeOff : length;
    const safeLen = Math.max(0, Math.min(reqLen, total - safeOff));
    const limit = Math.min(safeLen, MAX_KEY_HEX_BYTES);
    const parts: string[] = [];
    for (let i = 0; i < limit; i++) {
      parts.push((javaBytes[safeOff + i] & 0xff).toString(16).padStart(2, "0"));
    }
    const hex = parts.join("");
    return safeLen > limit ? `${hex}... (${safeLen} bytes)` : hex;
  } catch {
    return "";
  }
}

function opmodeLabel(opmode: number): string {
  switch (opmode) {
    case 1:
      return "ENCRYPT_MODE";
    case 2:
      return "DECRYPT_MODE";
    case 3:
      return "WRAP_MODE";
    case 4:
      return "UNWRAP_MODE";
    default:
      return String(opmode);
  }
}

function extractKeyMetadata(keyOrCert: any): {
  keyAlgorithm: string;
  keyBits: string;
  keyHex: string;
} {
  try {
    if (keyOrCert === null || keyOrCert === undefined) {
      return { keyAlgorithm: "", keyBits: "unknown", keyHex: "" };
    }

    let keyObj = keyOrCert;
    // Handle java.security.cert.Certificate overloads cleanly.
    if (typeof keyObj.getPublicKey === "function" && typeof keyObj.getAlgorithm !== "function") {
      try {
        keyObj = keyObj.getPublicKey();
      } catch {
        return { keyAlgorithm: "Certificate", keyBits: "unknown", keyHex: "" };
      }
    }

    let keyAlgorithm = "";
    try {
      if (typeof keyObj.getAlgorithm === "function") {
        keyAlgorithm = safeStr(keyObj.getAlgorithm(), 64);
      }
    } catch {
      // Ignore inaccessible algorithm getter.
    }

    let keyBits = "unknown";
    let keyHex = "";
    try {
      if (typeof keyObj.getEncoded === "function") {
        const encoded = keyObj.getEncoded();
        if (encoded !== null && encoded !== undefined && typeof encoded.length === "number") {
          keyBits = String(encoded.length * 8);
          keyHex = javaBytesToHex(encoded);
        } else {
          // Hardware-backed AndroidKeyStore keys return null from getEncoded().
          keyBits = "keystore";
        }
      }
    } catch {
      keyBits = "unavailable";
    }

    return { keyAlgorithm, keyBits, keyHex };
  } catch {
    return { keyAlgorithm: "", keyBits: "unknown", keyHex: "" };
  }
}

function installCipherHooks(): void {
  try {
    const Cipher = Java.use("javax.crypto.Cipher");

    for (const overload of Cipher.getInstance.overloads) {
      try {
        const orig = overload;
        orig.implementation = function (...callArgs: any[]) {
          try {
            const eventArgs: Record<string, string> = {
              transformation: safeStr(callArgs[0], 128),
            };
            if (callArgs.length >= 2 && callArgs[1] !== null && callArgs[1] !== undefined) {
              eventArgs.provider = safeStr(
                typeof callArgs[1].getName === "function"
                  ? callArgs[1].getName()
                  : callArgs[1],
                128
              );
            }
            emitEvent("crypto", "Cipher.getInstance", eventArgs);
          } catch {
            // Observe-only.
          }
          return orig.apply(this, callArgs);
        };
        registerTeardown(() => {
          orig.implementation = null;
        });
      } catch {
        // Skip incompatible overload.
      }
    }

    for (const overload of Cipher.init.overloads) {
      try {
        const orig = overload;
        const argTypes: string[] = Array.isArray(orig.argumentTypes)
          ? orig.argumentTypes.map((t: any) => String(t?.className ?? ""))
          : [];

        orig.implementation = function (...callArgs: any[]) {
          try {
            const opmode = Number(callArgs[0]);
            const keyMeta = extractKeyMetadata(callArgs[1]);
            let algorithm = "";
            try {
              algorithm = safeStr(this.getAlgorithm(), 128);
            } catch {
              // Ignore if not yet initialized.
            }

            const eventArgs: Record<string, string> = {
              algorithm,
              opmode: opmodeLabel(opmode),
              key_algorithm: keyMeta.keyAlgorithm,
              key_bits: keyMeta.keyBits,
            };
            if (keyMeta.keyHex) {
              eventArgs.key_hex = keyMeta.keyHex;
            }

            const hasParamArg =
              argTypes.length >= 3 &&
              (argTypes[2].includes("AlgorithmParameterSpec") ||
                argTypes[2].includes("AlgorithmParameters"));
            if (hasParamArg && callArgs[2] !== null && callArgs[2] !== undefined) {
              try {
                eventArgs.param_spec = safeStr(
                  callArgs[2].getClass().getSimpleName(),
                  64
                );
              } catch {
                eventArgs.param_spec = "AlgorithmParameterSpec";
              }
              try {
                if (typeof callArgs[2].getIV === "function") {
                  const ivHex = javaBytesToHex(callArgs[2].getIV());
                  if (ivHex) eventArgs.iv_hex = ivHex;
                }
              } catch {
                // Optional IV getter.
              }
            }

            emitEvent("crypto", "Cipher.init", eventArgs);
          } catch {
            // Observe-only.
          }
          return orig.apply(this, callArgs);
        };
        registerTeardown(() => {
          orig.implementation = null;
        });
      } catch {
        // Skip incompatible overload.
      }
    }
  } catch (err) {
    emitWarning(`Failed to install Cipher hooks: ${safeStr(err, 180)}`);
  }
}

function installMessageDigestHooks(): void {
  try {
    const MessageDigest = Java.use("java.security.MessageDigest");

    for (const overload of MessageDigest.getInstance.overloads) {
      try {
        const orig = overload;
        orig.implementation = function (...callArgs: any[]) {
          try {
            const eventArgs: Record<string, string> = {
              algorithm: safeStr(callArgs[0], 64),
            };
            if (callArgs.length >= 2 && callArgs[1] !== null && callArgs[1] !== undefined) {
              eventArgs.provider = safeStr(
                typeof callArgs[1].getName === "function"
                  ? callArgs[1].getName()
                  : callArgs[1],
                128
              );
            }
            emitEvent("crypto", "MessageDigest.getInstance", eventArgs);
          } catch {
            // Observe-only.
          }
          return orig.apply(this, callArgs);
        };
        registerTeardown(() => {
          orig.implementation = null;
        });
      } catch {
        // Skip incompatible overload.
      }
    }

    for (const overload of MessageDigest.digest.overloads) {
      try {
        const orig = overload;
        orig.implementation = function (...callArgs: any[]) {
          const result = orig.apply(this, callArgs);
          try {
            let algorithm = "";
            try {
              algorithm = safeStr(this.getAlgorithm(), 64);
            } catch {
              // Ignore.
            }

            let outLen = 0;
            if (typeof result === "number") {
              outLen = result;
            } else if (result !== null && result !== undefined && typeof result.length === "number") {
              outLen = result.length;
            }

            emitEvent("crypto", "MessageDigest.digest", {
              algorithm,
              output_bytes: String(outLen),
            });
          } catch {
            // Observe-only.
          }
          return result;
        };
        registerTeardown(() => {
          orig.implementation = null;
        });
      } catch {
        // Skip incompatible overload.
      }
    }
  } catch (err) {
    emitWarning(`Failed to install MessageDigest hooks: ${safeStr(err, 180)}`);
  }
}

function installSecretKeySpecHooks(): void {
  try {
    const SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");

    for (const overload of SecretKeySpec.$init.overloads) {
      try {
        const orig = overload;
        orig.implementation = function (...callArgs: any[]) {
          try {
            let byteLen = 0;
            let algorithm = "";
            let keyHex = "";
            if (callArgs.length === 2) {
              const rawBytes = callArgs[0];
              if (rawBytes !== null && rawBytes !== undefined && typeof rawBytes.length === "number") {
                byteLen = rawBytes.length;
                keyHex = javaBytesToHex(rawBytes);
              }
              algorithm = safeStr(callArgs[1], 64);
            } else if (callArgs.length === 4) {
              const rawBytes = callArgs[0];
              const offArg = Number(callArgs[1]);
              const lenArg = Number(callArgs[2]);
              byteLen = Number.isFinite(lenArg) && lenArg >= 0 ? lenArg : 0;
              if (rawBytes !== null && rawBytes !== undefined && byteLen > 0) {
                keyHex = javaBytesToHex(rawBytes, Number.isFinite(offArg) ? offArg : 0, byteLen);
              }
              algorithm = safeStr(callArgs[3], 64);
            }

            const specArgs: Record<string, string> = {
              algorithm,
              key_bytes: String(byteLen),
              key_bits: String(byteLen * 8),
            };
            if (keyHex) {
              specArgs.key_hex = keyHex;
            }
            emitEvent("crypto", "SecretKeySpec.<init>", specArgs);
          } catch {
            // Observe-only.
          }
          return orig.apply(this, callArgs);
        };
        registerTeardown(() => {
          orig.implementation = null;
        });
      } catch {
        // Skip incompatible overload.
      }
    }
  } catch (err) {
    emitWarning(`Failed to install SecretKeySpec hooks: ${safeStr(err, 180)}`);
  }
}

export function installCryptoJavaHooks(): void {
  installCipherHooks();
  installMessageDigestHooks();
  installSecretKeySpecHooks();
}

export function installCryptoNativeHooks(): void {
  const allowEvp = createRateLimiter(80);
  const allowSsl = createRateLimiter(60);

  const evpFunctions = [
    "EVP_EncryptInit_ex",
    "EVP_DecryptInit_ex",
    "EVP_CipherInit_ex",
  ] as const;

  let attachedEvpCount = 0;
  for (const fnName of evpFunctions) {
    const fnPtr = findNativeExport(CRYPTO_MODULES, fnName);
    if (fnPtr === null) continue;
    try {
      Interceptor.attach(fnPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            if (!allowEvp()) return;
            const keyPtr = args[3];
            const ivPtr = args[4];
            const eventArgs: Record<string, string> = {
              has_key: String(!keyPtr.isNull()),
              has_iv: String(!ivPtr.isNull()),
            };
            if (fnName === "EVP_CipherInit_ex") {
              const enc = args[5].toInt32();
              eventArgs.opmode = enc === 1 ? "ENCRYPT" : enc === 0 ? "DECRYPT" : String(enc);
            }
            emitEvent("crypto", `libcrypto.${fnName}`, eventArgs);
          } catch {
            // Observe-only.
          }
        },
      });
      attachedEvpCount += 1;
    } catch (err) {
      emitWarning(`Failed to attach ${fnName}: ${safeStr(err, 180)}`);
    }
  }

  if (attachedEvpCount === 0) {
    emitWarning(
      "No libcrypto EVP_*Init_ex exports currently loaded; native EVP hooks skipped."
    );
  }

  let attachedSslCount = 0;

  const sslWritePtr = findNativeExport(SSL_MODULES, "SSL_write");
  if (sslWritePtr !== null) {
    try {
      Interceptor.attach(sslWritePtr, {
        onEnter(args) {
          if (isDisposed()) return;
          try {
            const sslPtr = args[0];
            const bufPtr = args[1];
            const num = args[2].toInt32();
            if (bufPtr.isNull() || num <= 0 || num > MAX_SANE_SSL_LEN) return;
            if (!allowSsl()) return;

            const preview = summarizeNativeBuffer(bufPtr, num, 1024, false);
            emitEvent("crypto", "libssl.SSL_write", {
              ssl: safeStr(sslPtr, 32),
              len: String(num),
              preview,
            });
          } catch {
            // Observe-only.
          }
        },
      });
      attachedSslCount += 1;
    } catch (err) {
      emitWarning(`Failed to attach SSL_write: ${safeStr(err, 180)}`);
    }
  }

  const sslReadPtr = findNativeExport(SSL_MODULES, "SSL_read");
  if (sslReadPtr !== null) {
    try {
      Interceptor.attach(sslReadPtr, {
        onEnter(args) {
          if (isDisposed()) return;
          this._ssl = args[0];
          this._buf = args[1];
          this._reqLen = args[2].toInt32();
        },
        onLeave(retval) {
          if (isDisposed()) return;
          try {
            const bytesRead = retval.toInt32();
            const bufPtr: NativePointer | undefined = this._buf;
            if (
              !bufPtr ||
              bufPtr.isNull() ||
              bytesRead <= 0 ||
              bytesRead > MAX_SANE_SSL_LEN
            ) {
              return;
            }
            const reqLen = typeof this._reqLen === "number" && this._reqLen > 0 ? this._reqLen : bytesRead;
            const safeLen = Math.min(bytesRead, reqLen);
            if (!allowSsl()) return;

            const preview = summarizeNativeBuffer(bufPtr, safeLen, 1024, false);
            emitEvent("crypto", "libssl.SSL_read", {
              ssl: safeStr(this._ssl, 32),
              len: String(safeLen),
              preview,
            });
          } catch {
            // Observe-only.
          }
        },
      });
      attachedSslCount += 1;
    } catch (err) {
      emitWarning(`Failed to attach SSL_read: ${safeStr(err, 180)}`);
    }
  }

  if (attachedSslCount === 0) {
    emitWarning(
      "No libssl SSL_read/SSL_write exports currently loaded; native SSL hooks skipped."
    );
  }
}
