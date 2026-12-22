import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const hooksRoot = path.resolve(__dirname, "..");
const resourcesHooksDir = path.resolve(hooksRoot, "../src/main/resources/hooks");
const bundlePath = path.join(resourcesHooksDir, "agent.bundle.js");

async function loadTsModuleInVm(relPath, extraGlobals = {}, options = {}) {
  return runBundledInVm(
    { entryPoints: [path.join(hooksRoot, relPath)] },
    extraGlobals,
    options
  );
}

async function loadTsSnippetInVm(source, extraGlobals = {}, options = {}) {
  return runBundledInVm(
    { stdin: { contents: source, resolveDir: hooksRoot, loader: "ts" } },
    extraGlobals,
    options
  );
}

async function runBundledInVm(entryConfig, extraGlobals = {}, options = {}) {
  const external = options.mockJava !== undefined ? ["frida-java-bridge"] : [];
  const result = await build({
    ...entryConfig,
    bundle: true,
    format: "cjs",
    platform: "node",
    target: ["es2020"],
    external,
    write: false,
  });
  const code = result.outputFiles[0].text;
  const mod = { exports: {} };
  const sandbox = {
    module: mod,
    exports: mod.exports,
    ...(options.mockJava !== undefined
      ? {
          require: (id) => {
            if (id === "frida-java-bridge") return options.mockJava;
            throw new Error(`Unexpected require in VM test: ${id}`);
          },
        }
      : {}),
    Date,
    Math,
    Map,
    Set,
    Array,
    Object,
    Number,
    String,
    RegExp,
    Uint8Array,
    ArrayBuffer,
    Error,
    setInterval,
    clearInterval,
    ...extraGlobals,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);
  return { exports: mod.exports, sandbox };
}

function stripJsComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

function makeJavaMethodMock(overloadsBySig) {
  const byKey = new Map();
  const requestedSigs = [];
  for (const [sigKey, origFn] of Object.entries(overloadsBySig)) {
    const ov = {
      implementation: null,
      call(thisArg, ...args) {
        return origFn.apply(thisArg, args);
      },
      invoke(thisArg, ...args) {
        return typeof this.implementation === "function"
          ? this.implementation.apply(thisArg, args)
          : origFn.apply(thisArg, args);
      },
    };
    byKey.set(sigKey, ov);
  }
  return {
    requestedSigs,
    overload(...sig) {
      const key = sig.join(",");
      requestedSigs.push(key);
      const ov = byKey.get(key);
      if (!ov) throw new Error(`No mocked overload for signature: (${key})`);
      return ov;
    },
  };
}

function makeBoundedMemoryPtr(bytesOrString, options = {}) {
  const isNull = options.isNull ?? false;
  const baseAddr = options.baseAddr ?? 0x10000;
  const offset = options.offset ?? 0;
  const rawBuf =
    typeof bytesOrString === "string"
      ? Buffer.from(bytesOrString, "utf8")
      : Buffer.from(bytesOrString);
  const mappedLen = options.mappedLen ?? rawBuf.length;
  const readLog = options.readLog ?? [];

  const makeAt = (pos) => {
    const obj = {
      _addr: baseAddr + pos,
      isNull: () => isNull,
      add: (n) => makeAt(pos + Number(n)),
      sub: (other) => {
        const otherAddr = typeof other === "number" ? other : other._addr;
        const diff = baseAddr + pos - otherAddr;
        return {
          toString: () => `0x${diff.toString(16)}`,
          toUInt32: () => diff >>> 0,
        };
      },
      compare: (other) => {
        const otherAddr = typeof other === "number" ? other : other._addr;
        const selfAddr = baseAddr + pos;
        return selfAddr < otherAddr ? -1 : selfAddr > otherAddr ? 1 : 0;
      },
      toString: () => `0x${(baseAddr + pos).toString(16)}`,
      readU8: () => {
        if (isNull) throw new Error("NULL deref");
        readLog.push({ op: "readU8", pos, len: 1 });
        if (pos < 0 || pos >= mappedLen) {
          throw new Error(`SIGSEGV at offset ${pos} (mappedLen=${mappedLen})`);
        }
        return rawBuf[pos];
      },
      readByteArray: (len) => {
        if (isNull) throw new Error("NULL deref");
        readLog.push({ op: "readByteArray", pos, len });
        if (pos < 0 || pos + len > mappedLen) {
          throw new Error(`SIGSEGV reading [${pos}, ${pos + len}) beyond mappedLen=${mappedLen}`);
        }
        const slice = rawBuf.subarray(pos, pos + len);
        return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
      },
      readUtf8String: () => {
        throw new Error("Unbounded readUtf8String must not be called");
      },
      readCString: () => {
        throw new Error("Unbounded readCString must not be called");
      },
    };
    if (options.omitAnd !== true) {
      obj.and =
        typeof options.customAnd === "function"
          ? (rhs) => options.customAnd(baseAddr + pos, rhs)
          : (rhs) => {
              const mask = typeof rhs === "number" ? rhs : rhs._addr;
              const masked = (baseAddr + pos) & mask;
              const res = { toString: () => `0x${(masked >>> 0).toString(16)}` };
              if (options.omitToUInt32 !== true) {
                res.toUInt32 = () => masked >>> 0;
              }
              return res;
            };
    }
    return obj;
  };

  return makeAt(offset);
}

test("agent.bundle.js exists, parses cleanly, embeds frida-java-bridge, and removes legacy basic bundle", () => {
  assert.ok(fs.existsSync(bundlePath), "agent.bundle.js must exist after npm run build");
  assert.equal(
    fs.existsSync(path.join(resourcesHooksDir, "basic.bundle.js")),
    false,
    "legacy basic.bundle.js must be removed"
  );
  assert.equal(
    fs.existsSync(path.join(hooksRoot, "src/profiles/basic.ts")),
    false,
    "legacy src/profiles/basic.ts must be removed"
  );
  const source = fs.readFileSync(bundlePath, "utf8");
  assert.ok(source.length > 100_000, "bundle should embed frida-java-bridge");
  assert.doesNotThrow(() => new Function(source));
  assert.equal(source.includes('require("frida-java-bridge")'), false);
  assert.ok(source.includes("__FRIDASCOPE_CONFIG__"));
});

test("source files strictly obey isolation, Frida 17, and zero-TLS-bypass invariants", () => {
  const srcRoot = path.join(hooksRoot, "src");
  const avoidanceDir = path.join(srcRoot, "avoidance");
  const srcFiles = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".ts")) srcFiles.push(full);
    }
  };
  walk(srcRoot);
  assert.ok(srcFiles.length >= 16, `expected >= 16 .ts files, got ${srcFiles.length}`);

  const forbiddenTlsTokens = [
    "TrustManager",
    "X509TrustManager",
    "HostnameVerifier",
    "CertificatePinner",
    "SSL_CTX_set_custom_verify",
  ];

  for (const file of srcFiles) {
    const content = fs.readFileSync(file, "utf8");
    const isAvoidanceFile =
      file === avoidanceDir || file.startsWith(avoidanceDir + path.sep);

    assert.equal(
      content.includes("Interceptor.replace"),
      false,
      `${file} must never call Interceptor.replace`
    );
    assert.equal(
      content.includes("Memory.readUtf8String"),
      false,
      `${file} must use NativePointer methods for Frida 17`
    );
    assert.equal(
      content.includes("Memory.readByteArray"),
      false,
      `${file} must use NativePointer.readByteArray for Frida 17`
    );
    assert.equal(
      content.includes("ptr(-1)"),
      false,
      `${file} must never call ptr(-1) (throws TypeError in Frida 17 QuickJS; use ptr(0).not())`
    );

    for (const token of forbiddenTlsTokens) {
      assert.equal(
        content.includes(token),
        false,
        `${file} must never contain TLS-pinning bypass token ${token}`
      );
    }

    if (!isAvoidanceFile) {
      assert.equal(
        content.includes("retval.replace"),
        false,
        `non-avoidance file ${file} must never mutate native return values`
      );
    }
  }

  // Ensure Android 17 / API 37 ART array-marshalling crash vectors stay removed from src/avoidance/
  const fsAvoidanceSrc = fs.readFileSync(
    path.join(hooksRoot, "src/avoidance/filesystem.ts"),
    "utf8"
  );
  assert.equal(
    fsAvoidanceSrc.includes("java.nio.file.Files"),
    false,
    "avoidance/filesystem.ts must not hook java.nio.file.Files (native libc hooks cover it safely)"
  );
  assert.equal(
    fsAvoidanceSrc.includes("File.list"),
    false,
    "avoidance/filesystem.ts must not hook File.list / File.listFiles (array return crashes Android 17 ART)"
  );
  for (const file of srcFiles) {
    if (file === avoidanceDir || file.startsWith(avoidanceDir + path.sep)) {
      const content = fs.readFileSync(file, "utf8");
      assert.equal(
        content.includes("Java.array("),
        false,
        `${file} must not call Java.array() (triggers ART FindInstanceField SIGSEGV on Android 17)`
      );
      assert.equal(
        /\.overload\([^)]*\[L/.test(content),
        false,
        `${file} must not use Java object-array overload signatures ([L...;) on Android 17 ART`
      );
    }
  }

  // Ensure Blocker #1: no 512-char pre-truncation in network.ts OkHttp header values or ipc.ts extras
  const networkSrc = fs.readFileSync(path.join(hooksRoot, "src/profiles/network.ts"), "utf8");
  const ipcSrc = fs.readFileSync(path.join(hooksRoot, "src/profiles/ipc.ts"), "utf8");
  assert.equal(networkSrc.includes("safeStr(headers.value(i), 512)"), false);
  assert.equal(ipcSrc.includes("safeStr(val, 512)"), false);
  assert.ok(networkSrc.includes("lenArg.compare(MAX_SANE_SEND_LEN) > 0"));
});

test("probes classifier catches root/frida probes without false positives", async () => {
  const { exports: probes } = await loadTsModuleInVm("src/common/probes.ts");

  assert.equal(probes.classifyPathProbe("/system/xbin/su")?.kind, "root-probe");
  assert.equal(probes.classifyPathProbe("/system/bin/su")?.kind, "root-probe");
  assert.equal(probes.classifyPathProbe("/sbin/.magisk/modules")?.kind, "root-probe");
  assert.equal(probes.classifyPathProbe("/data/adb/ksu/bin/ksud")?.kind, "root-probe");
  assert.equal(probes.classifyPathProbe("/data/adb/kernelsu")?.kind, "root-probe");
  assert.equal(probes.classifyPathProbe("/system/framework/XposedBridge.jar")?.kind, "root-probe");

  assert.equal(probes.classifyPathProbe("/data/local/tmp/frida-server")?.kind, "frida-probe");
  assert.equal(probes.classifyPathProbe("/data/local/tmp/re.frida.server/agent.so")?.kind, "frida-probe");
  assert.equal(
    probes.classifyPathProbe("/proc/self/maps", { includeProcMaps: true })?.kind,
    "frida-probe"
  );
  assert.equal(
    probes.classifyPathProbe("/proc/self/maps", { includeProcMaps: false }),
    null
  );

  // Zero false positives on normal paths containing "su"
  assert.equal(probes.classifyPathProbe("/system/lib64/libsurfaceflinger.so"), null);
  assert.equal(probes.classifyPathProbe("/data/user/0/com.example/files/support.json"), null);
  assert.equal(probes.classifyPathProbe("/data/user/0/com.example/cache/result.txt"), null);

  // Noise filter checks
  assert.equal(probes.isNoisyFilePath("/proc/self/maps"), true);
  assert.equal(probes.isNoisyFilePath("/sys/devices/system/cpu/online"), true);
  assert.equal(probes.isNoisyFilePath("/dev/urandom"), true);
  assert.equal(probes.isNoisyFilePath("/apex/com.android.art/lib64/libart.so"), true);
  assert.equal(probes.isNoisyFilePath("/system/framework/framework.jar"), true);
  assert.equal(probes.isNoisyFilePath("/data/misc/profiles/cur/0/pkg/primary.prof"), true);
  assert.equal(probes.isNoisyFilePath("/vendor/lib64/egl/libGLES.so"), true);
  assert.equal(probes.isNoisyFilePath("/data/dalvik-cache/arm64/boot.oat"), true);
  assert.equal(probes.isNoisyFilePath("/data/app/base.vdex"), true);
  assert.equal(probes.isNoisyFilePath("/system/fonts/Roboto.ttf"), true);
  assert.equal(probes.isNoisyFilePath("/data/user/0/com.example/databases/app.db"), false);
});

test("safeReadUtf8 and safeReadBytesAsUtf8 enforce strict bounds, NUL stopping, and range clamping", async () => {
  let mockRange = null;
  const { exports: rt } = await loadTsModuleInVm("src/common/runtime.ts", {
    Process: {
      findRangeByAddress: () => mockRange,
    },
  });

  // 1. Null pointers return empty string cleanly
  assert.equal(rt.safeReadUtf8(makeBoundedMemoryPtr("", { isNull: true }), 512), "");
  assert.equal(rt.safeReadBytesAsUtf8(makeBoundedMemoryPtr("", { isNull: true }), 64), "");

  // 2. Non-NUL-terminated buffer: strictly stops at maxBytes / exactLen without touching bytes beyond
  const nonNulBuf = Buffer.from("ABSTRACT_FRIDA_SOCKET_UNTERMINATED_EXTRA_HEAP_DATA", "utf8");
  const utf8Log = [];
  const utf8Ptr = makeBoundedMemoryPtr(nonNulBuf, { mappedLen: 21, readLog: utf8Log });
  assert.equal(rt.safeReadUtf8(utf8Ptr, 21), "ABSTRACT_FRIDA_SOCKET");
  assert.ok(utf8Log.every((r) => r.pos + r.len <= 21));

  const bytesLog = [];
  const bytesPtr = makeBoundedMemoryPtr(nonNulBuf, { mappedLen: 21, readLog: bytesLog });
  assert.equal(rt.safeReadBytesAsUtf8(bytesPtr, 21), "ABSTRACT_FRIDA_SOCKET");
  assert.equal(bytesLog.length, 1);
  assert.equal(bytesLog[0].len, 21);

  // 3. NUL-terminated buffer: stops cleanly at \0 and NEVER leaks post-NUL heap bytes
  const heapBuf = Buffer.from("/data/local/tmp/test\0SUPER_SECRET_POST_NUL_HEAP_BYTES", "utf8");
  assert.equal(
    rt.safeReadUtf8(makeBoundedMemoryPtr(heapBuf), 512),
    "/data/local/tmp/test"
  );
  assert.equal(
    rt.safeReadBytesAsUtf8(makeBoundedMemoryPtr(heapBuf), heapBuf.length),
    "/data/local/tmp/test"
  );

  // 4. Process.findRangeByAddress clamping prevents touching guard page past range end
  const nearPageEndBuf = Buffer.from("hello_guard_page", "utf8");
  const rangeLog = [];
  const basePtr = makeBoundedMemoryPtr(nearPageEndBuf, {
    baseAddr: 0x20000,
    offset: 0,
    mappedLen: 10,
    readLog: rangeLog,
  });
  mockRange = {
    base: { _addr: 0x20000 },
    size: 10,
    protection: "r--",
  };
  assert.equal(rt.safeReadUtf8(basePtr, 512), "hello_guar");
  assert.equal(rt.safeReadBytesAsUtf8(basePtr, 512), "hello_guar");
  assert.ok(rangeLog.every((r) => r.pos + r.len <= 10));

  // 5. Guard-page byte fallback when Process.findRangeByAddress is unavailable
  mockRange = null;
  const shortNearGuard = Buffer.from("/su\0XXXX", "utf8");
  const guardPtr = makeBoundedMemoryPtr(shortNearGuard, { mappedLen: 4 });
  assert.equal(rt.safeReadUtf8(guardPtr, 512), "/su");

  // 6. Multi-byte UTF-8 including 4-byte emoji decodes accurately
  const emojiPath = "/data/🔥/café.txt\0ignored";
  assert.equal(
    rt.safeReadUtf8(makeBoundedMemoryPtr(emojiPath), 512),
    "/data/🔥/café.txt"
  );
  assert.equal(
    rt.safeReadBytesAsUtf8(makeBoundedMemoryPtr(emojiPath), Buffer.byteLength(emojiPath, "utf8")),
    "/data/🔥/café.txt"
  );
});

test("runtime enforces per-window burst control, emits dropped count, and tears down cleanly", async () => {
  const sent = [];
  let detached = false;
  let javaRunnerCalled = false;
  let teardownRestored = false;
  let disposeRecvHandler = null;

  const { exports: rt, sandbox } = await loadTsModuleInVm("src/common/runtime.ts", {
    send: (msg) => sent.push(msg),
    recv: (type, cb) => {
      if (type === "fridascope:dispose") disposeRecvHandler = cb;
    },
    Interceptor: {
      detachAll: () => {
        detached = true;
      },
    },
  });

  // Default config -> all 6 profiles, avoidRootDetection defaults strictly to false
  const defaultCfg = rt.readAgentConfig();
  assert.deepEqual(Array.from(defaultCfg.profiles), [
    "network",
    "file",
    "crypto",
    "ipc",
    "location",
    "lifecycle",
  ]);
  assert.equal(defaultCfg.noiseFilter, true);
  assert.equal(defaultCfg.avoidRootDetection, false);

  // Subset config + explicit avoidRootDetection true
  sandbox.__FRIDASCOPE_CONFIG__ = {
    profiles: ["network", "crypto", "nonexistent"],
    noiseFilter: false,
    avoidRootDetection: true,
  };
  const subsetCfg = rt.readAgentConfig();
  assert.deepEqual(Array.from(subsetCfg.profiles), ["network", "crypto"]);
  assert.equal(subsetCfg.noiseFilter, false);
  assert.equal(subsetCfg.avoidRootDetection, true);
  assert.deepEqual(Array.from(subsetCfg.unknownProfiles), ["nonexistent"]);

  // Non-boolean truthy value must NOT enable avoidance
  sandbox.__FRIDASCOPE_CONFIG__ = {
    profiles: ["file"],
    avoidRootDetection: "true",
  };
  assert.equal(rt.readAgentConfig().avoidRootDetection, false);

  // Ref-counted per-thread internal FS bypass guard
  assert.equal(rt.isInternalFsBypass(101), false);
  rt.enterInternalFsBypass(101);
  assert.equal(rt.isInternalFsBypass(101), true);
  assert.equal(rt.isInternalFsBypass(202), false);
  rt.enterInternalFsBypass(101);
  rt.leaveInternalFsBypass(101);
  assert.equal(rt.isInternalFsBypass(101), true);
  rt.leaveInternalFsBypass(101);
  assert.equal(rt.isInternalFsBypass(101), false);
  rt.leaveInternalFsBypass(101);
  assert.equal(rt.isInternalFsBypass(101), false);

  // UTF-8 encode/decode round-trip (ASCII + multi-byte + 4-byte emoji)
  const utf8Sample = "proc_maps:/data/café/🔥/line\n";
  assert.equal(rt.decodeUtf8Bytes(rt.encodeUtf8Bytes(utf8Sample)), utf8Sample);

  // Burst test: 2,500 events inside a single 100ms window -> cap at 200, drop 2,300
  rt.startRuntime();
  for (let i = 0; i < 2500; i++) {
    rt.emitEvent("file", "libc.openat", { path: `/data/tmp/f${i}` });
  }
  rt.flushEvents();

  const totalDelivered = sent
    .filter((m) => m.kind === "batch")
    .reduce((acc, m) => acc + m.events.length, 0);
  const totalDropped = sent
    .filter((m) => m.kind === "dropped")
    .reduce((acc, m) => acc + m.count, 0);

  assert.equal(totalDelivered, 200);
  assert.equal(totalDropped, 2300);

  // Detection envelope & cooldown dedupe
  rt.emitDetection("root-probe", "File.exists", "/system/xbin/su");
  rt.emitDetection("root-probe", "File.exists", "/system/xbin/su");
  rt.emitDetection("frida-probe", "libc.connect", "127.0.0.1:27042");

  const detMsgs = sent.filter((m) => m.kind === "detection");
  assert.equal(detMsgs.length, 2);
  assert.equal(detMsgs[0].detection_kind, "root-probe");
  assert.equal(detMsgs[0].signal, "File.exists");
  assert.equal(detMsgs[0].detail, "/system/xbin/su");
  assert.equal(detMsgs[1].detection_kind, "frida-probe");

  // Buffer summarization
  assert.equal(
    rt.summarizeNativeBuffer(
      makeBoundedMemoryPtr(new Uint8Array([0x16, 0x03, 0x01, 0x00, 0xf1, 0x01, 0x00, 0x00])),
      241,
      256,
      false
    ),
    "<binary:241 bytes>"
  );
  assert.equal(
    rt.summarizeNativeBuffer(
      makeBoundedMemoryPtr("GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n"),
      41,
      256,
      true
    ),
    "GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n"
  );
  assert.equal(
    rt.summarizeNativeBuffer(
      makeBoundedMemoryPtr("not an http payload at all"),
      26,
      256,
      true
    ),
    "<binary:26 bytes>"
  );

  // Teardown via fridascope:dispose recv
  rt.setJavaTeardownRunner((fn) => {
    javaRunnerCalled = true;
    fn();
  });
  rt.registerTeardown(() => {
    teardownRestored = true;
  });
  assert.equal(typeof disposeRecvHandler, "function");
  disposeRecvHandler({}, null);

  assert.equal(javaRunnerCalled, true);
  assert.equal(teardownRestored, true);
  assert.equal(detached, true);
  assert.ok(sent.some((m) => m.kind === "dispose-ack"));
});

test("avoidance/paths.ts normalizes paths and matches root/frida artifacts with zero false positives", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  // normalizePath
  assert.equal(paths.normalizePath("/"), "/");
  assert.equal(paths.normalizePath("///"), "/");
  assert.equal(paths.normalizePath("/system//bin///su/"), "/system/bin/su");
  assert.equal(paths.normalizePath("/data/adb/ksu///"), "/data/adb/ksu");
  assert.equal(paths.normalizePath(""), "");

  // Root binaries & artifacts (including redundant slashes)
  assert.equal(paths.isHiddenRootOrFridaPath("/system/bin/su")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/system/xbin/su")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/sbin/su")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/system//bin///su/")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/system/xbin/busybox")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/magisk")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/ksu")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/ksu/bin/ksud")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/ap/bin/apd")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/modules/zygisk")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/sbin/.magisk/busybox")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/system/framework/XposedBridge.jar")?.kind, "root-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/system/app/Superuser.apk")?.kind, "root-probe");

  // Frida artifacts
  assert.equal(paths.isHiddenRootOrFridaPath("/data/local/tmp/frida-server")?.kind, "frida-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/local/tmp/re.frida.server/agent.so")?.kind, "frida-probe");
  assert.equal(paths.isHiddenRootOrFridaPath("/data/local/tmp/frida-17.32.1")?.kind, "frida-probe");

  // Manager data dirs + selfPkg exemption
  assert.equal(
    paths.isHiddenRootOrFridaPath("/data/data/com.topjohnwu.magisk/files")?.kind,
    "root-probe"
  );
  assert.equal(
    paths.isHiddenRootOrFridaPath("/data/user/0/me.weishu.kernelsu/cache")?.kind,
    "root-probe"
  );
  assert.equal(
    paths.isHiddenRootOrFridaPath("//data//user//0//cc.madkite.freedom//prefs")?.kind,
    "root-probe"
  );
  assert.equal(
    paths.isHiddenRootOrFridaPath(
      "/data/user/0/com.joeykrim.rootcheck/files/state.db",
      "com.joeykrim.rootcheck"
    ),
    null
  );

  // Zero false positives on normal paths, /proc, /sys, or generic "mu"
  assert.equal(paths.isHiddenRootOrFridaPath("/system/bin/mu"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/system/lib64/libsurfaceflinger.so"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/data/user/0/com.example/files/support.json"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/data/user/0/com.example/cache/result.txt"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/data/user/0/com.example/files/su"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/proc/self/maps"), null);
  assert.equal(paths.isHiddenRootOrFridaPath("/sys/fs/selinux/enforce"), null);
});

test("avoidance/paths.ts packages, spoofed properties, fingerprint sanitization, and /proc filters", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  // Spoofed properties
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.build.tags"], "release-keys");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.build.type"], "user");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.debuggable"], "0");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.secure"], "1");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.boot.verifiedbootstate"], "green");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.boot.flash.locked"], "1");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.boot.vbmeta.device_state"], "locked");
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.boot.veritymode"], "enforcing");

  // Fingerprint sanitization including :eng/
  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/12345:userdebug/test-keys"),
    "google/kodiak/kodiak:17/BP1A/12345:user/release-keys"
  );
  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/12345:eng/test-keys"),
    "google/kodiak/kodiak:17/BP1A/12345:user/release-keys"
  );
  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/12345:user/release-keys"),
    "google/kodiak/kodiak:17/BP1A/12345:user/release-keys"
  );

  // Package filtering + selfPkg exemption
  assert.equal(paths.isHiddenRootPackage("com.topjohnwu.magisk"), true);
  assert.equal(paths.isHiddenRootPackage("me.weishu.kernelsu"), true);
  assert.equal(paths.isHiddenRootPackage("me.bmax.apatch"), true);
  assert.equal(paths.isHiddenRootPackage("org.lsposed.manager"), true);
  assert.equal(paths.isHiddenRootPackage("com.joeykrim.rootcheck"), true);
  assert.equal(
    paths.isHiddenRootPackage("com.joeykrim.rootcheck", "com.joeykrim.rootcheck"),
    false
  );
  assert.equal(paths.isHiddenRootPackage("com.fridascope.fixture"), false);
  assert.equal(paths.isHiddenRootPackage("com.android.settings"), false);

  // Sensitive /proc path classification
  assert.equal(paths.classifySensitiveProcPath("/proc/self/maps"), "maps");
  assert.equal(paths.classifySensitiveProcPath("/proc/12345/smaps"), "smaps");
  assert.equal(paths.classifySensitiveProcPath("//proc//self//maps"), "maps");
  assert.equal(paths.classifySensitiveProcPath("/proc/mounts"), "mounts");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/mounts"), "mounts");
  assert.equal(paths.classifySensitiveProcPath("/proc/999/mountinfo"), "mounts");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/status"), "status");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/task/42/status"), "status");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/task/42/comm"), "task_comm");
  assert.equal(paths.classifySensitiveProcPath("/proc/net/tcp"), "net_tcp");
  assert.equal(paths.classifySensitiveProcPath("/proc/net/tcp6"), "net_tcp");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/cmdline"), null);
  assert.equal(paths.classifySensitiveProcPath("/data/user/0/app/maps"), null);

  // /proc content filters
  const mapsSample = [
    "7f000000-7f010000 r-xp 00000000 fd:00 123 /system/lib64/libc.so",
    "7f020000-7f030000 r-xp 00000000 00:01 456 /memfd:frida-agent-64.so (deleted)",
    "7f040000-7f050000 r-xp 00000000 fd:01 789 /data/local/tmp/re.frida.server/frida-agent-64.so",
    "7f060000-7f070000 r-xp 00000000 fd:01 999 /data/app/com.example/lib/arm64/libapp.so",
    "",
  ].join("\n");
  const filteredMaps = paths.filterProcContent("maps", mapsSample);
  assert.ok(filteredMaps.includes("/system/lib64/libc.so"));
  assert.ok(filteredMaps.includes("libapp.so"));
  assert.equal(filteredMaps.includes("frida"), false);

  const mountsSample = [
    "/dev/block/dm-0 / ext4 ro,seclabel 0 0",
    "KSU /data/adb/modules overlay rw 0 0",
    "overlay /system overlay ro,lowerdir=/data/adb/ksu 0 0",
    "tmpfs /data/local/tmp tmpfs rw 0 0",
    "",
  ].join("\n");
  const filteredMounts = paths.filterProcContent("mounts", mountsSample);
  assert.ok(filteredMounts.includes("/dev/block/dm-0"));
  assert.ok(filteredMounts.includes("/data/local/tmp"));
  assert.equal(filteredMounts.includes("/data/adb"), false);
  assert.equal(filteredMounts.includes("overlay /system"), false);

  const statusSample = "Name:\tgum-js-loop\nState:\tS (sleeping)\nTracerPid:\t4321\nUid:\t10250\n";
  const filteredStatus = paths.filterProcContent("status", statusSample);
  assert.ok(filteredStatus.includes("Name:\tBinder:0_0"));
  assert.ok(filteredStatus.includes("TracerPid:\t0"));
  assert.equal(filteredStatus.includes("gum-js-loop"), false);
  assert.equal(filteredStatus.includes("4321"), false);

  assert.equal(paths.filterProcContent("task_comm", "gum-js-loop\n"), "Binder:0_0\n");
  assert.equal(paths.filterProcContent("task_comm", "gmain\n"), "Binder:0_0\n");
  assert.equal(paths.filterProcContent("task_comm", "pool-frida\n"), "Binder:0_0\n");
  assert.equal(paths.filterProcContent("task_comm", "RenderThread\n"), "RenderThread\n");

  const tcpSample = [
    "  sl  local_address rem_address st",
    "   0: 0100007F:69A2 00000000:0000 0A",
    "   1: 0100007F:69a3 00000000:0000 0A",
    "   2: 0100007F:1F90 00000000:0000 0A",
    "",
  ].join("\n");
  const filteredTcp = paths.filterProcContent("net_tcp", tcpSample);
  assert.ok(filteredTcp.includes(":1F90"));
  assert.equal(filteredTcp.includes(":69A2"), false);
  assert.equal(filteredTcp.includes(":69a3"), false);

  // Thread name & readlink helpers
  assert.equal(paths.isFridaThreadName("gum-js-loop"), true);
  assert.equal(paths.isFridaThreadName("gmain"), true);
  assert.equal(paths.isFridaThreadName("gdbus"), true);
  assert.equal(paths.isFridaThreadName("RenderThread"), false);
  assert.equal(paths.isSuspiciousReadlinkTarget("/memfd:frida-agent-64.so"), true);
  assert.equal(paths.isSuspiciousReadlinkTarget("/data/adb/ksu/bin/ksud"), true);
  assert.equal(paths.isSuspiciousReadlinkTarget("/system/lib64/libc.so"), false);
});

test("avoidance/paths.ts shell probe classifier handles direct argv and sh -c expressions", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  // Direct su invocations -> throw-enoent
  assert.equal(paths.classifyShellProbe(["su"])?.action, "throw-enoent");
  assert.equal(paths.classifyShellProbe(["/system/bin/su", "-c", "id"])?.action, "throw-enoent");
  assert.equal(paths.classifyShellProbe(["/system/xbin/su"])?.action, "throw-enoent");

  // which / command -v / type probes -> exit-1
  assert.equal(paths.classifyShellProbe(["/system/bin/which", "su"])?.action, "exit-1");
  assert.equal(paths.classifyShellProbe(["which", "magisk"])?.action, "exit-1");
  const fridaWhich = paths.classifyShellProbe(["which", "frida-server"]);
  assert.equal(fridaWhich?.action, "exit-1");
  assert.equal(fridaWhich?.kind, "frida-probe");
  assert.equal(paths.classifyShellProbe(["sh", "-c", "which su"])?.action, "exit-1");
  assert.equal(paths.classifyShellProbe(["sh", "-c", "command -v su"])?.action, "exit-1");
  assert.equal(paths.classifyShellProbe(["sh", "-c", "type su"])?.action, "exit-1");

  // mount | grep <root-token> MUST classify as exit-1 (NOT filter-mount)
  const mountGrep = paths.classifyShellProbe([
    "/system/bin/sh",
    "-c",
    "mount | grep -iE 'magisk|ksu|kernelsu'",
  ]);
  assert.equal(mountGrep?.action, "exit-1");
  assert.equal(mountGrep?.kind, "root-probe");

  // Single-string popen/system forms
  assert.equal(paths.classifyShellProbe(["mount | grep magisk"])?.action, "exit-1");
  assert.equal(paths.classifyShellProbe(["which su"])?.action, "exit-1");
  assert.equal(paths.classifyShellProbe(["su -c id"])?.action, "throw-enoent");

  // Bare mount -> filter-mount
  assert.equal(paths.classifyShellProbe(["mount"])?.action, "filter-mount");
  assert.equal(paths.classifyShellProbe(["/system/bin/mount"])?.action, "filter-mount");
  assert.equal(paths.classifyShellProbe(["/system/bin/sh", "-c", "mount"])?.action, "filter-mount");

  // getprop <spoofed_key> -> echo-prop
  const gpDebug = paths.classifyShellProbe(["getprop", "ro.debuggable"]);
  assert.equal(gpDebug?.action, "echo-prop");
  assert.equal(gpDebug?.value, "0");

  const gpVb = paths.classifyShellProbe(["/system/bin/sh", "-c", "getprop ro.boot.verifiedbootstate"]);
  assert.equal(gpVb?.action, "echo-prop");
  assert.equal(gpVb?.value, "green");

  // Normal commands -> null (never broken)
  assert.equal(paths.classifyShellProbe(["getprop", "ro.product.model"]), null);
  assert.equal(paths.classifyShellProbe(["ls", "-la", "/sdcard"]), null);
  assert.equal(paths.classifyShellProbe(["id"]), null);
  assert.equal(paths.classifyShellProbe(["/system/bin/sh", "-c", "echo support"]), null);
  assert.equal(paths.classifyShellProbe(["pm", "list", "packages"]), null);
});

test("regression: O(N) 512 KB UTF-8 encode/decode round-trip in runtime.ts", async () => {
  const { exports: rt } = await loadTsModuleInVm("src/common/runtime.ts");

  const line =
    "7f000000-7f010000 r-xp 00000000 fd:00 123 /data/café/🔥/libexample.so\n";
  const repeatCount = Math.ceil((512 * 1024) / Buffer.byteLength(line, "utf8"));
  const bigText = line.repeat(repeatCount);
  assert.ok(Buffer.byteLength(bigText, "utf8") >= 512 * 1024);

  const t0 = Date.now();
  const encoded = rt.encodeUtf8Bytes(bigText);
  const decoded = rt.decodeUtf8Bytes(encoded);
  const elapsedMs = Date.now() - t0;

  assert.equal(encoded.byteLength, Buffer.byteLength(bigText, "utf8"));
  assert.equal(decoded, bigText);
  assert.ok(
    elapsedMs < 2000,
    `512 KB UTF-8 round-trip took ${elapsedMs}ms (expected O(N) linear time)`
  );
});

test("regression: smaps VMA block filtering, mountinfo overlay/KSU, POSIX path normalization, shell redirs, and readlink safety", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  // 1. smaps multi-VMA block filtering (first VMA and middle VMA suspicious)
  const smapsSample = [
    "70000000-70010000 r-xp 00000000 00:01 100 /memfd:frida-agent-64.so (deleted)",
    "Size:                 64 kB",
    "Rss:                  64 kB",
    "VmFlags: rd ex mr mw me",
    "71000000-71020000 r-xp 00000000 fd:00 200 /system/lib64/libc.so",
    "Size:                128 kB",
    "Rss:                  96 kB",
    "VmFlags: rd ex mr mw me",
    "72000000-72030000 r-xp 00000000 fd:01 300 /data/local/tmp/re.frida.server/frida-agent-64.so",
    "Size:                192 kB",
    "Rss:                 128 kB",
    "VmFlags: rd ex mr mw me",
    "73000000-73010000 r--p 00000000 fd:00 400 /data/app/com.example/base.apk",
    "Size:                 64 kB",
    "Rss:                  32 kB",
    "VmFlags: rd mr mw me",
    "",
  ].join("\n");
  const filteredSmaps = paths.filterProcContent("smaps", smapsSample);
  assert.ok(filteredSmaps.includes("/system/lib64/libc.so"));
  assert.ok(filteredSmaps.includes("/data/app/com.example/base.apk"));
  assert.equal(filteredSmaps.includes("frida-agent"), false);
  assert.equal(filteredSmaps.includes("Size:                192 kB"), false);
  // First line must be the first surviving VMA header (no orphaned Size/Rss/VmFlags from dropped first VMA)
  assert.ok(filteredSmaps.startsWith("71000000-71020000"));
  assert.equal(
    filteredSmaps.trim().split("\n").length,
    8,
    "exactly 2 surviving VMAs x 4 lines each"
  );

  // 2. mountinfo overlay mounts on /system, /vendor, /product, /odm and - overlay KSU
  const mountinfoSample = [
    "31 1 253:0 / /system ro,seclabel,relatime - ext4 /dev/block/dm-0 ro",
    "32 1 0:42 / /system ro,relatime - overlay KSU rw,lowerdir=/system",
    "33 1 0:43 / /vendor/etc ro,relatime - overlay overlay rw,lowerdir=/vendor/etc",
    "34 1 0:44 / /product ro,relatime - overlay overlay rw",
    "35 1 0:45 / /odm/bin ro,relatime - overlay overlay rw",
    "36 1 254:0 / /data rw,seclabel,relatime - f2fs /dev/block/dm-5 rw",
    "37 1 0:19 / /data/local/tmp rw,nosuid - tmpfs tmpfs rw",
    "",
  ].join("\n");
  const filteredMountinfo = paths.filterProcContent("mounts", mountinfoSample);
  assert.ok(filteredMountinfo.includes("ext4 /dev/block/dm-0"));
  assert.ok(filteredMountinfo.includes("f2fs /dev/block/dm-5"));
  assert.ok(filteredMountinfo.includes("tmpfs tmpfs"));
  assert.equal(filteredMountinfo.includes("- overlay KSU"), false);
  assert.equal(filteredMountinfo.includes("/vendor/etc"), false);
  assert.equal(filteredMountinfo.includes("/product"), false);
  assert.equal(filteredMountinfo.includes("/odm/bin"), false);

  // 3. POSIX lexical '.' and '..' resolution in normalizePath + downstream classifiers
  assert.equal(paths.normalizePath("/proc/self/./maps"), "/proc/self/maps");
  assert.equal(paths.normalizePath("/proc/self/../self/maps"), "/proc/self/maps");
  assert.equal(paths.normalizePath("/system/bin/su/."), "/system/bin/su");
  assert.equal(
    paths.normalizePath(
      "/data/user/0/com.example.app/../../0/com.topjohnwu.magisk/files"
    ),
    "/data/user/0/com.topjohnwu.magisk/files"
  );
  assert.equal(paths.normalizePath("/data/adb/magisk/.."), "/data/adb");

  assert.equal(paths.classifySensitiveProcPath("/proc/self/./maps"), "maps");
  assert.equal(paths.classifySensitiveProcPath("/proc/self/../self/maps"), "maps");
  assert.equal(paths.isHiddenRootOrFridaPath("/system/bin/su/.")?.kind, "root-probe");
  assert.equal(
    paths.isHiddenRootOrFridaPath(
      "/data/user/0/com.example.app/../../0/com.topjohnwu.magisk/files"
    )?.kind,
    "root-probe"
  );
  assert.equal(paths.isHiddenRootOrFridaPath("/data/adb/magisk/.."), null);

  // 4. Shell probe redirections, "|| true", and anchored mount|grep
  const gpRedir = paths.classifyShellProbe([
    "sh",
    "-c",
    "getprop ro.debuggable 2>/dev/null",
  ]);
  assert.equal(gpRedir?.action, "echo-prop");
  assert.equal(gpRedir?.value, "0");

  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "mount 2>/dev/null"])?.action,
    "filter-mount"
  );
  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "which su || true"])?.action,
    "exit-1"
  );
  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "echo mount | grep magisk"]),
    null
  );

  // 5. readlink target safety with selfPkg ("com.fridascope.fixture") vs real Frida targets
  assert.equal(
    paths.isSuspiciousReadlinkTarget(
      "/data/data/com.fridascope.fixture",
      "com.fridascope.fixture"
    ),
    false
  );
  assert.equal(
    paths.isSuspiciousReadlinkTarget(
      "/data/app/~~abc==/com.fridascope.fixture-xyz==/base.apk",
      "com.fridascope.fixture"
    ),
    false
  );
  assert.equal(
    paths.isSuspiciousReadlinkTarget(
      "/data/app/~~abc==/com.fridascope.fixture-xyz==/base.apk",
      null
    ),
    false
  );
  assert.equal(
    paths.isSuspiciousReadlinkTarget(
      "/memfd:frida-agent-64.so (deleted)",
      "com.fridascope.fixture"
    ),
    true
  );
  assert.equal(
    paths.isSuspiciousReadlinkTarget(
      "/data/local/tmp/frida-server",
      "com.fridascope.fixture"
    ),
    true
  );

  // 6. LOW-1..LOW-4 regressions
  assert.equal(
    paths.isHiddenRootOrFridaPath(
      "/data/user/0/com.example.app/files/frida-server-docs.txt"
    ),
    null
  );
  assert.equal(paths.isFridaThreadName("gmain_app"), false);
  assert.equal(paths.isFridaThreadName("gmain"), true);
  assert.equal(
    paths.sanitizeBuildFingerprint(
      "google/userdebug_proto/kodiak:17/BP1A/12345:userdebug/test-keys"
    ),
    "google/userdebug_proto/kodiak:17/BP1A/12345:user/release-keys"
  );
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["toString"], undefined);
  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["constructor"], undefined);
});


test("runtime network body helpers classify binary types and split >4KB bodies into body_blob + preview", async () => {
  const blobs = [];
  const { exports: rt, sandbox } = await loadTsModuleInVm("src/common/runtime.ts", {
    send: (msg) => {
      if (msg && msg.kind === "body_blob") blobs.push(msg);
    },
    recv: () => {},
  });

  // captureNetworkBodies defaults to true and respects explicit false
  assert.equal(rt.readAgentConfig().captureNetworkBodies, true);
  sandbox.__FRIDASCOPE_CONFIG__ = {
    profiles: ["network"],
    captureNetworkBodies: false,
  };
  assert.equal(rt.readAgentConfig().captureNetworkBodies, false);

  // Media type classification
  assert.equal(rt.isBinaryMediaType("image/png"), true);
  assert.equal(rt.isBinaryMediaType("application/octet-stream"), true);
  assert.equal(rt.isBinaryMediaType("application/pdf; charset=binary"), true);
  assert.equal(rt.isBinaryMediaType("application/json; charset=utf-8"), false);
  assert.equal(rt.isBinaryMediaType("text/plain"), false);

  // Small text body stays inline with no blob
  const smallText = '{"ok":true,"msg":"hello"}';
  const smallBytes = rt.encodeUtf8Bytes(smallText);
  const smallRes = rt.prepareCapturedBody(
    smallBytes,
    smallBytes.length,
    "application/json",
    "response"
  );
  assert.equal(smallRes.preview, smallText);
  assert.equal(smallRes.truncated, false);
  assert.equal(smallRes.bodyId, undefined);
  assert.equal(blobs.length, 0);

  // Binary bytes produce placeholder with no blob
  const binBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x01, 0x02]);
  const binRes = rt.prepareCapturedBody(binBytes, 2048, "image/png", "response");
  assert.equal(binRes.preview, "<binary: image/png, 2048 bytes>");
  assert.equal(binRes.truncated, false);
  assert.equal(blobs.length, 0);

  // > 4 KB text body emits full body_blob and returns 4 KB preview + bodyId
  const largeText = '{"data":"' + "A".repeat(6000) + '"}';
  const largeBytes = rt.encodeUtf8Bytes(largeText);
  const largeRes = rt.prepareCapturedBody(
    largeBytes,
    largeBytes.length,
    "application/json; charset=utf-8",
    "response"
  );
  assert.equal(largeRes.truncated, true);
  assert.ok(largeRes.bodyId && /^[A-Za-z0-9_-]{1,64}$/.test(largeRes.bodyId));
  assert.equal(largeRes.preview.length, rt.INLINE_BODY_PREVIEW_CHARS);
  assert.ok(largeRes.preview.endsWith("..."));
  assert.equal(blobs.length, 1);
  assert.equal(blobs[0].body_id, largeRes.bodyId);
  assert.equal(blobs[0].direction, "response");
  assert.equal(blobs[0].text, largeText);
});

test("acceptance: expanded generic root paths, packages, and zero false positives in avoidance/paths.ts", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  const expectedHiddenRootPaths = [
    "/system/app/SuperUser.apk",
    "/data/app/Superuser.apk",
    "/data/app/SuperSu.apk",
    "/system/app/Kinguser.apk",
    "/system/priv-app/KingUser.apk",
    "/data/app/eu.chainfire.supersu-1.apk",
    "/system_ext/bin/su",
    "/system_ext/xbin/su",
    "/data/su",
    "/subin",
    "/subin/su",
    "/subin/daemonsu",
    "/.subackup",
    "/data/.supersu",
    "/data/adb/magisk.img",
    "/data/adb/magisk.db",
    "/data/adb/magisk_simple",
    "/data/adb/apatch",
    "/sbin/magiskhide",
    "/magisk",
    "/magisk/.core/bin/su",
    "/system/addon.d/99-magisk.sh",
    "/system/addon.d/51-addonsu.sh",
    "/system/etc/.installed_su_daemon",
    "/system/xbin/sugote",
    "/system/xbin/sugote-mksh",
    "/system/xbin/.tmpsu",
    "/system/xbin/ku.sud",
    "/system/bin/supersu",
    "/data/data/eu.chainfire.suhide",
    "/dev/proca_magisk",
  ];
  for (const p of expectedHiddenRootPaths) {
    assert.equal(
      paths.isHiddenRootOrFridaPath(p)?.kind,
      "root-probe",
      `expected hidden root-probe for ${p}`
    );
  }

  const expectedHiddenPackages = [
    "eu.chainfire.supersu.pro",
    "eu.chainfire.suhide",
    "me.phh.superuser",
    "com.kingouser.com",
    "com.formyhm.hiderootPremium",
    "io.github.vvb2060.magisk.lite",
    "com.android.vending.billing.InAppBillingService.COIN",
    "com.android.vending.billing.InAppBillingService.LUCK",
    "com.xmodgame",
    "com.cih.game_cih",
    "com.charles.lpoqasert",
    "catch_.me_.if_.you_.can_",
  ];
  for (const pkg of expectedHiddenPackages) {
    assert.equal(
      paths.isHiddenRootPackage(pkg),
      true,
      `expected hidden root package ${pkg}`
    );
    assert.equal(
      paths.isHiddenRootPackage(pkg, pkg),
      false,
      `selfPkg exemption must preserve ${pkg}`
    );
  }

  const innocentPaths = [
    "/data/user/0/com.example/files/support.json",
    "/data/user/0/com.example/cache/result.txt",
    "/system/lib64/libsurfaceflinger.so",
    "/system/bin/mu",
    "/data/user/0/com.example/files/su",
    "/data/user/0/com.example/files/substrate_demo.txt",
    "/data/user/0/com.example/files/apatchwork.json",
    "/data/app/com.example.app-1/base.apk",
    "/system_ext/lib64/libsurfaceflinger.so",
  ];
  for (const p of innocentPaths) {
    assert.equal(
      paths.isHiddenRootOrFridaPath(p),
      null,
      `expected zero false positive for ${p}`
    );
  }
});

test("acceptance: ro.build.selinux, SANITIZED_FINGERPRINT_PROPERTIES, and sanitizeBuildFingerprint", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  assert.equal(paths.SPOOFED_SYSTEM_PROPERTIES["ro.build.selinux"], "1");
  assert.ok(paths.SANITIZED_FINGERPRINT_PROPERTIES instanceof Set);

  const expectedFpProps = [
    "ro.build.fingerprint",
    "ro.system.build.fingerprint",
    "ro.vendor.build.fingerprint",
    "ro.product.build.fingerprint",
    "ro.odm.build.fingerprint",
    "ro.bootimage.build.fingerprint",
    "ro.system_ext.build.fingerprint",
  ];
  for (const prop of expectedFpProps) {
    assert.equal(
      paths.SANITIZED_FINGERPRINT_PROPERTIES.has(prop),
      true,
      `expected ${prop} in SANITIZED_FINGERPRINT_PROPERTIES`
    );
  }
  assert.equal(paths.SANITIZED_FINGERPRINT_PROPERTIES.has("ro.product.model"), false);
  assert.equal(paths.SANITIZED_FINGERPRINT_PROPERTIES.has("ro.build.tags"), false);

  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/1:userdebug/test-keys"),
    "google/kodiak/kodiak:17/BP1A/1:user/release-keys"
  );
  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/1:eng/test-keys"),
    "google/kodiak/kodiak:17/BP1A/1:user/release-keys"
  );
  assert.equal(
    paths.sanitizeBuildFingerprint("google/kodiak/kodiak:17/BP1A/1:user/release-keys"),
    "google/kodiak/kodiak:17/BP1A/1:user/release-keys"
  );
});

test("acceptance: /proc/net/unix classification & filtering and tightened maps/readlink filters", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  assert.equal(paths.classifySensitiveProcPath("/proc/net/unix"), "net_unix");
  assert.equal(paths.classifySensitiveProcPath("//proc//net//unix"), "net_unix");
  assert.equal(paths.classifySensitiveProcPath("/proc/net/unix2"), null);

  const unixSample = [
    "Num       RefCount Protocol Flags    Type St Inode Path",
    "00000000: 00000002 00000000 00010000 0001 01 1001 /dev/socket/logdw",
    "00000001: 00000002 00000000 00010000 0001 01 1002 @frida-server-ipc",
    "00000002: 00000002 00000000 00010000 0001 01 1003 @linjector-1234",
    "00000003: 00000002 00000000 00010000 0001 01 1004 /data/local/tmp/re.frida.server/sock",
    "00000004: 00000002 00000000 00010000 0001 01 1005 @magisk_daemon",
    "00000005: 00000002 00000000 00010000 0001 01 1006 @kernelsu_ctl",
    "00000006: 00000002 00000000 00010000 0001 01 1007 /data/adb/ksu/ksud.sock",
    "00000007: 00000002 00000000 00010000 0001 01 1008 @zygisk_socket",
    "00000008: 00000002 00000000 00010000 0001 01 1009 /data/adb/apatch/sock",
    "00000009: 00000002 00000000 00010000 0001 01 1010 /data/misc/apatchwork/sock",
    "0000000a: 00000002 00000000 00010000 0001 01 1011 @jdwp-control",
    "",
  ].join("\n");
  const filteredUnix = paths.filterProcContent("net_unix", unixSample);
  assert.ok(filteredUnix.includes("/dev/socket/logdw"));
  assert.ok(filteredUnix.includes("@jdwp-control"));
  assert.ok(filteredUnix.includes("/data/misc/apatchwork/sock"));
  for (const dropped of [
    "frida-server-ipc",
    "linjector",
    "re.frida.server",
    "magisk_daemon",
    "kernelsu_ctl",
    "ksud.sock",
    "zygisk_socket",
    "/data/adb/apatch/sock",
  ]) {
    assert.equal(filteredUnix.includes(dropped), false, `net_unix must strip ${dropped}`);
  }

  const mapsSample = [
    "7000-7001 r-xp 0000 fd:00 1 /system/lib64/libc.so",
    "7001-7002 r-xp 0000 fd:00 2 /data/local/tmp/libsubstrate.so",
    "7002-7003 r-xp 0000 fd:00 3 /data/app/com.saurik.substrate/lib/libsub.so",
    "7003-7004 r-xp 0000 fd:00 4 /system/framework/XposedBridge.jar",
    "7004-7005 r-xp 0000 fd:00 5 /data/adb/apatch/bin/apd",
    "7005-7006 r-xp 0000 fd:00 6 /data/data/eu.chainfire.suhide/lib.so",
    "7006-7007 r-xp 0000 fd:00 7 /data/app/com.example/lib/arm64/libmediapatch.so",
    "7007-7008 r-xp 0000 fd:00 8 /data/app/com.example/lib/arm64/substrate_demo.so",
    "7008-7009 r-xp 0000 fd:00 9 /data/app/com.example/lib/arm64/apatchwork.so",
    "",
  ].join("\n");
  const filteredMaps = paths.filterProcContent("maps", mapsSample);
  assert.ok(filteredMaps.includes("/system/lib64/libc.so"));
  assert.ok(filteredMaps.includes("libmediapatch.so"));
  assert.ok(filteredMaps.includes("substrate_demo.so"));
  assert.ok(filteredMaps.includes("apatchwork.so"));
  for (const dropped of [
    "libsubstrate.so",
    "com.saurik.substrate",
    "XposedBridge.jar",
    "/data/adb/apatch/bin/apd",
    "suhide",
  ]) {
    assert.equal(filteredMaps.includes(dropped), false, `maps must strip ${dropped}`);
  }

  for (const bad of [
    "/data/local/tmp/libsubstrate.so",
    "/data/data/com.saurik.substrate/lib",
    "/system/framework/XposedBridge.jar",
    "/data/adb/apatch/bin/apd",
    "/data/data/eu.chainfire.suhide/lib.so",
  ]) {
    assert.equal(
      paths.isSuspiciousReadlinkTarget(bad, "com.example.app"),
      true,
      `readlink must flag ${bad}`
    );
  }
  for (const ok of [
    "/data/user/0/com.example/files/substrate_demo.so",
    "/data/app/com.example/lib/arm64/libmediapatch.so",
    "/data/user/0/com.example/files/apatchwork",
    "/data/data/com.example.app/files/cache",
  ]) {
    assert.equal(
      paths.isSuspiciousReadlinkTarget(ok, "com.example.app"),
      false,
      `readlink must not false-positive on ${ok}`
    );
  }
});

test("acceptance: expanded classifyShellProbe covers root binaries, pm probes, and TracerPid", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  assert.equal(paths.TRACER_PID_ZERO_LINE, "TracerPid:\t0");

  const directBins = [
    ["magisk", "-v"],
    ["/sbin/magisk", "--path"],
    ["magisk64"],
    ["magisk32"],
    ["ksud", "-V"],
    ["/data/adb/ksu/bin/ksud"],
    ["apd", "-V"],
    ["sh", "-c", "magisk -v"],
  ];
  for (const argv of directBins) {
    const res = paths.classifyShellProbe(argv);
    assert.equal(res?.action, "throw-enoent", `expected throw-enoent for ${JSON.stringify(argv)}`);
    assert.equal(res?.kind, "root-probe");
  }

  const pmProbes = [
    ["pm", "path", "com.topjohnwu.magisk"],
    ["/system/bin/pm", "path", "me.weishu.kernelsu"],
    ["sh", "-c", "pm path eu.chainfire.suhide"],
    ["sh", "-c", "pm list packages | grep magisk"],
    ["/system/bin/sh", "-c", "pm list packages | grep -iE 'ksu|kernelsu|supersu|xposed|lsposed'"],
    ["sh", "-c", "pm list packages | awk '/apatch/'"],
  ];
  for (const argv of pmProbes) {
    const res = paths.classifyShellProbe(argv);
    assert.equal(res?.action, "exit-1", `expected exit-1 for ${JSON.stringify(argv)}`);
    assert.equal(res?.kind, "root-probe");
  }

  assert.equal(paths.classifyShellProbe(["pm", "path", "com.android.settings"]), null);
  assert.equal(paths.classifyShellProbe(["sh", "-c", "pm list packages | grep com.android.chrome"]), null);
  assert.equal(paths.classifyShellProbe(["sh", "-c", "pm list packages | grep apatchwork"]), null);

  const tracerProbes = [
    ["sh", "-c", "cat /proc/self/status | grep TracerPid"],
    ["sh", "-c", "cat /proc/12345/status | egrep -i TracerPid"],
    ["sh", "-c", "grep TracerPid /proc/self/status"],
    ["grep", "TracerPid", "/proc/999/status"],
    ["cat /proc/self/status | grep TracerPid"],
  ];
  for (const argv of tracerProbes) {
    const res = paths.classifyShellProbe(argv);
    assert.equal(res?.action, "echo-prop", `expected echo-prop for ${JSON.stringify(argv)}`);
    assert.equal(res?.kind, "anti-debug-probe");
    assert.equal(res?.value, paths.TRACER_PID_ZERO_LINE);
  }
});

test("acceptance: isPlausibleUserPtr guards low/null native pointers without allocating ptr()", async () => {
  const { exports: fsAvoid } = await loadTsModuleInVm(
    "src/avoidance/filesystem.ts",
    {},
    { mockJava: { use: () => { throw new Error("Java.use unused"); } } }
  );

  assert.equal(typeof fsAvoid.isPlausibleUserPtr, "function");
  assert.equal(fsAvoid.isPlausibleUserPtr(null), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(undefined), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("", { isNull: true })), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("a", { baseAddr: 0x0 })), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("a", { baseAddr: 0x100 })), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("a", { baseAddr: 0xfff })), false);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("a", { baseAddr: 0x1000 })), true);
  assert.equal(fsAvoid.isPlausibleUserPtr(makeBoundedMemoryPtr("a", { baseAddr: 0x7f12345678 })), true);
});

test("acceptance: Stage 2 static guardrails (R3, Bionic fork-safety, rootbeer.ts, deferred /proc arming)", () => {
  const srcRoot = path.join(hooksRoot, "src");
  const avoidanceDir = path.join(srcRoot, "avoidance");
  const rootbeerPath = path.join(avoidanceDir, "rootbeer.ts");
  assert.ok(fs.existsSync(rootbeerPath), "src/avoidance/rootbeer.ts must exist");

  const srcFiles = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".ts")) srcFiles.push(full);
    }
  };
  walk(srcRoot);

  const forbiddenR3Tokens = [
    "onReceivedSslError",
    "owasp.sat.agoat",
    "libnetworkcore",
    "com.acomerclub.grupogigante",
  ];

  for (const file of srcFiles) {
    const stripped = stripJsComments(fs.readFileSync(file, "utf8"));
    for (const token of forbiddenR3Tokens) {
      assert.equal(
        stripped.includes(token),
        false,
        `${file} must never reference forbidden R3/TLS token ${token}`
      );
    }
    if (file === avoidanceDir || file.startsWith(avoidanceDir + path.sep)) {
      assert.equal(
        /["'`]execv(?:e|p)?["'`]/.test(stripped),
        false,
        `${file} must never hook post-fork libc execve/execv/execvp`
      );
      assert.equal(
        stripped.includes("UnixFileSystem"),
        false,
        `${file} must never hook private java.io.UnixFileSystem`
      );
    }
  }

  // Commit 096535d regression guardrail: setProcMaskingArmed(true) must NOT run before Java.perform()
  const indexStripped = stripJsComments(
    fs.readFileSync(path.join(srcRoot, "index.ts"), "utf8")
  );
  const javaPerformIdx = indexStripped.indexOf("Java.perform(");
  assert.ok(javaPerformIdx >= 0, "src/index.ts must call Java.perform(");

  const beforeJavaPerform = indexStripped.slice(0, javaPerformIdx);
  const afterJavaPerform = indexStripped.slice(javaPerformIdx);
  assert.equal(
    beforeJavaPerform.includes("setProcMaskingArmed(true)"),
    false,
    "src/index.ts must NOT arm setProcMaskingArmed(true) before Java.perform()"
  );
  assert.ok(
    beforeJavaPerform.includes("setProcMaskingArmed(!Java.available)"),
    "src/index.ts must arm proc masking before Java.perform() only when !Java.available"
  );

  const javaHooksIdx = afterJavaPerform.indexOf("installRootAvoidanceJavaHooks(");
  const armTrueIdx = afterJavaPerform.indexOf("setProcMaskingArmed(true)");
  assert.ok(javaHooksIdx >= 0, "src/index.ts must call installRootAvoidanceJavaHooks() inside Java.perform()");
  assert.ok(armTrueIdx > javaHooksIdx, "setProcMaskingArmed(true) must run after installRootAvoidanceJavaHooks()");
});

test("acceptance: avoidance/rootbeer.ts silent no-op when absent, verbatim root-probe & clean teardown when present", async () => {
  // Case 1: Class absent -> silent no-op, zero warnings/errors
  const sentAbsent = [];
  const { exports: rbAbsent } = await loadTsModuleInVm(
    "src/avoidance/rootbeer.ts",
    {
      send: (msg) => sentAbsent.push(msg),
      recv: () => {},
    },
    {
      mockJava: {
        use: (cls) => {
          throw new Error(`java.lang.ClassNotFoundException: ${cls}`);
        },
      },
    }
  );
  assert.doesNotThrow(() => rbAbsent.installRootBeerJavaHooks());
  assert.equal(sentAbsent.length, 0, "absent RootBeer class must not emit warnings or detections");

  // Case 2: Class present -> hooks zero-arg & String overloads only, emits verbatim root-probe, restores on teardown
  const sentPresent = [];
  const zeroArgMethods = [
    "isRooted",
    "isRootedWithoutBusyBoxCheck",
    "isRootedWithBusyBoxCheck",
    "detectTestKeys",
    "checkForSuBinary",
    "checkForMagiskBinary",
    "checkForBusyBoxBinary",
    "checkForRWPaths",
    "checkForDangerousProps",
    "checkSuExists",
    "checkForRootNative",
    "detectRootManagementApps",
    "detectPotentiallyDangerousApps",
    "detectRootCloakingApps",
  ];
  const mockRootBeer = {};
  for (const name of zeroArgMethods) {
    mockRootBeer[name] = makeJavaMethodMock({ "": () => true });
  }
  mockRootBeer.checkForBinary = makeJavaMethodMock({
    "java.lang.String": () => true,
  });

  const { exports: rbPresent } = await loadTsSnippetInVm(
    `export { disposeAll } from "./src/common/runtime";
     export { installRootBeerJavaHooks } from "./src/avoidance/rootbeer";`,
    {
      send: (msg) => sentPresent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
    },
    {
      mockJava: {
        use: (cls) => {
          if (cls === "com.scottyab.rootbeer.RootBeer") return mockRootBeer;
          throw new Error(`ClassNotFoundException: ${cls}`);
        },
      },
    }
  );

  rbPresent.installRootBeerJavaHooks();

  for (const name of zeroArgMethods) {
    assert.equal(
      mockRootBeer[name].requestedSigs.includes("[Ljava.lang.String;"),
      false,
      `${name} must never touch object-array overload`
    );
    assert.equal(mockRootBeer[name].overload().invoke({}), false, `${name} must return false`);
  }
  assert.equal(
    mockRootBeer.checkForBinary.overload("java.lang.String").invoke({}, "su"),
    false
  );

  const dets = sentPresent.filter((m) => m.kind === "detection");
  assert.ok(
    dets.some((d) => d.detection_kind === "root-probe" && d.signal === "RootBeer.isRooted"),
    "expected verbatim RootBeer.isRooted root-probe"
  );
  assert.ok(
    dets.some(
      (d) =>
        d.detection_kind === "root-probe" &&
        d.signal === "RootBeer.checkForBinary" &&
        String(d.detail).includes("su")
    ),
    "expected verbatim RootBeer.checkForBinary root-probe with detail"
  );

  // Teardown restores original implementations
  rbPresent.disposeAll();
  assert.equal(mockRootBeer.isRooted.overload().implementation, null);
  assert.equal(mockRootBeer.checkForBinary.overload("java.lang.String").implementation, null);
});

test("acceptance: avoidance/properties.ts Java hooks spoof ro.build.selinux, fingerprint, Debug, and Settings cleanly", async () => {
  const sent = [];
  let debuggerConnected = true;
  let waitingForDebugger = true;
  const settingsInts = { adb_enabled: 1, development_settings_enabled: 0, auto_time: 1 };
  const settingsStrings = {
    adb_enabled: "1",
    development_settings_enabled: "0",
    adb_wifi_enabled: "",
    missing_key: null,
  };
  const sysProps = {
    "ro.build.selinux": "0",
    "ro.build.fingerprint": "google/kodiak/kodiak:17/BP1A/1:userdebug/test-keys",
    "ro.product.model": "Pixel",
  };

  const mockBuild = {
    TAGS: { value: "test-keys" },
    TYPE: { value: "userdebug" },
    FINGERPRINT: { value: "google/kodiak/kodiak:17/BP1A/1:userdebug/test-keys" },
  };
  const mockSysProps = {
    get: makeJavaMethodMock({
      "java.lang.String": (k) => sysProps[k] ?? "",
      "java.lang.String,java.lang.String": (k, d) => sysProps[k] ?? d,
    }),
    getInt: makeJavaMethodMock({
      "java.lang.String,int": (k, d) => (k in sysProps ? Number(sysProps[k]) : d),
    }),
    getBoolean: makeJavaMethodMock({
      "java.lang.String,boolean": (_k, d) => d,
    }),
  };
  const mockDebug = {
    isDebuggerConnected: makeJavaMethodMock({ "": () => debuggerConnected }),
    waitingForDebugger: makeJavaMethodMock({ "": () => waitingForDebugger }),
  };
  const makeSettingsMock = () => ({
    getInt: makeJavaMethodMock({
      "android.content.ContentResolver,java.lang.String": (_cr, k) => settingsInts[k] ?? 0,
      "android.content.ContentResolver,java.lang.String,int": (_cr, k, d) =>
        k in settingsInts ? settingsInts[k] : d,
    }),
    getString: makeJavaMethodMock({
      "android.content.ContentResolver,java.lang.String": (_cr, k) =>
        k in settingsStrings ? settingsStrings[k] : null,
    }),
  });
  const mockGlobal = makeSettingsMock();
  const mockSecure = makeSettingsMock();

  const { exports: props } = await loadTsModuleInVm(
    "src/avoidance/properties.ts",
    {
      send: (msg) => sent.push(msg),
      recv: () => {},
    },
    {
      mockJava: {
        use: (cls) => {
          if (cls === "android.os.Build") return mockBuild;
          if (cls === "android.os.SystemProperties") return mockSysProps;
          if (cls === "android.os.Debug") return mockDebug;
          if (cls === "android.provider.Settings$Global") return mockGlobal;
          if (cls === "android.provider.Settings$Secure") return mockSecure;
          throw new Error(`ClassNotFoundException: ${cls}`);
        },
      },
    }
  );

  props.installPropertiesJavaHooks();

  // Build fields & SystemProperties
  assert.equal(mockBuild.TAGS.value, "release-keys");
  assert.equal(mockBuild.TYPE.value, "user");
  assert.equal(mockBuild.FINGERPRINT.value, "google/kodiak/kodiak:17/BP1A/1:user/release-keys");
  assert.equal(mockSysProps.get.overload("java.lang.String").invoke({}, "ro.build.selinux"), "1");
  assert.equal(
    mockSysProps.get.overload("java.lang.String").invoke({}, "ro.build.fingerprint"),
    "google/kodiak/kodiak:17/BP1A/1:user/release-keys"
  );
  assert.equal(mockSysProps.get.overload("java.lang.String").invoke({}, "ro.product.model"), "Pixel");

  // Debug hooks: return false + emit anti-debug-probe only when real value was true
  assert.equal(mockDebug.isDebuggerConnected.overload().invoke({}), false);
  assert.equal(mockDebug.waitingForDebugger.overload().invoke({}), false);
  const detCountAfterTrueDebug = sent.filter((m) => m.kind === "detection").length;
  debuggerConnected = false;
  waitingForDebugger = false;
  assert.equal(mockDebug.isDebuggerConnected.overload().invoke({}), false);
  assert.equal(mockDebug.waitingForDebugger.overload().invoke({}), false);
  assert.equal(
    sent.filter((m) => m.kind === "detection").length,
    detCountAfterTrueDebug,
    "Debug hooks must not emit detections when original value is already false"
  );

  // Settings$Global & Settings$Secure
  const gInt2 = mockGlobal.getInt.overload("android.content.ContentResolver", "java.lang.String");
  const gInt3 = mockGlobal.getInt.overload("android.content.ContentResolver", "java.lang.String", "int");
  assert.equal(gInt2.invoke({}, null, "adb_enabled"), 0);
  assert.equal(gInt3.invoke({}, null, "adb_enabled", 1), 0);
  assert.equal(gInt2.invoke({}, null, "auto_time"), 1);

  const sStr = mockSecure.getString.overload("android.content.ContentResolver", "java.lang.String");
  assert.equal(sStr.invoke({}, null, "adb_enabled"), "0");
  const detCountAfterEnabledSettings = sent.filter((m) => m.kind === "detection").length;
  // Strictly preserve "0", "", and null untouched with zero detections
  assert.equal(sStr.invoke({}, null, "development_settings_enabled"), "0");
  assert.equal(sStr.invoke({}, null, "adb_wifi_enabled"), "");
  assert.equal(sStr.invoke({}, null, "missing_key"), null);
  settingsStrings.adb_wifi_enabled = null;
  assert.equal(sStr.invoke({}, null, "adb_wifi_enabled"), null);
  assert.equal(
    sent.filter((m) => m.kind === "detection").length,
    detCountAfterEnabledSettings,
    "Settings.getString must preserve '0', '', and null untouched without emitting detections"
  );

  const dets = sent.filter((m) => m.kind === "detection");
  assert.ok(dets.some((d) => d.detection_kind === "anti-debug-probe" && d.signal === "Debug.isDebuggerConnected"));
  assert.ok(dets.some((d) => d.detection_kind === "anti-debug-probe" && d.signal === "Debug.waitingForDebugger"));
  assert.ok(dets.some((d) => d.detection_kind === "root-probe" && d.detail === "ro.build.selinux"));
  assert.ok(dets.some((d) => d.detection_kind === "root-probe" && d.detail === "ro.build.fingerprint"));
  assert.ok(dets.some((d) => d.detection_kind === "root-probe" && d.detail === "adb_enabled"));
});

function makeFridaNativeHarness(exportImpls = {}, options = {}) {
  let nextAddr = 0x100000;
  let currentThreadId = options.initialThreadId ?? 1;
  const hooks = new Map();
  const exportAddrByName = new Map();
  const fnByAddr = new Map();

  const makePtrObj = (baseAddr, backingBuf = null, offset = 0, extra = {}) => {
    const addr = baseAddr + offset;
    const obj = {
      _addr: addr,
      _buf: backingBuf,
      _offset: offset,
      ...extra,
      isNull: () => addr === 0,
      add: (n) => makePtrObj(baseAddr, backingBuf, offset + Number(n), extra),
      sub: (other) => {
        const otherAddr = typeof other === "number" ? other : other._addr;
        const diff = addr - otherAddr;
        return {
          toString: () => `0x${diff.toString(16)}`,
          toUInt32: () => diff >>> 0,
          toInt32: () => diff | 0,
        };
      },
      compare: (other) => {
        const otherAddr = typeof other === "number" ? other : other._addr;
        return addr < otherAddr ? -1 : addr > otherAddr ? 1 : 0;
      },
      and: (rhs) => {
        const mask = typeof rhs === "number" ? rhs : rhs._addr;
        const masked =
          addr >= 0 && mask >= 0
            ? Number(BigInt(Math.trunc(addr)) & BigInt(Math.trunc(mask)))
            : addr & mask;
        return makePtrObj(masked);
      },
      not: () => makePtrObj(-1),
      toInt32: () => addr | 0,
      toUInt32: () => addr >>> 0,
      toNumber: () => addr,
      toString: () => `0x${(addr >>> 0).toString(16)}`,
      readU8: () => {
        if (!backingBuf || offset < 0 || offset >= backingBuf.length) {
          throw new Error(`Invalid readU8 at ${addr}`);
        }
        return backingBuf[offset];
      },
      writeU8: (v) => {
        if (!backingBuf || offset < 0 || offset >= backingBuf.length) {
          throw new Error(`Invalid writeU8 at ${addr}`);
        }
        backingBuf[offset] = v & 0xff;
      },
      readU16: () => {
        if (!backingBuf || offset < 0 || offset + 2 > backingBuf.length) {
          throw new Error(`Invalid readU16 at ${addr}`);
        }
        return backingBuf.readUInt16LE(offset);
      },
      writeU16: (v) => {
        if (!backingBuf || offset < 0 || offset + 2 > backingBuf.length) {
          throw new Error(`Invalid writeU16 at ${addr}`);
        }
        backingBuf.writeUInt16LE(v & 0xffff, offset);
      },
      readS32: () => {
        if (!backingBuf || offset < 0 || offset + 4 > backingBuf.length) {
          throw new Error(`Invalid readS32 at ${addr}`);
        }
        return backingBuf.readInt32LE(offset);
      },
      writeS32: (v) => {
        if (!backingBuf || offset < 0 || offset + 4 > backingBuf.length) {
          throw new Error(`Invalid writeS32 at ${addr}`);
        }
        backingBuf.writeInt32LE(v | 0, offset);
      },
      readByteArray: (len) => {
        if (!backingBuf || offset < 0 || offset + len > backingBuf.length) {
          throw new Error(`Invalid readByteArray(${len}) at offset=${offset}, bufLen=${backingBuf?.length}`);
        }
        const slice = backingBuf.subarray(offset, offset + len);
        return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
      },
      writeByteArray: (ab) => {
        const src = ab instanceof Uint8Array ? ab : new Uint8Array(ab);
        if (!backingBuf || offset < 0 || offset + src.length > backingBuf.length) {
          throw new Error(`Buffer overflow in writeByteArray(${src.length}) > ${backingBuf?.length}`);
        }
        backingBuf.set(src, offset);
      },
      writeUtf8String: (str) => {
        const bytes = Buffer.from(str, "utf8");
        if (!backingBuf || offset < 0 || offset + bytes.length + 1 > backingBuf.length) {
          throw new Error(
            `Buffer overflow in writeUtf8String(${bytes.length + 1} bytes) > ${backingBuf?.length}`
          );
        }
        bytes.copy(backingBuf, offset);
        backingBuf[offset + bytes.length] = 0;
      },
      readNullTermUtf8: () => {
        if (!backingBuf) return "";
        const end = backingBuf.indexOf(0, offset);
        return backingBuf.subarray(offset, end === -1 ? backingBuf.length : end).toString("utf8");
      },
    };
    return obj;
  };

  const ptrFn = (v) => {
    if (typeof v === "object" && v !== null && "_addr" in v) return v;
    return makePtrObj(Number(v));
  };

  const alloc = (size) => {
    const addr = nextAddr;
    nextAddr += Math.max(size + 16, 64);
    return makePtrObj(addr, Buffer.alloc(size));
  };

  const allocUtf8String = (str) => {
    const buf = Buffer.from(`${str}\0`, "utf8");
    const addr = nextAddr;
    nextAddr += Math.max(buf.length + 16, 64);
    return makePtrObj(addr, buf);
  };

  for (const [name, fn] of Object.entries(exportImpls)) {
    const addr = nextAddr;
    nextAddr += 64;
    const p = makePtrObj(addr, null, 0, { _exportName: name });
    exportAddrByName.set(name, p);
    if (typeof fn === "function") {
      fnByAddr.set(p.toString(), fn);
    }
  }

  function NativeFunction(addrPtr) {
    const fn = addrPtr?._callbackFn ?? fnByAddr.get(addrPtr.toString());
    if (typeof fn !== "function") {
      throw new Error(`No mocked NativeFunction for ${addrPtr}`);
    }
    return (...args) => fn(...args);
  }

  function NativeCallback(fn) {
    const addr = nextAddr;
    nextAddr += 64;
    const p = makePtrObj(addr, null, 0, { _callbackFn: fn });
    fnByAddr.set(p.toString(), fn);
    return p;
  }

  const globals = {
    ptr: ptrFn,
    Memory: { alloc, allocUtf8String },
    NativeFunction,
    NativeCallback,
    Process: {
      arch: "arm64",
      getCurrentThreadId: () => currentThreadId,
      findRangeByAddress: () => null,
      findModuleByName: (modName) =>
        modName === "libc.so"
          ? { findExportByName: (name) => exportAddrByName.get(name) ?? null }
          : null,
    },
    Module: {
      findGlobalExportByName: (name) => exportAddrByName.get(name) ?? null,
      findExportByName: (_mod, name) => exportAddrByName.get(name) ?? null,
    },
    Interceptor: {
      attach: (addrPtr, callbacks) => {
        hooks.set(addrPtr.toString(), callbacks);
      },
      detachAll: () => {
        hooks.clear();
      },
    },
  };

  const invokeHook = (name, args, origFn, threadId = 200, returnAddress = undefined) => {
    const addrPtr = exportAddrByName.get(name);
    const hook = addrPtr ? hooks.get(addrPtr.toString()) : undefined;
    assert.ok(hook, `Expected Interceptor.attach hook on ${name}`);
    const prevTid = currentThreadId;
    currentThreadId = threadId;
    try {
      const ctx =
        returnAddress !== undefined
          ? { threadId, returnAddress: ptrFn(returnAddress) }
          : { threadId };
      const mutableArgs = [...args];
      hook.onEnter?.call(ctx, mutableArgs);
      let current = origFn(mutableArgs);
      let replaced = false;
      const retval = {
        get _addr() { return current._addr; },
        isNull: () => current.isNull(),
        toInt32: () => current.toInt32(),
        toUInt32: () => current.toUInt32(),
        toString: () => current.toString(),
        replace: (newVal) => {
          current = ptrFn(newVal);
          replaced = true;
        },
      };
      hook.onLeave?.call(ctx, retval);
      return { retval: current, args: mutableArgs, replaced };
    } finally {
      currentThreadId = prevTid;
    }
  };

  return {
    globals,
    ptr: ptrFn,
    alloc,
    allocUtf8String,
    invokeHook,
    getHook: (name) => {
      const addrPtr = exportAddrByName.get(name);
      return addrPtr ? hooks.get(addrPtr.toString()) : undefined;
    },
    setThreadId: (tid) => { currentThreadId = tid; },
  };
}

test("regression: proc_masking.ts native VM checks (nested FORTIFY open, O_PATH/O_DIRECTORY, dot-segments, lseek EOF vs truncated, PTRACE_TRACEME)", async () => {
  const sent = [];
  const fdContents = new Map();
  const fdOffsets = new Map();
  const lseekCalls = [];
  const closeCalls = [];
  let memfdCreateCalls = 0;
  let nextMemfd = 100;
  let errnoVal = 0;
  let errnoPtr = null;

  const harness = makeFridaNativeHarness({
    read: (fd, bufPtr, count) => {
      const spec = fdContents.get(fd);
      if (!spec) return 0;
      if (spec.infiniteChunk) {
        const n = Math.min(Number(count), spec.infiniteChunk.length);
        bufPtr.writeByteArray(spec.infiniteChunk.subarray(0, n));
        return n;
      }
      const pos = fdOffsets.get(fd) ?? 0;
      if (pos >= spec.bytes.length) return 0;
      const n = Math.min(Number(count), spec.bytes.length - pos);
      bufPtr.writeByteArray(spec.bytes.subarray(pos, pos + n));
      fdOffsets.set(fd, pos + n);
      return n;
    },
    write: (fd, bufPtr, count) => {
      const n = Number(count);
      const chunk = Buffer.from(bufPtr.readByteArray(n));
      const existing = fdContents.get(fd)?.bytes ?? Buffer.alloc(0);
      fdContents.set(fd, { bytes: Buffer.concat([existing, chunk]) });
      return n;
    },
    lseek: (fd, offset, whence) => {
      lseekCalls.push({ fd, offset: Number(offset), whence: Number(whence) });
      if (Number(whence) === 0) fdOffsets.set(fd, Number(offset));
      return Number(offset);
    },
    close: (fd) => {
      closeCalls.push(fd);
      return 0;
    },
    unlink: () => 0,
    __errno: () => {
      if (errnoPtr === null) errnoPtr = harness.alloc(4);
      errnoPtr.writeS32(errnoVal);
      return {
        ...errnoPtr,
        readS32: () => errnoVal,
        writeS32: (v) => {
          errnoVal = v;
          errnoPtr.writeS32(v);
        },
      };
    },
    memfd_create: () => {
      memfdCreateCalls += 1;
      const mfd = nextMemfd++;
      fdContents.set(mfd, { bytes: Buffer.alloc(0) });
      fdOffsets.set(mfd, 0);
      return mfd;
    },
    open: () => -1,
    __open_2: () => -1,
    openat: () => -1,
    __openat: () => -1,
    ptrace: () => -1,
  });

  const { exports: pm } = await loadTsModuleInVm(
    "src/avoidance/proc_masking.ts",
    {
      ...harness.globals,
      send: (msg) => sent.push(msg),
      recv: () => {},
    },
    { mockJava: { use: () => { throw new Error("Java unused"); } } }
  );

  const observed = [];
  pm.setProcMaskingArmed(true);
  pm.installProcMaskingNativeHooks({
    fileOpenObserver: (api, p, flags) => observed.push({ api, path: p, flags }),
  });

  // 1. Nested FORTIFY __open_2 -> __openat calls fileOpenObserver EXACTLY ONCE
  const dbPathPtr = harness.allocUtf8String("/data/user/0/com.example/files/app.db");
  const nestedRes = harness.invokeHook(
    "__open_2",
    [dbPathPtr, harness.ptr(0)],
    (outerArgs) =>
      harness.invokeHook(
        "__openat",
        [harness.ptr(-100), outerArgs[0], outerArgs[1]],
        () => harness.ptr(10),
        200
      ).retval,
    200
  );
  assert.equal(nestedRes.retval.toInt32(), 10);
  assert.equal(observed.length, 1, "nested __open_2 -> __openat must invoke fileOpenObserver once");
  assert.equal(observed[0].path, "/data/user/0/com.example/files/app.db");

  // 2. O_PATH (0x200000) and O_DIRECTORY (0x4000 / 0x10000) opens on /proc/self/maps skip /proc substitution
  const mapsPathPtr = harness.allocUtf8String("/proc/self/maps");
  for (const [flags, fd] of [
    [0x200000, 11],
    [0x4000, 12],
    [0x10000, 13],
  ]) {
    fdContents.set(fd, { bytes: Buffer.from("7000-7001 r-xp 0000 fd:00 1 /memfd:frida-agent-64.so\n") });
    fdOffsets.set(fd, 0);
    const res = harness.invokeHook(
      "openat",
      [harness.ptr(-100), mapsPathPtr, harness.ptr(flags)],
      () => harness.ptr(fd),
      200
    );
    assert.equal(res.replaced, false, `flags=0x${flags.toString(16)} must skip /proc substitution`);
    assert.equal(res.retval.toInt32(), fd);
  }
  assert.equal(memfdCreateCalls, 0);

  // 3. Dot-segment paths /./proc/self/maps and /../proc/self/maps ARE caught and masked
  const dirtyMaps =
    "7000-7001 r-xp 0000 fd:00 1 /system/lib64/libc.so\n" +
    "7002-7003 r-xp 0000 fd:00 2 /memfd:frida-agent-64.so (deleted)\n";
  for (const [dotPath, origFd] of [
    ["/./proc/self/maps", 20],
    ["/../proc/self/maps", 21],
  ]) {
    fdContents.set(origFd, { bytes: Buffer.from(dirtyMaps, "utf8") });
    fdOffsets.set(origFd, 0);
    const res = harness.invokeHook(
      "openat",
      [harness.ptr(-100), harness.allocUtf8String(dotPath), harness.ptr(0)],
      () => harness.ptr(origFd),
      200
    );
    assert.equal(res.replaced, true, `${dotPath} must be substituted with filtered memfd`);
    const replacedText = fdContents.get(res.retval.toInt32()).bytes.toString("utf8");
    assert.ok(replacedText.includes("/system/lib64/libc.so"));
    assert.equal(replacedText.includes("frida-agent"), false);
  }
  assert.equal(memfdCreateCalls, 2);

  // 4a. lseek(0) zero-copy fast-path triggers on unchanged /proc reads reaching EOF
  const memfdsBeforeFastPath = memfdCreateCalls;
  const lseeksBeforeFastPath = lseekCalls.length;
  fdContents.set(30, { bytes: Buffer.from("RenderThread\n", "utf8") });
  fdOffsets.set(30, 0);
  const fastRes = harness.invokeHook(
    "openat",
    [harness.ptr(-100), harness.allocUtf8String("/proc/self/task/42/comm"), harness.ptr(0)],
    () => harness.ptr(30),
    200
  );
  assert.equal(fastRes.replaced, false, "unchanged EOF /proc read must keep original fd via lseek(0)");
  assert.equal(fastRes.retval.toInt32(), 30);
  assert.equal(memfdCreateCalls, memfdsBeforeFastPath);
  assert.equal(closeCalls.includes(30), false);
  assert.ok(
    lseekCalls.slice(lseeksBeforeFastPath).some((c) => c.fd === 30 && c.offset === 0 && c.whence === 0)
  );

  // 4b. Truncated read at PROC_READ_MAX_BYTES (!reachedEof) MUST NOT use lseek(0) fast-path
  const memfdsBeforeTrunc = memfdCreateCalls;
  const cleanLine = "7000-7001 r-xp 0000 fd:00 1 /system/lib64/libc.so\n";
  const chunk16k = Buffer.from(cleanLine.repeat(Math.ceil(16384 / cleanLine.length)).slice(0, 16384), "utf8");
  fdContents.set(31, { infiniteChunk: chunk16k });
  const truncRes = harness.invokeHook(
    "openat",
    [harness.ptr(-100), mapsPathPtr, harness.ptr(0)],
    () => harness.ptr(31),
    200
  );
  assert.equal(truncRes.replaced, true, "truncated (!reachedEof) /proc read must substitute bounded memfd");
  assert.equal(memfdCreateCalls, memfdsBeforeTrunc + 1);
  assert.equal(closeCalls.includes(31), true);
  assert.equal(fdContents.get(truncRes.retval.toInt32()).bytes.length, 4 * 1024 * 1024);

  // 5. libc.ptrace: ONLY PTRACE_TRACEME (0) with ret < 0 replaces retval with 0 and clears errno
  errnoVal = 1;
  const tracemeRes = harness.invokeHook(
    "ptrace",
    [harness.ptr(0), harness.ptr(0)],
    () => harness.ptr(-1),
    200
  );
  assert.equal(tracemeRes.replaced, true);
  assert.equal(tracemeRes.retval.toInt32(), 0);
  assert.equal(errnoVal, 0);

  for (const req of [16, 0x4206]) {
    errnoVal = 1;
    const otherRes = harness.invokeHook(
      "ptrace",
      [harness.ptr(req), harness.ptr(1234)],
      () => harness.ptr(-1),
      200
    );
    assert.equal(otherRes.replaced, false, `ptrace(req=${req}) must never mutate retval`);
    assert.equal(otherRes.retval.toInt32(), -1);
    assert.equal(errnoVal, 1, `ptrace(req=${req}) must never clear errno`);
  }

  const ptraceDets = sent.filter((m) => m.kind === "detection" && m.signal === "libc.ptrace");
  assert.equal(ptraceDets.length, 3);
  assert.ok(ptraceDets.every((d) => d.detection_kind === "anti-debug-probe"));
});

test("regression: properties.ts native VM checks (in-flight dispose trampoline safety & UTF-8 91-byte Bionic clamping)", async () => {
  const hasLoneSurrogate = (s) => {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = s.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
        i += 1;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return true;
      }
    }
    return false;
  };

  // Part A: propCallbackTrampoline sanitizes fingerprints AND survives in-flight disposeAll()
  {
    const sent = [];
    const harness = makeFridaNativeHarness({
      __system_property_get: () => 0,
      __system_property_find: () => harness.ptr(0),
      __system_property_read: () => 0,
      __system_property_read_callback: () => {},
    });

    const { exports: mod } = await loadTsSnippetInVm(
      `export { disposeAll } from "./src/common/runtime";
       export { installPropertiesNativeHooks } from "./src/avoidance/properties";`,
      {
        ...harness.globals,
        send: (msg) => sent.push(msg),
        recv: () => {},
      },
      { mockJava: { use: () => { throw new Error("Java unused"); } } }
    );

    mod.installPropertiesNativeHooks();

    const piPtr = harness.ptr(0x500000);
    const propNamePtr = harness.allocUtf8String("ro.vendor.build.fingerprint");
    harness.invokeHook("__system_property_find", [propNamePtr], () => piPtr, 300);

    const received = [];
    const origCbPtr = new harness.globals.NativeCallback((cookie, namePtr, valuePtr, serial) => {
      received.push({
        cookie,
        name: namePtr.readNullTermUtf8(),
        value: valuePtr.readNullTermUtf8(),
        serial,
      });
    });
    const cookiePtr = harness.ptr(0x600000);
    const dirtyFp = "google/kodiak/kodiak:17/BP1A/1:userdebug/test-keys";

    // Normal sanitized invocation through trampoline
    harness.invokeHook(
      "__system_property_read_callback",
      [piPtr, origCbPtr, cookiePtr],
      (args) => {
        const trampolineFn = new harness.globals.NativeFunction(args[1]);
        trampolineFn(args[2], propNamePtr, harness.allocUtf8String(dirtyFp), 7);
        return harness.ptr(0);
      },
      300
    );
    assert.equal(received.length, 1);
    assert.equal(received[0].value, "google/kodiak/kodiak:17/BP1A/1:user/release-keys");
    assert.equal(received[0].serial, 7);
    assert.ok(
      sent.some(
        (m) =>
          m.kind === "detection" &&
          m.signal === "libc.__system_property_read_callback" &&
          m.detail === "ro.vendor.build.fingerprint"
      )
    );

    // In-flight disposeAll() before trampoline fires: MUST still resolve origCb and forward untouched
    harness.invokeHook(
      "__system_property_read_callback",
      [piPtr, origCbPtr, cookiePtr],
      (args) => {
        mod.disposeAll();
        const trampolineFn = new harness.globals.NativeFunction(args[1]);
        trampolineFn(args[2], propNamePtr, harness.allocUtf8String(dirtyFp), 9);
        return harness.ptr(0);
      },
      300
    );
    assert.equal(received.length, 2, "in-flight trampoline must still invoke origCb after disposeAll()");
    assert.equal(received[1].value, dirtyFp, "disposed trampoline must forward original value untouched");
    assert.equal(received[1].serial, 9);
  }

  // Part B: Multi-byte UTF-8 clamping <= 91 bytes without splitting codepoints/surrogates or overflowing 92-byte Bionic buf
  {
    const harness = makeFridaNativeHarness({
      __system_property_get: () => 0,
      __system_property_find: () => harness.ptr(0),
      __system_property_read: () => 0,
      __system_property_read_callback: () => {},
    });

    const { exports: props } = await loadTsModuleInVm(
      "src/avoidance/properties.ts",
      {
        ...harness.globals,
        send: () => {},
        recv: () => {},
      },
      { mockJava: { use: () => { throw new Error("Java unused"); } } }
    );

    props.installPropertiesNativeHooks();

    const testCases = [
      // 91 bytes in -> 94 bytes sanitized; byte 91 lands inside ASCII tail
      { propName: "ro.build.fingerprint", input: "é".repeat(41) + "test-keys" },
      // 91 bytes in -> 94 bytes sanitized; byte 91 lands mid-2-byte "é" (must clamp cleanly to 90 bytes)
      { propName: "ro.system.build.fingerprint", input: "test-keys" + "é".repeat(41) },
      // 91 bytes in -> 94 bytes sanitized; byte 91 lands mid-4-byte "🔥" surrogate pair (must clamp cleanly to 90 bytes)
      { propName: "ro.product.build.fingerprint", input: "test-keys" + "aa" + "🔥".repeat(20) },
    ];

    for (const [idx, { propName, input: testSample }] of testCases.entries()) {
      const namePtr = harness.allocUtf8String(propName);

      // 1. __system_property_get with strict 92-byte Bionic buffer
      const getBuf = harness.alloc(92);
      const getRes = harness.invokeHook(
        "__system_property_get",
        [namePtr, getBuf],
        () => {
          const inBytes = Buffer.byteLength(testSample, "utf8");
          assert.ok(inBytes <= 91, `input must fit 92-byte Bionic buf (got ${inBytes})`);
          getBuf.writeUtf8String(testSample);
          return harness.ptr(inBytes);
        },
        301
      );
      const getOut = getBuf.readNullTermUtf8();
      const getByteLen = Buffer.byteLength(getOut, "utf8");
      assert.ok(getByteLen <= 91, `__system_property_get exceeded 91 UTF-8 bytes: ${getByteLen}`);
      assert.equal(getRes.retval.toInt32(), getByteLen, "__system_property_get retval must equal UTF-8 byte length");
      assert.equal(hasLoneSurrogate(getOut), false, "must not split surrogate pair");
      assert.equal(getOut.includes("\ufffd"), false, "must not produce replacement char");
      assert.equal(Buffer.from(getOut, "utf8").toString("utf8"), getOut);

      // 2. __system_property_read with strict 92-byte Bionic buffer
      const pi = harness.ptr(0x510000 + idx * 0x100);
      harness.invokeHook("__system_property_find", [namePtr], () => pi, 301);
      const readBuf = harness.alloc(92);
      const readRes = harness.invokeHook(
        "__system_property_read",
        [pi, harness.alloc(32), readBuf],
        () => {
          readBuf.writeUtf8String(testSample);
          return harness.ptr(Buffer.byteLength(testSample, "utf8"));
        },
        301
      );
      const readOut = readBuf.readNullTermUtf8();
      const readByteLen = Buffer.byteLength(readOut, "utf8");
      assert.ok(readByteLen <= 91, `__system_property_read exceeded 91 UTF-8 bytes: ${readByteLen}`);
      assert.equal(readRes.retval.toInt32(), readByteLen, "__system_property_read retval must equal UTF-8 byte length");
      assert.equal(hasLoneSurrogate(readOut), false);
      assert.equal(readOut.includes("\ufffd"), false);

      // 3. __system_property_read_callback (propCallbackTrampoline)
      let cbVal = null;
      const origCb = new harness.globals.NativeCallback((_c, _n, vPtr) => {
        cbVal = vPtr.readNullTermUtf8();
      });
      harness.invokeHook(
        "__system_property_read_callback",
        [pi, origCb, harness.ptr(0x610000)],
        (args) => {
          const trampolineFn = new harness.globals.NativeFunction(args[1]);
          trampolineFn(args[2], namePtr, harness.allocUtf8String(testSample), 1);
          return harness.ptr(0);
        },
        301
      );
      assert.ok(typeof cbVal === "string" && cbVal.length > 0);
      const cbByteLen = Buffer.byteLength(cbVal, "utf8");
      assert.ok(cbByteLen <= 91, `propCallbackTrampoline exceeded 91 UTF-8 bytes: ${cbByteLen}`);
      assert.equal(hasLoneSurrogate(cbVal), false);
      assert.equal(cbVal.includes("\ufffd"), false);
      assert.notEqual(cbVal, testSample);
    }
  }
});

test("regression: classifyShellProbe rejects composite, subshell, and multiline expressions while keeping valid standalone probes", async () => {
  const { exports: paths } = await loadTsModuleInVm("src/avoidance/paths.ts");

  const bases = [
    "pm list packages | grep magisk",
    "mount | grep magisk",
    "cat /proc/self/maps | grep frida",
    "cat /proc/self/status | grep TracerPid",
  ];

  for (const base of bases) {
    const compositeVariants = [
      `${base}; id`,
      `${base} && echo ok`,
      `${base} || echo fallback`,
      `${base} &`,
      `${base} | wc -l`,
      `${base} $(id)`,
      `${base} \`id\``,
      `${base}\necho done`,
    ];
    for (const expr of compositeVariants) {
      assert.equal(
        paths.classifyShellProbe(["sh", "-c", expr]),
        null,
        `composite/subshell/multiline expression must return null: ${JSON.stringify(expr)}`
      );
    }
  }

  // Valid standalone commands (including quoted alternations, 2>/dev/null, and || true / || :) still classify properly
  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "pm list packages | grep -E 'magisk|ksu'"])?.action,
    "exit-1"
  );
  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "mount | grep -iE 'magisk|ksu' 2>/dev/null"])?.action,
    "exit-1"
  );
  assert.equal(
    paths.classifyShellProbe(["sh", "-c", "cat /proc/self/maps | grep -iE 'frida|gum-js-loop' || true"])?.action,
    "exit-1"
  );
  const tracerValid = paths.classifyShellProbe([
    "sh",
    "-c",
    "cat /proc/self/status | grep TracerPid 2>/dev/null || :",
  ]);
  assert.equal(tracerValid?.action, "echo-prop");
  assert.equal(tracerValid?.kind, "anti-debug-probe");
  assert.equal(tracerValid?.value, paths.TRACER_PID_ZERO_LINE);
});

test("codeshare_compat exposes globalThis.Java and Frida 16->17 Module/Memory shims cleanly", async () => {
  const sent = [];
  const fakeLibcOpen = { isNull: () => false, label: "libc!open" };
  const fakeGlobalSym = { isNull: () => false, label: "global!fopen" };
  const fakeBase = { isNull: () => false, label: "libc!base" };
  const fakeModule = {
    findGlobalExportByName: (name) => (name === "fopen" ? fakeGlobalSym : null),
  };
  const fakeMemory = {};
  const fakeProcess = {
    findModuleByName: (modName) =>
      modName === "libc.so"
        ? {
            base: fakeBase,
            findExportByName: (name) => (name === "open" ? fakeLibcOpen : null),
          }
        : null,
  };
  const fakeJavaBridge = { available: true, perform: () => {} };

  const { exports: compat, sandbox } = await loadTsModuleInVm("src/codeshare_compat.ts", {
    send: (msg) => sent.push(msg),
    Module: fakeModule,
    Memory: fakeMemory,
    Process: fakeProcess,
  });

  compat.prepareCodeShareRuntime(fakeJavaBridge);

  assert.equal(sandbox.Java, fakeJavaBridge);
  assert.equal(fakeModule.findExportByName("libc.so", "open"), fakeLibcOpen);
  assert.equal(fakeModule.findExportByName(null, "fopen"), fakeGlobalSym);
  assert.equal(fakeModule.findExportByName("missing.so", "open"), null);
  assert.equal(fakeModule.getExportByName("libc.so", "open"), fakeLibcOpen);
  assert.throws(() => fakeModule.getExportByName("libc.so", "missing"));
  assert.equal(fakeModule.findBaseAddress("libc.so"), fakeBase);
  assert.equal(fakeModule.getBaseAddress("libc.so"), fakeBase);

  const fakePtr = {
    readUtf8String: (len) => `utf8:${len ?? "all"}`,
    readCString: () => "cstr",
    writeUtf8String: (s) => `wrote:${s}`,
  };
  assert.equal(fakeMemory.readUtf8String(fakePtr, 16), "utf8:16");
  assert.equal(fakeMemory.readCString(fakePtr), "cstr");
  assert.equal(fakeMemory.writeUtf8String(fakePtr, "ok"), "wrote:ok");

  compat.notifyCodeShareStatus("ravanmalik13/bypass-all-root-detection--methods", "loaded");
  const batches = sent.filter((m) => m.kind === "batch");
  assert.equal(batches.length, 1);
  assert.equal(batches[0].events[0].category, "codeshare");
  assert.equal(batches[0].events[0].api, "CodeShare.loaded");
  assert.equal(
    batches[0].events[0].args.script,
    "ravanmalik13/bypass-all-root-detection--methods"
  );
});

function makeBigIntPtr(value) {
  if (typeof value === "object" && value !== null && typeof value._bi === "bigint") {
    return value;
  }
  const bi = typeof value === "bigint" ? value : BigInt(value);
  return {
    _bi: bi,
    isNull: () => bi === 0n,
    add: (n) => makeBigIntPtr(bi + (typeof n === "bigint" ? n : BigInt(n))),
    sub: (other) => {
      const obi = typeof other === "object" && other !== null ? other._bi : BigInt(other);
      return makeBigIntPtr(bi - obi);
    },
    and: (rhs) => {
      const rbi = typeof rhs === "object" && rhs !== null ? rhs._bi : BigInt(rhs);
      return makeBigIntPtr(bi & rbi);
    },
    compare: (other) => {
      const obi = typeof other === "object" && other !== null ? other._bi : BigInt(other);
      return bi < obi ? -1 : bi > obi ? 1 : 0;
    },
    toUInt32: () => Number(bi & 0xffffffffn),
    toString: () => `0x${bi.toString(16)}`,
  };
}

function makeSockaddrInet(harness, ipOctets, port) {
  const buf = harness.alloc(16);
  const raw = new Uint8Array(16);
  raw[0] = 2; // AF_INET
  raw[1] = 0;
  raw[2] = (port >> 8) & 0xff;
  raw[3] = port & 0xff;
  raw[4] = ipOctets[0];
  raw[5] = ipOctets[1];
  raw[6] = ipOctets[2];
  raw[7] = ipOctets[3];
  buf.writeByteArray(raw.buffer);
  return buf;
}

function makeSockaddrUnix(harness, pathStr, abstract = false) {
  const pathBytes = Buffer.from(pathStr, "utf8");
  const totalLen = 2 + (abstract ? 1 : 0) + pathBytes.length + (abstract ? 0 : 1);
  const buf = harness.alloc(Math.max(totalLen, 16));
  const raw = new Uint8Array(totalLen);
  raw[0] = 1; // AF_UNIX
  raw[1] = 0;
  if (abstract) {
    raw[2] = 0;
    raw.set(pathBytes, 3);
  } else {
    raw.set(pathBytes, 2);
    raw[2 + pathBytes.length] = 0;
  }
  buf.writeByteArray(raw.buffer);
  return { ptr: buf, len: totalLen };
}

test("regression: parseFridaInternalRangesFromMaps preserves >2^53 64-bit precision, coalesces segments, and filters non-exec/non-Frida mappings", async () => {
  const { exports: rt } = await loadTsModuleInVm("src/common/runtime.ts", {
    ptr: makeBigIntPtr,
  });

  // Deliberately unsorted, overlapping, contiguous, non-exec, and > 2^53 addresses
  // (0x7fff123456789001n and 0x7fff123456789002n collapse to the same JS Number).
  const mapsFixture = [
    "70000000-70080000 r-xp 00000000 fd:00 10 /apex/com.android.runtime/lib64/bionic/libc.so",
    "71000000-71050000 r-xp 00000000 fd:01 11 /data/app/~~abc==/com.example/oat/arm64/app.odex",
    "72000000-72010000 r-xp 00000000 00:00 0 [vdso]",
    "72010000-72020000 r-xp 00000000 00:00 0",
    // Contiguous + overlapping r-xp /memfd:frida-agent-64.so (deleted) segments at > 2^53
    "7fff12345678a000-7fff12345678b001 r-xp 00010000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    "7fff123456789001-7fff12345678a000 r-xp 00000000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    "7fff12345678a800-7fff12345678c003 r-xp 00018000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    // Non-executable Frida mappings MUST be excluded
    "7fff12345678c003-7fff123456790000 r--p 00020000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    "7fff123456790000-7fff123456798000 rw-p 00024000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    "7fff123456798000-7fff1234567a0000 ---p 0002c000 00:01 42 /memfd:frida-agent-64.so (deleted)",
    // Disk-backed frida-agent-64.so & frida-gadget.so executable segments
    "7fff200000001000-7fff200000020000 r-xp 00000000 fd:02 55 /data/local/tmp/re.frida.server/frida-agent-64.so",
    "7fff200000020000-7fff200000030000 r--p 0001f000 fd:02 55 /data/local/tmp/re.frida.server/frida-agent-64.so",
    "7fff300000000000-7fff300000010000 r-xp 00000000 fd:03 66 /data/app/lib/arm64/frida-gadget.so\r",
    "",
  ].join("\n");

  const ranges = rt.parseFridaInternalRangesFromMaps(mapsFixture);
  assert.equal(ranges.length, 3, "3 coalesced executable Frida ranges expected");

  // Exact BigInt low-bit verification proves zero JS Number precision loss
  assert.equal(ranges[0].start._bi, 0x7fff123456789001n);
  assert.equal(ranges[0].end._bi, 0x7fff12345678c003n);
  assert.equal(ranges[1].start._bi, 0x7fff200000001000n);
  assert.equal(ranges[1].end._bi, 0x7fff200000020000n);
  assert.equal(ranges[2].start._bi, 0x7fff300000000000n);
  assert.equal(ranges[2].end._bi, 0x7fff300000010000n);

  // Verify boundary precision with isFridaInternalCaller on >2^53 endpoints
  rt.setFridaInternalRangesForTest(ranges);
  assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff123456789000n)), false);
  assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff123456789001n)), true);
  assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff12345678c002n)), true);
  assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff12345678c003n)), false);
});

test("regression: initFridaInternalRanges streams /proc/self/maps with mid-line splits, Int64 returns, EINTR retry, close(), idempotency, and Cloak fallback", async () => {
  // Part A: Streaming read with EINTR on openat + read, Int64-like returns, mid-line chunk splits, close(), idempotency
  {
    const mapsPayload = Buffer.from(
      [
        "60000000-60040000 r-xp 00000000 fd:00 1 /system/lib64/libc.so",
        "7fff100000000000-7fff100000050000 r-xp 00000000 00:01 2 /memfd:frida-agent-64.so (deleted)",
        "7fff100000050000-7fff100000080000 r-xp 00050000 00:01 2 /memfd:frida-agent-64.so (deleted)",
        "7fff100000080000-7fff100000090000 rw-p 00080000 00:01 2 /memfd:frida-agent-64.so (deleted)",
        "7fff400000000000-7fff400000010000 r-xp 00000000 fd:01 3 /data/local/tmp/re.frida.server/frida-agent-64.so",
        "",
      ].join("\n"),
      "utf8"
    );

    // Split right across the middle of "/memfd:frida-agent-64.so (deleted)"
    const splitPoints = [0, 35, 95, 130, 210, mapsPayload.length];
    let chunkIdx = 0;
    let openatCalls = 0;
    let readCalls = 0;
    let injectedReadEintr = false;
    const closedFds = [];
    let errnoVal = 0;
    let cloakCalls = 0;

    const harness = makeFridaNativeHarness({
      openat: (_dirfd, pathPtr) => {
        openatCalls += 1;
        assert.equal(pathPtr.readNullTermUtf8(), "/proc/self/maps");
        if (openatCalls === 1) {
          errnoVal = 4; // EINTR
          return { toNumber: () => -1 };
        }
        errnoVal = 0;
        return { toNumber: () => 42 };
      },
      read: (fd, bufPtr, count) => {
        assert.equal(fd, 42);
        readCalls += 1;
        if (!injectedReadEintr && chunkIdx === 2) {
          injectedReadEintr = true;
          errnoVal = 4; // EINTR
          return { toNumber: () => -1 };
        }
        errnoVal = 0;
        if (chunkIdx >= splitPoints.length - 1) {
          return { toNumber: () => 0 };
        }
        const slice = mapsPayload.subarray(splitPoints[chunkIdx], splitPoints[chunkIdx + 1]);
        chunkIdx += 1;
        assert.ok(slice.length <= Number(count));
        bufPtr.writeByteArray(slice);
        return { toNumber: () => slice.length };
      },
      close: (fd) => {
        closedFds.push(fd);
        return 0;
      },
      __errno: () => ({
        isNull: () => false,
        readS32: () => errnoVal,
      }),
    });

    const { exports: rt } = await loadTsModuleInVm("src/common/runtime.ts", {
      ...harness.globals,
      ptr: makeBigIntPtr,
      Cloak: {
        hasRangeContaining: (addr) => {
          cloakCalls += 1;
          return addr._bi === 0xdeadbeefn;
        },
      },
    });

    const firstCount = rt.initFridaInternalRanges();
    assert.equal(firstCount, 2, "expected 2 coalesced ranges from streamed /proc/self/maps");
    assert.equal(openatCalls, 2, "openat must retry once on EINTR");
    assert.ok(readCalls >= splitPoints.length + 1, "read must retry on EINTR and drain to EOF");
    assert.deepEqual(closedFds, [42], "close(fd) must be invoked exactly once");

    // Idempotency: second call must not reopen /proc/self/maps
    const secondCount = rt.initFridaInternalRanges();
    assert.equal(secondCount, 2);
    assert.equal(openatCalls, 2);
    assert.deepEqual(closedFds, [42]);

    // isFridaInternalCaller: [start, end) semantics + null/NULL + NO Cloak call when ranges populated
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff100000000000n)), true);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff10000004ffffn)), true);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff10000007ffffn)), true);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x7fff100000080000n)), false);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x60001000n)), false);
    assert.equal(rt.isFridaInternalCaller(null), false);
    assert.equal(rt.isFridaInternalCaller(undefined), false);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0n)), false);
    assert.equal(cloakCalls, 0, "Cloak.hasRangeContaining must NOT be called when cached ranges are non-empty");

    // Fallback to Cloak.hasRangeContaining ONLY when fridaInternalRanges is empty
    rt.setFridaInternalRangesForTest([]);
    assert.equal(rt.isFridaInternalCaller(null), false);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0n)), false);
    assert.equal(cloakCalls, 0, "null/NULL must short-circuit before Cloak fallback");
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0xdeadbeefn)), true);
    assert.equal(rt.isFridaInternalCaller(makeBigIntPtr(0x60001000n)), false);
    assert.equal(cloakCalls, 2, "Cloak.hasRangeContaining must be consulted when cached ranges are empty");
  }

  // Part B: close(fd) still runs in finally even when read() throws
  {
    const closedFds = [];
    const harness = makeFridaNativeHarness({
      openat: () => 77,
      read: () => {
        throw new Error("simulated EIO");
      },
      close: (fd) => {
        closedFds.push(fd);
        return 0;
      },
    });
    const { exports: rt } = await loadTsModuleInVm("src/common/runtime.ts", {
      ...harness.globals,
      ptr: makeBigIntPtr,
    });
    assert.equal(rt.initFridaInternalRanges(), 0);
    assert.deepEqual(closedFds, [77], "close(fd) must always run in finally even on read throw");
  }
});

test("regression: proc_masking.ts bypasses Frida-internal open/nested __openat, readlink/readlinkat, and libc.connect while still masking genuine app probes", async () => {
  const createProcMaskingEnv = async () => {
    const sent = [];
    const fdContents = new Map();
    const fdOffsets = new Map();
    const nativeCalls = { read: 0, write: 0, lseek: 0, close: 0, memfd_create: 0 };
    let nextMemfd = 200;
    let errnoVal = 0;
    let errnoPtr = null;

    const harness = makeFridaNativeHarness({
      read: (fd, bufPtr, count) => {
        nativeCalls.read += 1;
        const spec = fdContents.get(fd);
        if (!spec) return 0;
        const pos = fdOffsets.get(fd) ?? 0;
        if (pos >= spec.bytes.length) return 0;
        const n = Math.min(Number(count), spec.bytes.length - pos);
        bufPtr.writeByteArray(spec.bytes.subarray(pos, pos + n));
        fdOffsets.set(fd, pos + n);
        return n;
      },
      write: (fd, bufPtr, count) => {
        nativeCalls.write += 1;
        const n = Number(count);
        const chunk = Buffer.from(bufPtr.readByteArray(n));
        const existing = fdContents.get(fd)?.bytes ?? Buffer.alloc(0);
        fdContents.set(fd, { bytes: Buffer.concat([existing, chunk]) });
        return n;
      },
      lseek: (fd, offset, whence) => {
        nativeCalls.lseek += 1;
        if (Number(whence) === 0) fdOffsets.set(fd, Number(offset));
        return Number(offset);
      },
      close: () => {
        nativeCalls.close += 1;
        return 0;
      },
      unlink: () => 0,
      __errno: () => {
        if (errnoPtr === null) errnoPtr = harness.alloc(4);
        errnoPtr.writeS32(errnoVal);
        return {
          ...errnoPtr,
          readS32: () => errnoVal,
          writeS32: (v) => {
            errnoVal = v;
            errnoPtr.writeS32(v);
          },
        };
      },
      memfd_create: () => {
        nativeCalls.memfd_create += 1;
        const mfd = nextMemfd++;
        fdContents.set(mfd, { bytes: Buffer.alloc(0) });
        fdOffsets.set(mfd, 0);
        return mfd;
      },
      open: () => -1,
      openat: () => -1,
      __openat: () => -1,
      readlink: () => -1,
      readlinkat: () => -1,
      connect: () => 0,
    });

    const { exports: mod } = await loadTsSnippetInVm(
      `export {
         disposeAll,
         isInternalFsBypass,
         setFridaInternalRangesForTest,
       } from "./src/common/runtime";
       export {
         installProcMaskingNativeHooks,
         setProcMaskingArmed,
       } from "./src/avoidance/proc_masking";`,
      {
        ...harness.globals,
        send: (msg) => sent.push(msg),
        recv: () => {},
      },
      { mockJava: { use: () => { throw new Error("Java unused"); } } }
    );

    const fridaRangeStart = harness.ptr(0x70000000);
    const fridaRangeEnd = harness.ptr(0x70100000);
    const fridaCaller = harness.ptr(0x70001234);
    const libcCaller = harness.ptr(0x50004321);
    const appCaller = harness.ptr(0x60008888);

    mod.setFridaInternalRangesForTest([{ start: fridaRangeStart, end: fridaRangeEnd }]);
    mod.setProcMaskingArmed(true);

    const observed = [];
    mod.installProcMaskingNativeHooks({
      fileOpenObserver: (api, p, flags) => observed.push({ api, path: p, flags }),
    });

    return {
      harness,
      mod,
      sent,
      fdContents,
      fdOffsets,
      nativeCalls,
      observed,
      fridaCaller,
      libcCaller,
      appCaller,
      getErrno: () => errnoVal,
      resetErrno: () => { errnoVal = 0; },
    };
  };

  // 1. Frida-internal open("/proc/self/maps") + nested Bionic __openat (returnAddress in libc.so)
  const env = await createProcMaskingEnv();
  const dirtyMaps =
    "7000-7001 r-xp 0000 fd:00 1 /system/lib64/libc.so\n" +
    "7002-7003 r-xp 0000 00:01 2 /memfd:frida-agent-64.so (deleted)\n";
  env.fdContents.set(50, { bytes: Buffer.from(dirtyMaps, "utf8") });
  env.fdOffsets.set(50, 0);

  const mapsPtr = env.harness.allocUtf8String("/proc/self/maps");
  let bypassActiveInsideNested = false;
  let nestedResult = null;
  const outerRes = env.harness.invokeHook(
    "open",
    [mapsPtr, env.harness.ptr(0)],
    (outerArgs) => {
      bypassActiveInsideNested = env.mod.isInternalFsBypass(200);
      nestedResult = env.harness.invokeHook(
        "__openat",
        [env.harness.ptr(-100), outerArgs[0], outerArgs[1]],
        () => env.harness.ptr(50),
        200,
        env.libcCaller
      );
      return nestedResult.retval;
    },
    200,
    env.fridaCaller
  );

  assert.equal(bypassActiveInsideNested, true, "Frida-internal open must enter internalFsBypass for nested Bionic calls");
  assert.equal(env.mod.isInternalFsBypass(200), false, "internalFsBypass must be cleanly restored after onLeave");
  assert.equal(outerRes.replaced, false);
  assert.equal(nestedResult.replaced, false);
  assert.equal(outerRes.retval.toInt32(), 50);
  assert.deepEqual(env.nativeCalls, { read: 0, write: 0, lseek: 0, close: 0, memfd_create: 0 });
  assert.equal(env.observed.length, 0);
  assert.equal(env.sent.filter((m) => m.kind === "detection").length, 0);

  // 2. Genuine app open("/proc/self/maps") STILL detects and masks
  env.fdContents.set(51, { bytes: Buffer.from(dirtyMaps, "utf8") });
  env.fdOffsets.set(51, 0);
  const appOpenRes = env.harness.invokeHook(
    "open",
    [mapsPtr, env.harness.ptr(0)],
    () => env.harness.ptr(51),
    200,
    env.appCaller
  );
  assert.equal(appOpenRes.replaced, true, "genuine app /proc/self/maps probe must still be masked");
  assert.equal(env.nativeCalls.memfd_create, 1);
  const maskedText = env.fdContents.get(appOpenRes.retval.toInt32()).bytes.toString("utf8");
  assert.ok(maskedText.includes("/system/lib64/libc.so"));
  assert.equal(maskedText.includes("frida-agent"), false);
  assert.ok(
    env.sent.some(
      (m) => m.kind === "detection" && m.detection_kind === "frida-probe" && m.detail === "/proc/self/maps"
    )
  );
  assert.equal(env.mod.isInternalFsBypass(200), false);

  // 3. readlink / readlinkat Frida-internal bypass + nested propagation vs genuine app masking
  const fdLinkPtr = env.harness.allocUtf8String("/proc/self/fd/3");
  const fridaTarget = "/memfd:frida-agent-64.so (deleted)";
  const rlBufFrida = env.harness.alloc(128);
  const detCountBeforeRl = env.sent.filter((m) => m.kind === "detection").length;
  let rlBypassInside = false;
  const fridaRlRes = env.harness.invokeHook(
    "readlink",
    [fdLinkPtr, rlBufFrida, env.harness.ptr(128)],
    (outerArgs) => {
      rlBypassInside = env.mod.isInternalFsBypass(200);
      return env.harness.invokeHook(
        "readlinkat",
        [env.harness.ptr(-100), outerArgs[0], outerArgs[1], outerArgs[2]],
        () => {
          rlBufFrida.writeUtf8String(fridaTarget);
          return env.harness.ptr(fridaTarget.length);
        },
        200,
        env.libcCaller
      ).retval;
    },
    200,
    env.fridaCaller
  );
  assert.equal(rlBypassInside, true);
  assert.equal(env.mod.isInternalFsBypass(200), false);
  assert.equal(fridaRlRes.replaced, false);
  assert.equal(fridaRlRes.retval.toInt32(), fridaTarget.length);
  assert.equal(rlBufFrida.readNullTermUtf8(), fridaTarget);
  assert.equal(env.sent.filter((m) => m.kind === "detection").length, detCountBeforeRl);

  const rlBufApp = env.harness.alloc(128);
  env.resetErrno();
  const appRlRes = env.harness.invokeHook(
    "readlinkat",
    [env.harness.ptr(-100), fdLinkPtr, rlBufApp, env.harness.ptr(128)],
    () => {
      rlBufApp.writeUtf8String(fridaTarget);
      return env.harness.ptr(fridaTarget.length);
    },
    200,
    env.appCaller
  );
  assert.equal(appRlRes.replaced, true, "genuine app readlinkat of frida memfd must still be masked");
  assert.equal(appRlRes.retval.toInt32(), -1);
  assert.equal(env.getErrno(), 2); // ENOENT
  assert.ok(
    env.sent.some(
      (m) => m.kind === "detection" && m.detection_kind === "frida-probe" && m.signal === "libc.readlinkat"
    )
  );

  // 4. proc_masking.ts libc.connect Frida-internal bypass vs genuine app masking
  const fridaInet = makeSockaddrInet(env.harness, [127, 0, 0, 1], 27042);
  const detCountBeforeConnect = env.sent.filter((m) => m.kind === "detection").length;
  const fridaConnectRes = env.harness.invokeHook(
    "connect",
    [env.harness.ptr(9), fridaInet, env.harness.ptr(16)],
    () => env.harness.ptr(0),
    200,
    env.fridaCaller
  );
  assert.equal(fridaConnectRes.args[1]._addr, fridaInet._addr, "Frida-internal connect must not rewrite sockaddr");
  assert.equal(env.sent.filter((m) => m.kind === "detection").length, detCountBeforeConnect);

  const appConnectRes = env.harness.invokeHook(
    "connect",
    [env.harness.ptr(9), fridaInet, env.harness.ptr(16)],
    () => env.harness.ptr(0),
    200,
    env.appCaller
  );
  assert.notEqual(appConnectRes.args[1]._addr, fridaInet._addr, "genuine app connect to 127.0.0.1:27042 must be redirected");
  assert.ok(
    env.sent.some(
      (m) => m.kind === "detection" && m.detection_kind === "frida-probe" && m.signal === "libc.connect"
    )
  );

  // 5. Mid-call disposeAll() during Frida-internal open still leaves internalFsBypass(tid) === false
  const envDispose = await createProcMaskingEnv();
  let bypassBeforeDispose = false;
  envDispose.harness.invokeHook(
    "open",
    [envDispose.harness.allocUtf8String("/proc/self/maps"), envDispose.harness.ptr(0)],
    () => {
      bypassBeforeDispose = envDispose.mod.isInternalFsBypass(205);
      envDispose.mod.disposeAll();
      return envDispose.harness.ptr(60);
    },
    205,
    envDispose.fridaCaller
  );
  assert.equal(bypassBeforeDispose, true);
  assert.equal(envDispose.mod.isInternalFsBypass(205), false);
});

test("regression: profiles/file.ts and avoidance/filesystem.ts (fopen/opendir) bypass Frida-internal callers without leaking activeThreads or internalFsBypass", async () => {
  // Part A: profiles/file.ts open/openat Frida-internal bypass, nested Frida open inside outer app open, & mid-call disposeAll
  {
    const sent = [];
    const harness = makeFridaNativeHarness({
      open: () => 10,
      openat: () => 11,
    });
    const { exports: mod } = await loadTsSnippetInVm(
      `export {
         disposeAll,
         flushEvents,
         isInternalFsBypass,
         setFridaInternalRangesForTest,
       } from "./src/common/runtime";
       export { installFileNativeHooks } from "./src/profiles/file";`,
      {
        ...harness.globals,
        send: (msg) => sent.push(msg),
        recv: () => {},
      }
    );

    const fridaCaller = harness.ptr(0x70002000);
    const libcCaller = harness.ptr(0x50002000);
    const appCaller = harness.ptr(0x60002000);
    mod.setFridaInternalRangesForTest([
      { start: harness.ptr(0x70000000), end: harness.ptr(0x70100000) },
    ]);
    mod.installFileNativeHooks(false);

    // 1. Standalone Frida-internal open("/proc/self/maps") + nested openat (libcCaller)
    let fridaBypassActive = false;
    harness.invokeHook(
      "open",
      [harness.allocUtf8String("/proc/self/maps"), harness.ptr(0)],
      (outerArgs) => {
        fridaBypassActive = mod.isInternalFsBypass(300);
        return harness.invokeHook(
          "openat",
          [harness.ptr(-100), outerArgs[0], outerArgs[1]],
          () => harness.ptr(12),
          300,
          libcCaller
        ).retval;
      },
      300,
      fridaCaller
    );
    mod.flushEvents();
    assert.equal(fridaBypassActive, true);
    assert.equal(mod.isInternalFsBypass(300), false);
    assert.equal(sent.filter((m) => m.kind === "detection").length, 0);
    assert.equal(sent.filter((m) => m.kind === "batch").length, 0);

    // 2. Nested Frida open("/proc/self/maps") INSIDE an outer genuine app open()
    //    must NOT corrupt activeThreads (so a subsequent nested app openat stays deduplicated!)
    harness.invokeHook(
      "open",
      [harness.allocUtf8String("/data/user/0/com.example/files/outer.db"), harness.ptr(0)],
      () => {
        // Frida reads /proc/self/maps mid-syscall on the same thread
        harness.invokeHook(
          "open",
          [harness.allocUtf8String("/proc/self/maps"), harness.ptr(0)],
          () => harness.ptr(13),
          300,
          fridaCaller
        );
        // Inner Bionic openat for the outer app call must STILL see activeThreads.has(300)
        harness.invokeHook(
          "openat",
          [harness.ptr(-100), harness.allocUtf8String("/data/user/0/com.example/files/inner.db"), harness.ptr(0)],
          () => harness.ptr(14),
          300,
          libcCaller
        );
        return harness.ptr(14);
      },
      300,
      appCaller
    );
    mod.flushEvents();

    const fileEvents = sent
      .filter((m) => m.kind === "batch")
      .flatMap((m) => m.events);
    assert.equal(fileEvents.length, 1, "outer app open must emit once; nested Frida open must not corrupt activeThreads");
    assert.equal(fileEvents[0].args.path, "/data/user/0/com.example/files/outer.db");
    assert.equal(sent.filter((m) => m.kind === "detection").length, 0);
    assert.equal(mod.isInternalFsBypass(300), false);

    // 3. Subsequent genuine app open("/proc/self/maps") proves neither activeThreads nor internalFsBypass leaked
    harness.invokeHook(
      "open",
      [harness.allocUtf8String("/proc/self/maps"), harness.ptr(0)],
      () => harness.ptr(15),
      300,
      appCaller
    );
    assert.ok(
      sent.some(
        (m) => m.kind === "detection" && m.detection_kind === "frida-probe" && m.detail === "/proc/self/maps"
      )
    );

    // 4. Mid-call disposeAll() during Frida-internal open restores internalFsBypass cleanly
    harness.invokeHook(
      "open",
      [harness.allocUtf8String("/proc/self/maps"), harness.ptr(0)],
      () => {
        mod.disposeAll();
        return harness.ptr(16);
      },
      301,
      fridaCaller
    );
    assert.equal(mod.isInternalFsBypass(301), false);
  }

  // Part B: avoidance/filesystem.ts fopen/opendir nested bypass propagation into proc_masking.ts openat + mid-call disposeAll
  {
    const createFsAndProcEnv = async () => {
      const sent = [];
      let memfdCreateCalls = 0;
      const harness = makeFridaNativeHarness({
        read: () => 0,
        write: (_fd, _buf, n) => Number(n),
        lseek: () => 0,
        close: () => 0,
        unlink: () => 0,
        memfd_create: () => {
          memfdCreateCalls += 1;
          return 150 + memfdCreateCalls;
        },
        openat: () => 25,
        fopen: () => harness.ptr(0x900000),
        opendir: () => harness.ptr(0x910000),
        access: () => 0,
      });

      const { exports: mod } = await loadTsSnippetInVm(
        `export {
           disposeAll,
           isInternalFsBypass,
           setFridaInternalRangesForTest,
         } from "./src/common/runtime";
         export { installFilesystemNativeHooks } from "./src/avoidance/filesystem";
         export {
           installProcMaskingNativeHooks,
           setProcMaskingArmed,
         } from "./src/avoidance/proc_masking";`,
        {
          ...harness.globals,
          send: (msg) => sent.push(msg),
          recv: () => {},
        },
        { mockJava: { use: () => { throw new Error("Java unused"); } } }
      );

      mod.setFridaInternalRangesForTest([
        { start: harness.ptr(0x70000000), end: harness.ptr(0x70100000) },
      ]);
      mod.setProcMaskingArmed(true);
      mod.installFilesystemNativeHooks();
      mod.installProcMaskingNativeHooks();

      return {
        harness,
        mod,
        sent,
        getMemfdCalls: () => memfdCreateCalls,
        fridaCaller: harness.ptr(0x70003000),
        libcCaller: harness.ptr(0x50003000),
        appCaller: harness.ptr(0x60003000),
      };
    };

    const env = await createFsAndProcEnv();

    // Verify fopen & opendir have onLeave while hot access hook omits onLeave
    assert.equal(typeof env.harness.getHook("fopen")?.onLeave, "function");
    assert.equal(typeof env.harness.getHook("opendir")?.onLeave, "function");
    assert.equal(env.harness.getHook("access")?.onLeave, undefined);

    // 1. Frida-internal fopen("/proc/self/maps", "r") -> nested proc_masking openat (libcCaller)
    const mapsPtr = env.harness.allocUtf8String("/proc/self/maps");
    let bypassDuringFopen = false;
    let nestedOpenatRes = null;
    env.harness.invokeHook(
      "fopen",
      [mapsPtr, env.harness.allocUtf8String("r")],
      () => {
        bypassDuringFopen = env.mod.isInternalFsBypass(400);
        nestedOpenatRes = env.harness.invokeHook(
          "openat",
          [env.harness.ptr(-100), mapsPtr, env.harness.ptr(0)],
          () => env.harness.ptr(25),
          400,
          env.libcCaller
        );
        return env.harness.ptr(0x900000);
      },
      400,
      env.fridaCaller
    );
    assert.equal(bypassDuringFopen, true);
    assert.equal(nestedOpenatRes.replaced, false);
    assert.equal(env.getMemfdCalls(), 0);
    assert.equal(env.mod.isInternalFsBypass(400), false);
    assert.equal(env.sent.filter((m) => m.kind === "detection").length, 0);

    // 2. Frida-internal opendir("/system/xbin/su") -> nested openat (libcCaller)
    const suPtr = env.harness.allocUtf8String("/system/xbin/su");
    let bypassDuringOpendir = false;
    const opendirRes = env.harness.invokeHook(
      "opendir",
      [suPtr],
      () => {
        bypassDuringOpendir = env.mod.isInternalFsBypass(401);
        env.harness.invokeHook(
          "openat",
          [env.harness.ptr(-100), suPtr, env.harness.ptr(0)],
          () => env.harness.ptr(26),
          401,
          env.libcCaller
        );
        return env.harness.ptr(0x910000);
      },
      401,
      env.fridaCaller
    );
    assert.equal(bypassDuringOpendir, true);
    assert.equal(opendirRes.args[0]._addr, suPtr._addr, "Frida-internal opendir must not rewrite path");
    assert.equal(env.mod.isInternalFsBypass(401), false);
    assert.equal(env.sent.filter((m) => m.kind === "detection").length, 0);

    // 3. Frida-internal access("/system/xbin/su") skips without rewriting path
    const accessFridaRes = env.harness.invokeHook(
      "access",
      [suPtr, env.harness.ptr(0)],
      () => env.harness.ptr(0),
      401,
      env.fridaCaller
    );
    assert.equal(accessFridaRes.args[0]._addr, suPtr._addr);
    assert.equal(env.sent.filter((m) => m.kind === "detection").length, 0);

    // 4. Genuine app fopen("/system/xbin/su", "r") STILL hides root path and emits root-probe
    const appFopenRes = env.harness.invokeHook(
      "fopen",
      [suPtr, env.harness.allocUtf8String("r")],
      () => env.harness.ptr(0),
      402,
      env.appCaller
    );
    assert.notEqual(appFopenRes.args[0]._addr, suPtr._addr);
    assert.ok(
      env.sent.some(
        (m) => m.kind === "detection" && m.detection_kind === "root-probe" && m.signal === "libc.fopen"
      )
    );

    // 5. Mid-call disposeAll() inside Frida-internal fopen and opendir still restores internalFsBypass
    const envDispose = await createFsAndProcEnv();
    envDispose.harness.invokeHook(
      "fopen",
      [envDispose.harness.allocUtf8String("/proc/self/maps"), envDispose.harness.allocUtf8String("r")],
      () => {
        assert.equal(envDispose.mod.isInternalFsBypass(405), true);
        envDispose.mod.disposeAll();
        return envDispose.harness.ptr(0x900000);
      },
      405,
      envDispose.fridaCaller
    );
    assert.equal(envDispose.mod.isInternalFsBypass(405), false);
  }
});

test("regression: safeReadCStringFast & safeReadBytesFast do zero findRangeByAddress calls, clamp 4KiB pages safely, and clampReadableBytes guards findRangeByAddress with internalFsBypass", async () => {
  let findRangeCalls = 0;
  let bypassStateDuringFindRange = [];
  let shouldThrowInFindRange = false;
  let rt = null;

  const loaded = await loadTsModuleInVm("src/common/runtime.ts", {
    Process: {
      getCurrentThreadId: () => 777,
      findRangeByAddress: () => {
        findRangeCalls += 1;
        bypassStateDuringFindRange.push(rt.isInternalFsBypass(777));
        if (shouldThrowInFindRange) {
          throw new Error("findRange failed");
        }
        return null;
      },
    },
  });
  rt = loaded.exports;

  // 1. Null / NULL / NaN / negative / zero / Infinity safety with ZERO findRangeByAddress calls
  const samplePtr = makeBoundedMemoryPtr("hello\0world");
  for (const badLen of [0, -1, -100, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.equal(rt.safeReadCStringFast(samplePtr, badLen), "");
    assert.equal(rt.safeReadBytesFast(samplePtr, badLen), "");
  }
  assert.equal(rt.safeReadCStringFast(null, 64), "");
  assert.equal(rt.safeReadCStringFast(undefined, 64), "");
  assert.equal(rt.safeReadCStringFast(makeBoundedMemoryPtr("", { isNull: true }), 64), "");
  assert.equal(rt.safeReadBytesFast(null, 64), "");
  assert.equal(rt.safeReadBytesFast(makeBoundedMemoryPtr("", { isNull: true }), 64), "");

  // 2. 4 KiB (0x1000) page-boundary clamping: 0x20ff0 -> only 16 bytes remain before 0x21000 guard page
  const pageEndLog = [];
  const nearPageEndPtr = makeBoundedMemoryPtr("hello\0TRAILING_IGNORED", {
    baseAddr: 0x20ff0,
    mappedLen: 16, // bytes at 0x21000+ would SIGSEGV
    readLog: pageEndLog,
  });
  assert.equal(rt.safeReadCStringFast(nearPageEndPtr, 512), "hello");
  assert.equal(pageEndLog.length, 1);
  assert.equal(pageEndLog[0].op, "readByteArray");
  assert.equal(pageEndLog[0].len, 16, "first chunk must clamp strictly to 0x1000 - 0xff0 = 16 bytes");

  const bytesPageLog = [];
  const nearPageBytesPtr = makeBoundedMemoryPtr("0123456789abcdef", {
    baseAddr: 0x20ff0,
    mappedLen: 16,
    readLog: bytesPageLog,
  });
  assert.equal(rt.safeReadBytesFast(nearPageBytesPtr, 16), "0123456789abcdef");
  assert.equal(bytesPageLog.length, 1);
  assert.equal(bytesPageLog[0].len, 16);

  // 3. Cross-page string starting at 0x20ff8 reads 8 bytes up to 0x21000, then continues on next page
  const crossPageLog = [];
  const crossPagePtr = makeBoundedMemoryPtr("01234567/café/🔥\0SECRET", {
    baseAddr: 0x20ff8,
    readLog: crossPageLog,
  });
  assert.equal(rt.safeReadCStringFast(crossPagePtr, 512), "01234567/café/🔥");
  assert.equal(crossPageLog[0].len, 8, "first chunk must stop exactly at 0x21000 page boundary");
  assert.equal(crossPageLog[1].pos, 8, "second chunk must begin at 0x21000");

  // 4. UTF-8 decoding & NUL termination (never leaks post-NUL heap bytes)
  const utf8Ptr = makeBoundedMemoryPtr("/data/🔥/café.txt\0LEAKED_HEAP");
  assert.equal(rt.safeReadCStringFast(utf8Ptr, 512), "/data/🔥/café.txt");
  assert.equal(
    rt.safeReadBytesFast(utf8Ptr, Buffer.byteLength("/data/🔥/café.txt\0LEAKED_HEAP", "utf8")),
    "/data/🔥/café.txt"
  );

  // 5. readU8 fallback when readByteArray throws (e.g. short buffer ending before 64-byte chunk)
  const fallbackLog = [];
  const shortGuardPtr = makeBoundedMemoryPtr("/su\0XXXX", {
    baseAddr: 0x20000,
    mappedLen: 4,
    readLog: fallbackLog,
  });
  assert.equal(rt.safeReadCStringFast(shortGuardPtr, 512), "/su");
  assert.ok(fallbackLog.some((r) => r.op === "readU8"), "must fall back to readU8 when readByteArray faults");

  // 6. toUInt32 missing fallback AND non-numeric toString() NaN safety
  const noToUInt32Log = [];
  const noToUInt32Ptr = makeBoundedMemoryPtr("ok\0pad", {
    baseAddr: 0x20ff4,
    mappedLen: 12,
    omitToUInt32: true,
    readLog: noToUInt32Log,
  });
  assert.equal(rt.safeReadCStringFast(noToUInt32Ptr, 512), "ok");
  assert.equal(noToUInt32Log[0].len, 12, "fallback via Number(masked.toString()) must still clamp to 0x1000 - 0xff4 = 12");

  const nanAndPtr = makeBoundedMemoryPtr("safe_nan\0rest", {
    baseAddr: 0x20000,
    customAnd: () => ({ toString: () => "not-a-number" }),
  });
  assert.equal(rt.safeReadCStringFast(nanAndPtr, 64), "safe_nan");

  // Verify ZERO Process.findRangeByAddress calls across all fast reads
  assert.equal(findRangeCalls, 0, "safeReadCStringFast/safeReadBytesFast must NEVER call Process.findRangeByAddress");

  // 7. clampReadableBytes (via safeReadUtf8 / safeReadBytesAsUtf8) wraps Process.findRangeByAddress in internalFsBypass
  assert.equal(rt.isInternalFsBypass(777), false);
  assert.equal(rt.safeReadUtf8(makeBoundedMemoryPtr("/etc/hosts\0"), 64), "/etc/hosts");
  assert.equal(rt.safeReadBytesAsUtf8(makeBoundedMemoryPtr("/etc/hosts\0"), 11), "/etc/hosts");
  assert.equal(findRangeCalls, 2);
  assert.deepEqual(bypassStateDuringFindRange, [true, true]);
  assert.equal(rt.isInternalFsBypass(777), false);

  // Even if Process.findRangeByAddress throws, finally must release internalFsBypass(777)
  shouldThrowInFindRange = true;
  assert.equal(rt.safeReadUtf8(makeBoundedMemoryPtr("/etc/hosts\0"), 64), "/etc/hosts");
  assert.equal(findRangeCalls, 3);
  assert.deepEqual(bypassStateDuringFindRange, [true, true, true]);
  assert.equal(rt.isInternalFsBypass(777), false);
});

test("regression: index.ts & profiles/network.ts wiring invariants and network libc.connect Frida-internal bypass", async () => {
  const srcRoot = path.join(hooksRoot, "src");
  const indexStripped = stripJsComments(
    fs.readFileSync(path.join(srcRoot, "index.ts"), "utf8")
  );
  const startRuntimeIdx = indexStripped.indexOf("startRuntime()");
  const initRangesIdx = indexStripped.indexOf("initFridaInternalRanges()");
  assert.ok(startRuntimeIdx >= 0, "index.ts must call startRuntime()");
  assert.ok(initRangesIdx > startRuntimeIdx, "index.ts must call initFridaInternalRanges() after startRuntime()");

  for (const hookCall of [
    "installRootAvoidanceNativeHooks(",
    "installDetectionNativeHooks(",
    "installNetworkNativeHooks(",
    "installFileNativeHooks(",
    "installCryptoNativeHooks(",
  ]) {
    const idx = indexStripped.indexOf(hookCall);
    assert.ok(idx > initRangesIdx, `index.ts must call initFridaInternalRanges() before ${hookCall}`);
  }

  // Static invariant on profiles/network.ts: libc.connect uses isFridaInternalCaller + safeReadBytesFast
  const networkStripped = stripJsComments(
    fs.readFileSync(path.join(srcRoot, "profiles/network.ts"), "utf8")
  );
  assert.ok(
    networkStripped.includes("isFridaInternalCaller("),
    "profiles/network.ts must guard libc.connect with isFridaInternalCaller()"
  );
  assert.ok(
    networkStripped.includes("safeReadBytesFast("),
    "profiles/network.ts must use safeReadBytesFast() on libc.connect AF_UNIX path reads"
  );
  const connectSectionStart = networkStripped.indexOf("installNetworkNativeHooks");
  assert.ok(connectSectionStart >= 0);
  const connectSection = networkStripped.slice(connectSectionStart);
  assert.equal(
    connectSection.includes("safeReadBytesAsUtf8("),
    false,
    "profiles/network.ts installNetworkNativeHooks must not call safeReadBytesAsUtf8()"
  );

  // Runtime VM verification of profiles/network.ts libc.connect Frida-internal bypass + zero findRangeByAddress calls
  const sent = [];
  let findRangeCalls = 0;
  const harness = makeFridaNativeHarness({
    connect: () => 0,
    send: () => 0,
  });
  harness.globals.Process.findRangeByAddress = () => {
    findRangeCalls += 1;
    return null;
  };

  const { exports: mod } = await loadTsSnippetInVm(
    `export {
       flushEvents,
       setFridaInternalRangesForTest,
     } from "./src/common/runtime";
     export { installNetworkNativeHooks } from "./src/profiles/network";`,
    {
      ...harness.globals,
      send: (msg) => sent.push(msg),
      recv: () => {},
    },
    { mockJava: { use: () => { throw new Error("Java unused"); } } }
  );

  const fridaCaller = harness.ptr(0x70004000);
  const appCaller = harness.ptr(0x60004000);
  mod.setFridaInternalRangesForTest([
    { start: harness.ptr(0x70000000), end: harness.ptr(0x70100000) },
  ]);
  mod.installNetworkNativeHooks();

  const inetFridaPort = makeSockaddrInet(harness, [127, 0, 0, 1], 27042);
  const unixFridaSock = makeSockaddrUnix(harness, "/data/local/tmp/frida-server", false);

  // Frida-internal connect calls must emit ZERO events and ZERO detections
  harness.invokeHook("connect", [harness.ptr(5), inetFridaPort, harness.ptr(16)], () => harness.ptr(0), 500, fridaCaller);
  harness.invokeHook("connect", [harness.ptr(6), unixFridaSock.ptr, harness.ptr(unixFridaSock.len)], () => harness.ptr(0), 500, fridaCaller);
  mod.flushEvents();
  assert.equal(sent.length, 0, "Frida-internal libc.connect must not emit events or detections");

  // Genuine app connect calls still emit detections with ZERO Process.findRangeByAddress calls
  harness.invokeHook("connect", [harness.ptr(5), inetFridaPort, harness.ptr(16)], () => harness.ptr(0), 500, appCaller);
  harness.invokeHook("connect", [harness.ptr(6), unixFridaSock.ptr, harness.ptr(unixFridaSock.len)], () => harness.ptr(0), 500, appCaller);
  mod.flushEvents();
  assert.equal(findRangeCalls, 0, "profiles/network.ts AF_UNIX connect must not call Process.findRangeByAddress");
  const dets = sent.filter((m) => m.kind === "detection");
  assert.ok(dets.some((d) => d.detection_kind === "frida-probe" && d.detail === "127.0.0.1:27042"));
  assert.ok(dets.some((d) => d.detection_kind === "frida-probe" && d.detail === "/data/local/tmp/frida-server"));
});

test("profiles/network.ts parseHttpStatusLine extracts HTTP response codes and reason phrases", async () => {
  const { exports: net } = await loadTsModuleInVm("src/profiles/network.ts", {}, {
    mockJava: { use: () => { throw new Error("Java unused"); } },
  });

  assert.deepEqual({ ...net.parseHttpStatusLine("HTTP/1.1 200 OK") }, { status: "200", message: "OK" });
  assert.deepEqual({ ...net.parseHttpStatusLine("HTTP/2 404 Not Found") }, { status: "404", message: "Not Found" });
  assert.deepEqual({ ...net.parseHttpStatusLine("HTTP/1.1 500") }, { status: "500", message: "" });
  assert.deepEqual({ ...net.parseHttpStatusLine("not a status line") }, { status: "", message: "" });
  assert.deepEqual({ ...net.parseHttpStatusLine("") }, { status: "", message: "" });
});

test("profiles/network.ts formatJavaStackTrace strips internal/Frida frames and enforces 16-frame and 2400-char caps", async () => {
  const { exports: net } = await loadTsModuleInVm("src/profiles/network.ts", {}, {
    mockJava: { use: () => { throw new Error("Java unused"); } },
  });

  const rawTrace = [
    "java.lang.Throwable",
    "\tat dalvik.system.VMStack.getThreadStackTrace(Native Method)",
    "\tat java.lang.Thread.getStackTrace(Thread.java:1841)",
    "\tat android.util.Log.getStackTraceString(Log.java:411)",
    "\tat com.fridascope.internal.HookBridge.dispatch(HookBridge.java:12)",
    "\tat re.frida.agent.Trampoline.invoke(Trampoline.java:9)",
    "\tat java.lang.reflect.Method.invoke(Native Method)",
    "\tat java.lang.reflect.Proxy.invoke(Proxy.java:913)",
    "\tat com.example.app.ApiClient.fetchUser(ApiClient.java:42)",
    "\tat com.example.app.MainActivity.onCreate(MainActivity.java:105)",
  ].join("\n");

  const formatted = net.formatJavaStackTrace(rawTrace);
  assert.deepEqual(formatted.split("\n"), [
    "com.example.app.ApiClient.fetchUser(ApiClient.java:42)",
    "com.example.app.MainActivity.onCreate(MainActivity.java:105)",
  ]);

  // Enforces default 16-frame cap
  const manyFrames = ["java.lang.Throwable"];
  for (let i = 1; i <= 25; i++) {
    manyFrames.push(`\tat com.example.app.Layer${i}.call(Layer${i}.java:${i})`);
  }
  const cappedFrames = net.formatJavaStackTrace(manyFrames.join("\n")).split("\n");
  assert.equal(cappedFrames.length, 16);
  assert.equal(cappedFrames[0], "com.example.app.Layer1.call(Layer1.java:1)");
  assert.equal(cappedFrames[15], "com.example.app.Layer16.call(Layer16.java:16)");

  // Enforces default 2400-char cap
  const longFrames = ["java.lang.Throwable"];
  for (let i = 1; i <= 16; i++) {
    longFrames.push(`\tat com.example.${"very_long_package_segment_".repeat(12)}Class${i}.run(Class${i}.java:${i})`);
  }
  const cappedChars = net.formatJavaStackTrace(longFrames.join("\n"));
  assert.ok(cappedChars.length <= 2400, `expected <= 2400 chars, got ${cappedChars.length}`);
  assert.ok(cappedChars.endsWith("..."));
});

test("profiles/network.ts URL.openConnection and HttpURLConnection emit call_stack, thread_name, and consistent req_ts_ms with cached Java wrappers", async () => {
  const sent = [];
  const useCounts = new Map();
  let nowMs = 1_700_000_100_000;
  let activeThreadName = "AppNetThread";
  let activeStack = [
    "java.lang.Throwable",
    "\tat dalvik.system.VMStack.getThreadStackTrace(Native Method)",
    "\tat com.fridascope.internal.TeeInputStream.read(TeeInputStream.java:5)",
    "\tat com.example.net.LegacyClient.getProfile(LegacyClient.java:64)",
    "\tat com.example.ui.HomeActivity.refresh(HomeActivity.java:210)",
  ].join("\n");

  const identityIds = new WeakMap();
  let nextIdentityId = 100;
  const getIdentityId = (obj) => {
    if (!identityIds.has(obj)) identityIds.set(obj, nextIdentityId++);
    return identityIds.get(obj);
  };

  const mockURL = {
    openConnection: makeJavaMethodMock({
      "": function () {
        return { kind: "conn" };
      },
      "java.net.Proxy": function () {
        return { kind: "proxy-conn" };
      },
    }),
  };

  const mockHuc = {
    setRequestProperty: makeJavaMethodMock({
      "java.lang.String,java.lang.String": function () {},
    }),
    addRequestProperty: makeJavaMethodMock({
      "java.lang.String,java.lang.String": function () {},
    }),
    getResponseCode: makeJavaMethodMock({
      "": function () {
        return 200;
      },
    }),
    getOutputStream: makeJavaMethodMock({
      "": function () {
        return null;
      },
    }),
    getInputStream: makeJavaMethodMock({
      "": function () {
        return this._rawIn;
      },
    }),
    getErrorStream: makeJavaMethodMock({
      "": function () {
        return null;
      },
    }),
  };

  const makeMockRegisteredClass = (spec) => ({
    $new: () => {
      const instance = {};
      for (const [mName, mDef] of Object.entries(spec.methods)) {
        if (Array.isArray(mDef)) {
          const ovMap = {};
          for (const entry of mDef) {
            ovMap[entry.argumentTypes.join(",")] = entry.implementation;
          }
          instance[mName] = {
            overload: (...sig) => ({
              call: (self, ...args) => ovMap[sig.join(",")].apply(self, args),
            }),
          };
        } else {
          instance[mName] = function (...args) {
            return mDef.implementation.apply(this, args);
          };
        }
      }
      return instance;
    },
  });

  const mockJava = {
    use: (cls) => {
      useCounts.set(cls, (useCounts.get(cls) ?? 0) + 1);
      if (cls === "android.util.Log") {
        return { getStackTraceString: () => activeStack };
      }
      if (cls === "java.lang.Throwable") {
        return { $new: () => ({}) };
      }
      if (cls === "java.lang.Thread") {
        return {
          currentThread: () => ({
            getName: () => activeThreadName,
            getStackTrace: () => [],
          }),
        };
      }
      if (cls === "java.lang.System") {
        return { identityHashCode: (o) => getIdentityId(o) };
      }
      if (cls === "java.net.URL") return mockURL;
      if (cls === "com.android.okhttp.internal.huc.HttpURLConnectionImpl") return mockHuc;
      if (cls === "java.io.OutputStream" || cls === "java.io.InputStream") return {};
      throw new Error(`ClassNotFoundException: ${cls}`);
    },
    registerClass: (spec) => makeMockRegisteredClass(spec),
  };

  const { exports: mod } = await loadTsSnippetInVm(
    `export { disposeAll, flushEvents } from "./src/common/runtime";
     export { installNetworkJavaHooks } from "./src/profiles/network";`,
    {
      send: (msg) => sent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
      Date: { now: () => nowMs },
    },
    { mockJava }
  );

  mod.installNetworkJavaHooks(true);

  // 1. URL.openConnection() and URL.openConnection(Proxy)
  const fakeUrl = {
    toString: () => "https://api.example.com/v1/profile",
    getHost: () => "api.example.com",
  };
  mockURL.openConnection.overload().invoke(fakeUrl);
  nowMs += 10;
  mockURL.openConnection.overload("java.net.Proxy").invoke(fakeUrl, "HTTP @ 127.0.0.1:8888");

  // 2. HttpURLConnection full lifecycle: setRequestProperty (first touch T0) -> getResponseCode -> getInputStream -> EOF -> exchange
  nowMs = 1_700_000_200_000;
  const firstTouchTs = nowMs;
  const responseBytes = Buffer.from('{"user":"alice"}', "utf8");
  let readDone = false;
  const rawIn = {
    read: {
      overload: (...sig) => ({
        call: (_self, buf) => {
          if (sig.join(",") === "[B") {
            if (readDone) return -1;
            readDone = true;
            for (let i = 0; i < responseBytes.length; i++) buf[i] = responseBytes[i];
            return responseBytes.length;
          }
          return -1;
        },
      }),
    },
    close: () => {},
    available: () => 0,
    skip: () => 0,
  };
  const conn = {
    _rawIn: rawIn,
    getURL: () => fakeUrl,
    getRequestMethod: () => "GET",
    getResponseMessage: () => "OK",
    getContentType: () => "application/json",
    getContentEncoding: () => null,
    getHeaderFieldKey: (i) => (i === 0 ? null : i === 1 ? "Content-Type" : null),
    getHeaderField: (i) => (i === 0 ? "HTTP/1.1 200 OK" : i === 1 ? "application/json" : null),
  };

  mockHuc.setRequestProperty
    .overload("java.lang.String", "java.lang.String")
    .invoke(conn, "Authorization", "Bearer tok");

  // Advance clock & change active stack before getResponseCode to prove first-touch values stick!
  nowMs += 75;
  activeThreadName = "LaterThread";
  activeStack = "java.lang.Throwable\n\tat com.example.LaterCaller.finish(LaterCaller.java:9)";
  assert.equal(mockHuc.getResponseCode.overload().invoke(conn), 200);

  nowMs += 30;
  const wrappedIn = mockHuc.getInputStream.overload().invoke(conn);
  const scratchBuf = new Uint8Array(64);
  assert.equal(wrappedIn.read.overload("[B").call(wrappedIn, scratchBuf), responseBytes.length);
  assert.equal(wrappedIn.read.overload("[B").call(wrappedIn, scratchBuf), -1);
  wrappedIn.close();

  mod.flushEvents();
  const events = sent.filter((m) => m.kind === "batch").flatMap((m) => m.events);

  const openEvents = events.filter((e) => e.api === "URL.openConnection");
  assert.equal(openEvents.length, 2);
  for (const ev of openEvents) {
    assert.equal(ev.args.thread_name, "AppNetThread");
    assert.ok(ev.args.call_stack.includes("com.example.net.LegacyClient.getProfile(LegacyClient.java:64)"));
    assert.equal(ev.args.call_stack.includes("com.fridascope."), false);
    assert.ok(/^\d+$/.test(ev.args.req_ts_ms));
  }

  const respEvent = events.find((e) => e.api === "HttpURLConnection.getResponseCode");
  const exchEvent = events.find((e) => e.api === "HttpURLConnection.exchange");
  assert.ok(respEvent, "expected HttpURLConnection.getResponseCode event");
  assert.ok(exchEvent, "expected HttpURLConnection.exchange event");
  assert.equal(respEvent.args.req_ts_ms, String(firstTouchTs));
  assert.equal(exchEvent.args.req_ts_ms, String(firstTouchTs));
  assert.equal(respEvent.args.call_stack, exchEvent.args.call_stack);
  assert.ok(respEvent.args.call_stack.includes("LegacyClient.getProfile"));
  assert.equal(respEvent.args.thread_name, "AppNetThread");
  assert.equal(exchEvent.args.thread_name, "AppNetThread");

  // Confirm wrappers were cached ONCE during installNetworkJavaHooks (not per request)
  assert.equal(useCounts.get("android.util.Log"), 1);
  assert.equal(useCounts.get("java.lang.Throwable"), 1);
  assert.equal(useCounts.get("java.lang.Thread"), 1);
  assert.equal(useCounts.get("java.lang.System"), 1);

  // Clean teardown restores implementations
  mod.disposeAll();
  assert.equal(mockURL.openConnection.overload().implementation, null);
  assert.equal(mockURL.openConnection.overload("java.net.Proxy").implementation, null);
  assert.equal(mockHuc.getResponseCode.overload().implementation, null);
  assert.equal(mockHuc.getInputStream.overload().implementation, null);
});

test("profiles/network.ts OkHttp unified hooks propagate async enqueue caller stack without duplicate OkHttp.enqueue event, capture sync stack, and tear down cleanly", async () => {
  const sent = [];
  let nowMs = 1_700_000_500_000;
  let activeThreadName = "main";
  let activeStack = "";

  const identityIds = new WeakMap();
  let nextId = 500;
  const getIdentityId = (obj) => {
    if (!identityIds.has(obj)) identityIds.set(obj, nextId++);
    return identityIds.get(obj);
  };

  const makeMockResponse = (code, message) => ({
    code: () => code,
    message: () => message,
    headers: () => ({ size: () => 0 }),
    body: () => null,
  });

  const makeMockCall = (url, host, method, code = 200) => ({
    _response: makeMockResponse(code, "OK"),
    request: () => ({
      url: () => ({ toString: () => url, host: () => host }),
      method: () => method,
      headers: () => ({ size: () => 0 }),
      body: () => null,
    }),
  });

  const mockRealCallUnified = {
    "getResponseWithInterceptorChain$okhttp": makeJavaMethodMock({
      "": function () {
        return this._response;
      },
    }),
    enqueue: makeJavaMethodMock({
      "okhttp3.Callback": function () {},
    }),
  };

  const mockJava = {
    use: (cls) => {
      if (cls === "android.util.Log") return { getStackTraceString: () => activeStack };
      if (cls === "java.lang.Throwable") return { $new: () => ({}) };
      if (cls === "java.lang.Thread") {
        return { currentThread: () => ({ getName: () => activeThreadName, getStackTrace: () => [] }) };
      }
      if (cls === "java.lang.System") return { identityHashCode: (o) => getIdentityId(o) };
      if (cls === "okhttp3.internal.connection.RealCall") return mockRealCallUnified;
      throw new Error(`ClassNotFoundException: ${cls}`);
    },
  };

  const { exports: mod } = await loadTsSnippetInVm(
    `export { disposeAll, flushEvents } from "./src/common/runtime";
     export { installNetworkJavaHooks } from "./src/profiles/network";`,
    {
      send: (msg) => sent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
      Date: { now: () => nowMs },
    },
    { mockJava }
  );

  mod.installNetworkJavaHooks(false);

  // 1. Async OkHttp call: enqueue() on main thread -> getResponseWithInterceptorChain$okhttp on OkHttp Dispatcher
  const asyncCall = makeMockCall("https://api.example.com/async", "api.example.com", "POST", 201);
  const enqueueTs = nowMs;
  activeThreadName = "main";
  activeStack = [
    "java.lang.Throwable",
    "\tat re.frida.Hook.enter(Hook.java:1)",
    "\tat com.example.ui.ProfileViewModel.submit(ProfileViewModel.java:88)",
    "\tat com.example.ui.ProfileFragment.onClick(ProfileFragment.java:41)",
  ].join("\n");
  mockRealCallUnified.enqueue.overload("okhttp3.Callback").invoke(asyncCall, {});

  nowMs += 45;
  activeThreadName = "OkHttp Dispatcher";
  activeStack = "java.lang.Throwable\n\tat okhttp3.RealCall$AsyncCall.run(RealCall.kt:519)";
  mockRealCallUnified["getResponseWithInterceptorChain$okhttp"].overload().invoke(asyncCall);

  // 2. Sync OkHttp call: no prior enqueue() -> captures current thread stack directly
  nowMs += 100;
  const syncTs = nowMs;
  const syncCall = makeMockCall("https://api.example.com/sync", "api.example.com", "GET", 200);
  activeThreadName = "SyncWorker-1";
  activeStack = "java.lang.Throwable\n\tat com.example.sync.SyncManager.pull(SyncManager.java:19)";
  mockRealCallUnified["getResponseWithInterceptorChain$okhttp"].overload().invoke(syncCall);

  // 3. Stress bounded enqueueStacks (>256 orphaned calls) without throwing or emitting OkHttp.enqueue
  for (let i = 0; i < 270; i++) {
    const orphanCall = makeMockCall(`https://api.example.com/orphan/${i}`, "api.example.com", "GET");
    mockRealCallUnified.enqueue.overload("okhttp3.Callback").invoke(orphanCall, {});
  }

  mod.flushEvents();
  const events = sent.filter((m) => m.kind === "batch").flatMap((m) => m.events);

  assert.equal(
    events.filter((e) => e.api === "OkHttp.enqueue").length,
    0,
    "unified OkHttp path must NEVER emit duplicate OkHttp.enqueue events"
  );

  const okEvents = events.filter((e) => e.api === "OkHttp.request");
  assert.equal(okEvents.length, 2);

  const asyncEv = okEvents.find((e) => e.args.url === "https://api.example.com/async");
  assert.ok(asyncEv);
  assert.equal(asyncEv.args.status, "201");
  assert.equal(asyncEv.args.thread_name, "main");
  assert.equal(asyncEv.args.req_ts_ms, String(enqueueTs));
  assert.ok(asyncEv.args.call_stack.includes("ProfileViewModel.submit(ProfileViewModel.java:88)"));
  assert.equal(asyncEv.args.call_stack.includes("AsyncCall.run"), false);

  const syncEv = okEvents.find((e) => e.args.url === "https://api.example.com/sync");
  assert.ok(syncEv);
  assert.equal(syncEv.args.status, "200");
  assert.equal(syncEv.args.thread_name, "SyncWorker-1");
  assert.equal(syncEv.args.req_ts_ms, String(syncTs));
  assert.ok(syncEv.args.call_stack.includes("SyncManager.pull(SyncManager.java:19)"));

  // Clean teardown restores both chain and enqueue stash hooks
  mod.disposeAll();
  assert.equal(mockRealCallUnified["getResponseWithInterceptorChain$okhttp"].overload().implementation, null);
  assert.equal(mockRealCallUnified.enqueue.overload("okhttp3.Callback").implementation, null);

  // 4. Fallback OkHttp path (when getResponseWithInterceptorChain* is absent) still attaches call_stack/thread_name/req_ts_ms
  const fallbackSent = [];
  const mockRealCallFallback = {
    execute: makeJavaMethodMock({
      "": function () {
        return this._response;
      },
    }),
    enqueue: makeJavaMethodMock({
      "okhttp3.Callback": function () {},
    }),
  };
  const { exports: fallbackMod } = await loadTsSnippetInVm(
    `export { disposeAll, flushEvents } from "./src/common/runtime";
     export { installNetworkJavaHooks } from "./src/profiles/network";`,
    {
      send: (msg) => fallbackSent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
      Date: { now: () => nowMs },
    },
    {
      mockJava: {
        use: (cls) => {
          if (cls === "android.util.Log") return { getStackTraceString: () => activeStack };
          if (cls === "java.lang.Throwable") return { $new: () => ({}) };
          if (cls === "java.lang.Thread") {
            return { currentThread: () => ({ getName: () => activeThreadName, getStackTrace: () => [] }) };
          }
          if (cls === "java.lang.System") return { identityHashCode: (o) => getIdentityId(o) };
          if (cls === "okhttp3.RealCall") return mockRealCallFallback;
          throw new Error(`ClassNotFoundException: ${cls}`);
        },
      },
    }
  );
  fallbackMod.installNetworkJavaHooks(false);
  const fbExecCall = makeMockCall("https://api.example.com/fb-exec", "api.example.com", "GET", 200);
  const fbEnqCall = makeMockCall("https://api.example.com/fb-enq", "api.example.com", "POST", 202);
  mockRealCallFallback.execute.overload().invoke(fbExecCall);
  mockRealCallFallback.enqueue.overload("okhttp3.Callback").invoke(fbEnqCall, {});
  fallbackMod.flushEvents();

  const fbEvents = fallbackSent.filter((m) => m.kind === "batch").flatMap((m) => m.events);
  const fbExecEv = fbEvents.find((e) => e.api === "OkHttp.execute");
  const fbEnqEv = fbEvents.find((e) => e.api === "OkHttp.enqueue");
  assert.ok(fbExecEv && fbExecEv.args.call_stack.includes("SyncManager.pull") && fbExecEv.args.thread_name === "SyncWorker-1" && /^\d+$/.test(fbExecEv.args.req_ts_ms));
  assert.ok(fbEnqEv && fbEnqEv.args.call_stack.includes("SyncManager.pull") && fbEnqEv.args.thread_name === "SyncWorker-1" && /^\d+$/.test(fbEnqEv.args.req_ts_ms));
  fallbackMod.disposeAll();
});

test("profiles/network.ts Cronet and HttpEngine concrete builder hooks emit call_stack and never hook abstract UrlRequest$Builder", async () => {
  const requestedClasses = [];
  const sent = [];

  const mockCronetBuilder = {
    build: makeJavaMethodMock({
      "": function () {
        return { built: "cronet" };
      },
    }),
  };
  const mockHttpEngineBuilder = {
    build: makeJavaMethodMock({
      "": function () {
        return { built: "httpengine" };
      },
    }),
  };

  const { exports: mod } = await loadTsSnippetInVm(
    `export { disposeAll, flushEvents } from "./src/common/runtime";
     export { installNetworkJavaHooks } from "./src/profiles/network";`,
    {
      send: (msg) => sent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
    },
    {
      mockJava: {
        use: (cls) => {
          requestedClasses.push(cls);
          if (cls === "android.util.Log") {
            throw new Error("android.util.Log unavailable"); // Also exercises Thread.getStackTrace() fallback!
          }
          if (cls === "java.lang.Thread") {
            return {
              currentThread: () => ({
                getName: () => "CronetCallerThread",
                getStackTrace: () => [
                  { toString: () => "dalvik.system.VMStack.getThreadStackTrace(Native Method)" },
                  { toString: () => "java.lang.Thread.getStackTrace(Thread.java:1841)" },
                  { toString: () => "com.example.cronet.FeedRepo.fetchFeed(FeedRepo.java:53)" },
                ],
              }),
            };
          }
          if (cls === "org.chromium.net.impl.UrlRequestBuilderImpl") return mockCronetBuilder;
          if (cls === "android.net.http.UrlRequestBuilderImpl") return mockHttpEngineBuilder;
          throw new Error(`ClassNotFoundException: ${cls}`);
        },
      },
    }
  );

  mod.installNetworkJavaHooks(false);

  // Must NEVER attempt to hook abstract UrlRequest$Builder classes
  assert.equal(requestedClasses.includes("org.chromium.net.UrlRequest$Builder"), false);
  assert.equal(requestedClasses.includes("android.net.http.UrlRequest$Builder"), false);

  mockCronetBuilder.build.overload().invoke({
    mUrl: { value: "https://cdn.example.com/feed?page=1" },
    mMethod: { value: "GET" },
  });
  mockHttpEngineBuilder.build.overload().invoke({
    mUrl: { value: "https://engine.example.com/events" },
    mHttpMethod: { value: "POST" },
  });

  mod.flushEvents();
  const events = sent.filter((m) => m.kind === "batch").flatMap((m) => m.events);

  const cronetEv = events.find((e) => e.api === "Cronet.request");
  assert.ok(cronetEv, "expected Cronet.request event");
  assert.equal(cronetEv.args.url, "https://cdn.example.com/feed?page=1");
  assert.equal(cronetEv.args.host, "cdn.example.com");
  assert.equal(cronetEv.args.method, "GET");
  assert.equal(cronetEv.args.thread_name, "CronetCallerThread");
  assert.equal(cronetEv.args.call_stack, "com.example.cronet.FeedRepo.fetchFeed(FeedRepo.java:53)");
  assert.ok(/^\d+$/.test(cronetEv.args.req_ts_ms));

  const engineEv = events.find((e) => e.api === "HttpEngine.request");
  assert.ok(engineEv, "expected HttpEngine.request event");
  assert.equal(engineEv.args.url, "https://engine.example.com/events");
  assert.equal(engineEv.args.host, "engine.example.com");
  assert.equal(engineEv.args.method, "POST");
  assert.equal(engineEv.args.thread_name, "CronetCallerThread");
  assert.equal(engineEv.args.call_stack, "com.example.cronet.FeedRepo.fetchFeed(FeedRepo.java:53)");
  assert.ok(/^\d+$/.test(engineEv.args.req_ts_ms));

  mod.disposeAll();
  assert.equal(mockCronetBuilder.build.overload().implementation, null);
  assert.equal(mockHttpEngineBuilder.build.overload().implementation, null);
});

test("regression: profiles/network.ts extractHostFromUrlString strips authority userinfo@ cleanly for DNS and IPv6 URLs", async () => {
  const { exports: net } = await loadTsModuleInVm("src/profiles/network.ts", {}, {
    mockJava: { use: () => { throw new Error("Java unused"); } },
  });

  // Direct unit checks
  assert.equal(
    net.extractHostFromUrlString("https://user:pass@api.example.com:8443/v1?x=1#frag"),
    "api.example.com"
  );
  assert.equal(
    net.extractHostFromUrlString("https://user@[2001:db8::1]:8443/v1"),
    "2001:db8::1"
  );
  assert.equal(
    net.extractHostFromUrlString("https://user:p@ss@api.example.com:443/path"),
    "api.example.com"
  );
  assert.equal(
    net.extractHostFromUrlString("https://api.example.com/users/alice@example.com?email=bob@corp.test#a@b"),
    "api.example.com"
  );
  assert.equal(
    net.extractHostFromUrlString("http://[::1]:8080/health"),
    "::1"
  );
  assert.equal(
    net.extractHostFromUrlString("https://user:pass@/path"),
    ""
  );
  assert.equal(
    net.extractHostFromUrlString("not-a-url"),
    ""
  );

  // End-to-end Cronet / HttpEngine hook emission with userinfo@ URLs
  const sent = [];
  const mockCronetBuilder = {
    build: makeJavaMethodMock({ "": function () { return {}; } }),
  };
  const mockHttpEngineBuilder = {
    build: makeJavaMethodMock({ "": function () { return {}; } }),
  };
  const { exports: mod } = await loadTsSnippetInVm(
    `export { disposeAll, flushEvents } from "./src/common/runtime";
     export { installNetworkJavaHooks } from "./src/profiles/network";`,
    {
      send: (msg) => sent.push(msg),
      recv: () => {},
      Interceptor: { detachAll: () => {} },
    },
    {
      mockJava: {
        use: (cls) => {
          if (cls === "android.util.Log") {
            return { getStackTraceString: () => "java.lang.Throwable\n\tat com.example.AuthClient.send(AuthClient.java:14)" };
          }
          if (cls === "java.lang.Throwable") return { $new: () => ({}) };
          if (cls === "java.lang.Thread") {
            return { currentThread: () => ({ getName: () => "AuthThread", getStackTrace: () => [] }) };
          }
          if (cls === "org.chromium.net.impl.UrlRequestBuilderImpl") return mockCronetBuilder;
          if (cls === "android.net.http.UrlRequestBuilderImpl") return mockHttpEngineBuilder;
          throw new Error(`ClassNotFoundException: ${cls}`);
        },
      },
    }
  );

  mod.installNetworkJavaHooks(false);
  mockCronetBuilder.build.overload().invoke({
    mUrl: { value: "https://user:pass@api.example.com:8443/v1?x=1#frag" },
    mMethod: { value: "GET" },
  });
  mockHttpEngineBuilder.build.overload().invoke({
    mUrl: { value: "https://user@[2001:db8::1]:8443/v1" },
    mHttpMethod: { value: "POST" },
  });
  mod.flushEvents();

  const events = sent.filter((m) => m.kind === "batch").flatMap((m) => m.events);
  const cronetEv = events.find((e) => e.api === "Cronet.request");
  const engineEv = events.find((e) => e.api === "HttpEngine.request");
  assert.ok(cronetEv);
  assert.equal(cronetEv.args.host, "api.example.com");
  assert.ok(engineEv);
  assert.equal(engineEv.args.host, "2001:db8::1");
  mod.disposeAll();
});
