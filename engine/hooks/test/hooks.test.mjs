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

async function loadTsModuleInVm(relPath, extraGlobals = {}) {
  const result = await build({
    entryPoints: [path.join(hooksRoot, relPath)],
    bundle: true,
    format: "cjs",
    platform: "node",
    target: ["es2020"],
    write: false,
  });
  const code = result.outputFiles[0].text;
  const mod = { exports: {} };
  const sandbox = {
    module: mod,
    exports: mod.exports,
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

  const makeAt = (pos) => ({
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
  });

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
