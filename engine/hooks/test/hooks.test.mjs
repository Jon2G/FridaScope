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

test("source files strictly obey observe-only and Frida 17 invariants", () => {
  const srcFiles = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".ts")) srcFiles.push(full);
    }
  };
  walk(path.join(hooksRoot, "src"));
  assert.ok(srcFiles.length >= 9);

  for (const file of srcFiles) {
    const content = fs.readFileSync(file, "utf8");
    assert.equal(
      content.includes("Interceptor.replace"),
      false,
      `${file} must never call Interceptor.replace`
    );
    assert.equal(
      content.includes("retval.replace"),
      false,
      `${file} must never mutate native return values`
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

  // Default config -> all 6 profiles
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

  // Subset config
  sandbox.__FRIDASCOPE_CONFIG__ = {
    profiles: ["network", "crypto", "nonexistent"],
    noiseFilter: false,
  };
  const subsetCfg = rt.readAgentConfig();
  assert.deepEqual(Array.from(subsetCfg.profiles), ["network", "crypto"]);
  assert.equal(subsetCfg.noiseFilter, false);
  assert.deepEqual(Array.from(subsetCfg.unknownProfiles), ["nonexistent"]);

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
