import Java from "frida-java-bridge";
import {
  installRootAvoidanceJavaHooks,
  installRootAvoidanceNativeHooks,
  setProcMaskingArmed,
} from "./avoidance";
import { notifyCodeShareStatus, prepareCodeShareRuntime } from "./codeshare_compat";
import {
  disposeAll,
  emitEvent,
  emitWarning,
  enterInternalFsBypass,
  initFridaInternalRanges,
  leaveInternalFsBypass,
  readAgentConfig,
  setJavaTeardownRunner,
  startRuntime,
} from "./common/runtime";
import { installCryptoJavaHooks, installCryptoNativeHooks } from "./profiles/crypto";
import {
  installDetectionJavaHooks,
  installDetectionNativeHooks,
} from "./profiles/detections";
import { createFileOpenObserver, installFileNativeHooks } from "./profiles/file";
import { installIpcJavaHooks } from "./profiles/ipc";
import { installLifecycleJavaHooks } from "./profiles/lifecycle";
import { installLocationJavaHooks } from "./profiles/location";
import { installNetworkJavaHooks, installNetworkNativeHooks } from "./profiles/network";

startRuntime();
initFridaInternalRanges();

const globalScope = globalThis as Record<string, unknown>;
globalScope.__FRIDASCOPE_PREPARE_CODESHARE__ = () => {
  prepareCodeShareRuntime(Java);
};
globalScope.__FRIDASCOPE_NOTIFY_CODESHARE__ = (
  slug: string,
  status: string,
  detail?: string
) => {
  notifyCodeShareStatus(slug, status, detail);
};

const config = readAgentConfig();
for (const unknown of config.unknownProfiles) {
  emitWarning(`Unknown FridaScope hook profile ignored: ${unknown}`);
}

const selected = new Set(config.profiles);

if (config.avoidRootDetection) {
  // Disarm /proc masking while frida-java-bridge bootstraps ART and Java.registerClass()
  // loads helper DEXes on JVM-attached threads; arm immediately for native-only processes.
  setProcMaskingArmed(!Java.available);
  installRootAvoidanceNativeHooks({
    fileOpenObserver: selected.has("file")
      ? createFileOpenObserver(config.noiseFilter)
      : undefined,
  });
}
if (config.detections) {
  installDetectionNativeHooks({ skipPtrace: config.avoidRootDetection });
}
if (selected.has("network")) {
  installNetworkNativeHooks();
}
if (selected.has("file") && !config.avoidRootDetection) {
  installFileNativeHooks(config.noiseFilter);
}
if (selected.has("crypto")) {
  installCryptoNativeHooks();
}

const readyArgs = {
  profiles: config.profiles.join(",") || "none",
  noise_filter: String(config.noiseFilter),
  avoid_root_detection: String(config.avoidRootDetection),
  capture_network_bodies: String(config.captureNetworkBodies),
  runtime: Java.available ? "frida-java-bridge" : "native-only",
};

if (Java.available) {
  setJavaTeardownRunner((fn) => {
    Java.perform(() => {
      fn();
    });
  });

  Java.perform(() => {
    const tid = Process.getCurrentThreadId();
    enterInternalFsBypass(tid);
    try {
      if (config.avoidRootDetection) {
        installRootAvoidanceJavaHooks();
      }
      if (config.detections) {
        installDetectionJavaHooks({ skipFileExists: config.avoidRootDetection });
      }
      if (selected.has("lifecycle")) {
        installLifecycleJavaHooks();
      }
      if (selected.has("network")) {
        installNetworkJavaHooks(config.captureNetworkBodies);
      }
      if (selected.has("crypto")) {
        installCryptoJavaHooks();
      }
      if (selected.has("ipc")) {
        installIpcJavaHooks(config.noiseFilter);
      }
      if (selected.has("location")) {
        installLocationJavaHooks();
      }
      if (config.avoidRootDetection) {
        setProcMaskingArmed(true);
      }
    } finally {
      leaveInternalFsBypass(tid);
    }
    emitEvent("lifecycle", "FridaScope.ready", readyArgs);
  });
} else {
  emitWarning("Java runtime not available in target process; Java hooks skipped.");
  emitEvent("lifecycle", "FridaScope.ready", readyArgs);
}

rpc.exports = {
  dispose: () => {
    disposeAll();
  },
};
