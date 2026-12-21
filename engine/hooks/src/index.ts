import Java from "frida-java-bridge";
import {
  installRootAvoidanceJavaHooks,
  installRootAvoidanceNativeHooks,
  setProcMaskingArmed,
} from "./avoidance";
import {
  disposeAll,
  emitEvent,
  emitWarning,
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

const config = readAgentConfig();
for (const unknown of config.unknownProfiles) {
  emitWarning(`Unknown FridaScope hook profile ignored: ${unknown}`);
}

const selected = new Set(config.profiles);

if (config.detections) {
  installDetectionNativeHooks();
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
if (config.avoidRootDetection) {
  // Arm /proc masking immediately (Frida's own JS thread is already exempted via fridaJsThreadId)
  // so early native startup /proc/self/maps scans do not race ahead of Java.perform().
  setProcMaskingArmed(true);
  installRootAvoidanceNativeHooks({
    fileOpenObserver: selected.has("file")
      ? createFileOpenObserver(config.noiseFilter)
      : undefined,
  });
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
      installRootAvoidanceJavaHooks();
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
