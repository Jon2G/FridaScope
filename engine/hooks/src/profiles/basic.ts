import Java from "frida-java-bridge";
import {
  disposeAll,
  emitEvent,
  emitWarning,
  registerTeardown,
  safeStr,
  setJavaTeardownRunner,
  startRuntime,
} from "../common/runtime";

function installLifecycleHooks(): void {
  try {
    const Activity = Java.use("android.app.Activity");

    const onCreate = Activity.onCreate.overload("android.os.Bundle");
    onCreate.implementation = function (savedInstanceState: unknown) {
      try {
        emitEvent("lifecycle", "Activity.onCreate", {
          activity: safeStr(this.getClass().getName()),
        });
      } catch {
        // Never disrupt target execution.
      }
      return onCreate.call(this, savedInstanceState);
    };
    registerTeardown(() => {
      onCreate.implementation = null;
    });

    for (const methodName of ["onStart", "onResume", "onPause", "onStop", "onDestroy"] as const) {
      try {
        const overload = Activity[methodName].overload();
        overload.implementation = function () {
          try {
            emitEvent("lifecycle", `Activity.${methodName}`, {
              activity: safeStr(this.getClass().getName()),
            });
          } catch {
            // Never disrupt target execution.
          }
          return overload.call(this);
        };
        registerTeardown(() => {
          overload.implementation = null;
        });
      } catch (err) {
        emitWarning(`Skipped Activity.${methodName}: ${safeStr(err)}`);
      }
    }
  } catch (err) {
    emitWarning(`Failed to install Activity lifecycle hooks: ${safeStr(err)}`);
  }
}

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

function installHttpUrlConnectionHooks(): void {
  try {
    const URL = Java.use("java.net.URL");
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
    emitWarning(`Skipped URL.openConnection hook: ${safeStr(err)}`);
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

startRuntime();

if (Java.available) {
  setJavaTeardownRunner((fn) => {
    Java.perform(() => {
      fn();
    });
  });

  Java.perform(() => {
    installLifecycleHooks();
    installHttpUrlConnectionHooks();
    emitEvent("lifecycle", "FridaScope.ready", {
      profile: "basic",
      runtime: "frida-java-bridge",
    });
  });
} else {
  emitWarning("Java runtime not available in target process; Java hooks skipped.");
}

rpc.exports = {
  dispose: () => {
    disposeAll();
  },
};
