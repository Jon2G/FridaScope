import Java from "frida-java-bridge";
import {
  emitEvent,
  emitWarning,
  registerTeardown,
  safeStr,
} from "../common/runtime";

export function installLifecycleJavaHooks(): void {
  try {
    const Activity = Java.use("android.app.Activity");

    try {
      const onCreate = Activity.onCreate.overload("android.os.Bundle");
      onCreate.implementation = function (savedInstanceState: unknown) {
        try {
          emitEvent("lifecycle", "Activity.onCreate", {
            activity: safeStr(this.getClass().getName(), 256),
          });
        } catch {
          // Never disrupt target execution.
        }
        return onCreate.call(this, savedInstanceState);
      };
      registerTeardown(() => {
        onCreate.implementation = null;
      });
    } catch (err) {
      emitWarning(`Skipped Activity.onCreate: ${safeStr(err, 180)}`);
    }

    const noArgMethods = [
      "onStart",
      "onResume",
      "onPause",
      "onStop",
      "onDestroy",
    ] as const;

    for (const methodName of noArgMethods) {
      try {
        const overload = Activity[methodName].overload();
        overload.implementation = function () {
          try {
            emitEvent("lifecycle", `Activity.${methodName}`, {
              activity: safeStr(this.getClass().getName(), 256),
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
        emitWarning(`Skipped Activity.${methodName}: ${safeStr(err, 180)}`);
      }
    }
  } catch (err) {
    emitWarning(`Failed to install Activity lifecycle hooks: ${safeStr(err, 180)}`);
  }
}
