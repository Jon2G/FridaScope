import Java from "frida-java-bridge";
import {
  createRateLimiter,
  emitEvent,
  emitWarning,
  registerTeardown,
  safeStr,
} from "../common/runtime";

const NOISY_BINDER_EXACT = new Set<string>([
  "android.view.IWindowSession",
  "android.ui.ISurfaceComposer",
  "android.view.IGraphicsStats",
  "android.view.Choreographer",
  "com.android.internal.view.IInputMethodSession",
]);

const NOISY_BINDER_PREFIXES: readonly string[] = [
  "android.gui.",
  "android.hardware.graphics.",
  "android.view.SurfaceControl",
];

const MAX_INTENT_EXTRAS = 12;

function isNoisyBinderInterface(descriptor: string): boolean {
  if (!descriptor) return false;
  if (NOISY_BINDER_EXACT.has(descriptor)) return true;
  for (let i = 0; i < NOISY_BINDER_PREFIXES.length; i++) {
    if (descriptor.startsWith(NOISY_BINDER_PREFIXES[i])) {
      return true;
    }
  }
  return false;
}

function extractIntentArgs(intent: any): Record<string, string> {
  const args: Record<string, string> = {};
  if (intent === null || intent === undefined) return args;

  try {
    const action = intent.getAction();
    if (action !== null && action !== undefined) {
      args.action = safeStr(action, 256);
    }
  } catch {
    // Ignore.
  }

  try {
    const component = intent.getComponent();
    if (component !== null && component !== undefined) {
      args.component = safeStr(component.flattenToShortString(), 256);
    }
  } catch {
    // Ignore.
  }

  try {
    const dataUri = intent.getDataString();
    if (dataUri !== null && dataUri !== undefined) {
      args.data = safeStr(dataUri);
    }
  } catch {
    // Ignore.
  }

  try {
    const pkg = intent.getPackage();
    if (pkg !== null && pkg !== undefined) {
      args.target_package = safeStr(pkg, 128);
    }
  } catch {
    // Ignore.
  }

  try {
    const extras = intent.getExtras();
    if (extras !== null && extras !== undefined) {
      const keySet = extras.keySet();
      if (keySet !== null && keySet !== undefined) {
        const iter = keySet.iterator();
        const pairs: string[] = [];
        let count = 0;
        while (iter.hasNext() && count < MAX_INTENT_EXTRAS) {
          count += 1;
          try {
            const key = safeStr(iter.next(), 128);
            if (!key) continue;
            let valText = "<unreadable>";
            try {
              const val = extras.get(key);
              valText = val === null || val === undefined ? "null" : safeStr(val);
            } catch {
              valText = "<parcelable>";
            }
            pairs.push(`${key}=${valText}`);
          } catch {
            // Skip unreadable key.
          }
        }
        if (pairs.length > 0) {
          args.extras = pairs.join("\n");
        }
      }
    }
  } catch {
    // Custom Parcelable classloader errors are common on Bundle.getExtras(); degrade cleanly.
  }

  return args;
}

function installBinderProxyHooks(noiseFilter: boolean): void {
  try {
    const BinderProxy = Java.use("android.os.BinderProxy");
    const transact = BinderProxy.transact.overload(
      "int",
      "android.os.Parcel",
      "android.os.Parcel",
      "int"
    );
    const allowBinder = createRateLimiter(80);

    transact.implementation = function (
      code: number,
      data: unknown,
      reply: unknown,
      flags: number
    ) {
      try {
        let descriptor = "";
        try {
          descriptor = safeStr(this.getInterfaceDescriptor(), 160);
        } catch {
          descriptor = "";
        }

        if (!noiseFilter || !isNoisyBinderInterface(descriptor)) {
          if (allowBinder()) {
            emitEvent("ipc", "BinderProxy.transact", {
              interface: descriptor || "<unknown>",
              code: String(code),
              flags: String(flags),
            });
          }
        }
      } catch {
        // Observe-only.
      }
      return transact.call(this, code, data, reply, flags);
    };

    registerTeardown(() => {
      transact.implementation = null;
    });
  } catch (err) {
    emitWarning(`Failed to install BinderProxy.transact hook: ${safeStr(err, 180)}`);
  }
}

function installIntentRoutingHooks(): void {
  const startActivityDepthByThread = new Map<number, number>();
  const getThreadKey = (): number => {
    try {
      return Process.getCurrentThreadId();
    } catch {
      return 0;
    }
  };

  try {
    const Activity = Java.use("android.app.Activity");

    const activityStartOverloads: Array<string[]> = [
      ["android.content.Intent"],
      ["android.content.Intent", "android.os.Bundle"],
    ];

    for (const sig of activityStartOverloads) {
      try {
        const overload = Activity.startActivity.overload(...sig);
        overload.implementation = function (...callArgs: any[]) {
          const tid = getThreadKey();
          const depth = startActivityDepthByThread.get(tid) ?? 0;
          startActivityDepthByThread.set(tid, depth + 1);
          try {
            if (depth === 0) {
              const args = extractIntentArgs(callArgs[0]);
              args.caller = safeStr(this.getClass().getName(), 256);
              emitEvent("ipc", "Activity.startActivity", args);
            }
          } catch {
            // Observe-only.
          }
          try {
            return overload.apply(this, callArgs);
          } finally {
            if (depth === 0) {
              startActivityDepthByThread.delete(tid);
            } else {
              startActivityDepthByThread.set(tid, depth);
            }
          }
        };
        registerTeardown(() => {
          overload.implementation = null;
        });
      } catch {
        // Overload absent on this API level.
      }
    }
  } catch (err) {
    emitWarning(`Skipped Activity.startActivity hooks: ${safeStr(err, 180)}`);
  }

  try {
    const ContextWrapper = Java.use("android.content.ContextWrapper");

    const cwStartOverloads: Array<string[]> = [
      ["android.content.Intent"],
      ["android.content.Intent", "android.os.Bundle"],
    ];

    for (const sig of cwStartOverloads) {
      try {
        const overload = ContextWrapper.startActivity.overload(...sig);
        overload.implementation = function (...callArgs: any[]) {
          const tid = getThreadKey();
          const depth = startActivityDepthByThread.get(tid) ?? 0;
          startActivityDepthByThread.set(tid, depth + 1);
          try {
            if (depth === 0) {
              const args = extractIntentArgs(callArgs[0]);
              args.caller = safeStr(this.getClass().getName(), 256);
              emitEvent("ipc", "ContextWrapper.startActivity", args);
            }
          } catch {
            // Observe-only.
          }
          try {
            return overload.apply(this, callArgs);
          } finally {
            if (depth === 0) {
              startActivityDepthByThread.delete(tid);
            } else {
              startActivityDepthByThread.set(tid, depth);
            }
          }
        };
        registerTeardown(() => {
          overload.implementation = null;
        });
      } catch {
        // Overload absent.
      }
    }

    const broadcastOverloads: Array<string[]> = [
      ["android.content.Intent"],
      ["android.content.Intent", "java.lang.String"],
    ];

    for (const sig of broadcastOverloads) {
      try {
        const overload = ContextWrapper.sendBroadcast.overload(...sig);
        overload.implementation = function (...callArgs: any[]) {
          try {
            const args = extractIntentArgs(callArgs[0]);
            if (callArgs.length >= 2 && callArgs[1] !== null && callArgs[1] !== undefined) {
              args.receiver_permission = safeStr(callArgs[1], 128);
            }
            emitEvent("ipc", "ContextWrapper.sendBroadcast", args);
          } catch {
            // Observe-only.
          }
          return overload.apply(this, callArgs);
        };
        registerTeardown(() => {
          overload.implementation = null;
        });
      } catch {
        // Overload absent.
      }
    }

    for (const serviceMethod of ["startService", "startForegroundService"] as const) {
      try {
        const overload = ContextWrapper[serviceMethod].overload("android.content.Intent");
        overload.implementation = function (intent: unknown) {
          try {
            const args = extractIntentArgs(intent);
            emitEvent("ipc", `ContextWrapper.${serviceMethod}`, args);
          } catch {
            // Observe-only.
          }
          return overload.call(this, intent);
        };
        registerTeardown(() => {
          overload.implementation = null;
        });
      } catch {
        // Method absent (e.g., startForegroundService on older API levels).
      }
    }
  } catch (err) {
    emitWarning(`Skipped ContextWrapper Intent hooks: ${safeStr(err, 180)}`);
  }
}

export function installIpcJavaHooks(noiseFilter: boolean): void {
  installBinderProxyHooks(noiseFilter);
  installIntentRoutingHooks();
}
