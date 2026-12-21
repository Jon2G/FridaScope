import Java from "frida-java-bridge";
import {
  emitEvent,
  emitWarning,
  registerTeardown,
  safeStr,
} from "../common/runtime";

function summarizeLocationResult(loc: any): Record<string, string> {
  if (loc === null || loc === undefined) {
    return { has_location: "false" };
  }
  const out: Record<string, string> = { has_location: "true" };
  try {
    out.result_provider = safeStr(loc.getProvider(), 64);
  } catch {
    // Ignore.
  }
  try {
    const lat = Number(loc.getLatitude());
    const lon = Number(loc.getLongitude());
    if (Number.isFinite(lat) && Number.isFinite(lon)) {
      out.latitude = lat.toFixed(5);
      out.longitude = lon.toFixed(5);
    }
  } catch {
    // Ignore.
  }
  try {
    const acc = Number(loc.getAccuracy());
    if (Number.isFinite(acc)) {
      out.accuracy_m = acc.toFixed(1);
    }
  } catch {
    // Ignore.
  }
  return out;
}

function getThreadIdSafe(): number {
  try {
    return Process.getCurrentThreadId();
  } catch {
    return 0;
  }
}

function installLocationManagerHooks(): void {
  try {
    const LocationManager = Java.use("android.location.LocationManager");

    const reqDepth = new Map<number, number>();
    if (LocationManager.requestLocationUpdates?.overloads) {
      for (const overload of LocationManager.requestLocationUpdates.overloads) {
        try {
          const orig = overload;
          orig.implementation = function (...callArgs: any[]) {
            const tid = getThreadIdSafe();
            const depth = reqDepth.get(tid) ?? 0;
            reqDepth.set(tid, depth + 1);
            try {
              if (depth === 0) {
                const args: Record<string, string> = {};
                if (typeof callArgs[0] === "string") {
                  args.provider = safeStr(callArgs[0], 64);
                }
                if (typeof callArgs[1] === "number" || typeof callArgs[1] === "bigint") {
                  args.min_time_ms = safeStr(callArgs[1], 32);
                } else if (callArgs[1] !== null && callArgs[1] !== undefined) {
                  args.request = safeStr(callArgs[1], 160);
                }
                if (typeof callArgs[2] === "number") {
                  args.min_distance_m = safeStr(callArgs[2], 32);
                }
                emitEvent("location", "LocationManager.requestLocationUpdates", args);
              }
            } catch {
              // Observe-only.
            }
            try {
              return orig.apply(this, callArgs);
            } finally {
              if (depth === 0) {
                reqDepth.delete(tid);
              } else {
                reqDepth.set(tid, depth);
              }
            }
          };
          registerTeardown(() => {
            orig.implementation = null;
          });
        } catch {
          // Skip incompatible overload.
        }
      }
    }

    const lastKnownDepth = new Map<number, number>();
    if (LocationManager.getLastKnownLocation?.overloads) {
      for (const overload of LocationManager.getLastKnownLocation.overloads) {
        try {
          const orig = overload;
          orig.implementation = function (...callArgs: any[]) {
            const tid = getThreadIdSafe();
            const depth = lastKnownDepth.get(tid) ?? 0;
            lastKnownDepth.set(tid, depth + 1);
            let result: any;
            let caughtErr: unknown = null;
            let threw = false;
            try {
              result = orig.apply(this, callArgs);
            } catch (err) {
              threw = true;
              caughtErr = err;
            } finally {
              if (depth === 0) {
                lastKnownDepth.delete(tid);
              } else {
                lastKnownDepth.set(tid, depth);
              }
            }
            try {
              if (depth === 0) {
                const args: Record<string, string> = threw
                  ? {
                      provider: safeStr(callArgs[0], 64),
                      error: safeStr(caughtErr, 160),
                    }
                  : {
                      provider: safeStr(callArgs[0], 64),
                      ...summarizeLocationResult(result),
                    };
                emitEvent("location", "LocationManager.getLastKnownLocation", args);
              }
            } catch {
              // Observe-only.
            }
            if (threw) {
              throw caughtErr;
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
    }

    const currentDepth = new Map<number, number>();
    if (LocationManager.getCurrentLocation?.overloads) {
      for (const overload of LocationManager.getCurrentLocation.overloads) {
        try {
          const orig = overload;
          orig.implementation = function (...callArgs: any[]) {
            const tid = getThreadIdSafe();
            const depth = currentDepth.get(tid) ?? 0;
            currentDepth.set(tid, depth + 1);
            try {
              if (depth === 0) {
                const args: Record<string, string> = {
                  provider: safeStr(callArgs[0], 64),
                };
                if (callArgs.length >= 2 && callArgs[1] !== null && callArgs[1] !== undefined) {
                  args.request = safeStr(callArgs[1], 160);
                }
                emitEvent("location", "LocationManager.getCurrentLocation", args);
              }
            } catch {
              // Observe-only.
            }
            try {
              return orig.apply(this, callArgs);
            } finally {
              if (depth === 0) {
                currentDepth.delete(tid);
              } else {
                currentDepth.set(tid, depth);
              }
            }
          };
          registerTeardown(() => {
            orig.implementation = null;
          });
        } catch {
          // Skip incompatible overload.
        }
      }
    } else {
      emitWarning("LocationManager.getCurrentLocation unavailable on this API level.");
    }
  } catch (err) {
    emitWarning(`Failed to install LocationManager hooks: ${safeStr(err, 180)}`);
  }
}

function installFusedLocationHooks(): void {
  const clsName = "com.google.android.gms.location.FusedLocationProviderClient";
  try {
    const FusedClient = Java.use(clsName);
    const methods = [
      "getLastLocation",
      "requestLocationUpdates",
      "getCurrentLocation",
    ] as const;

    let hookedCount = 0;
    for (const methodName of methods) {
      const member = FusedClient[methodName];
      if (!member || !Array.isArray(member.overloads)) continue;
      for (const overload of member.overloads) {
        try {
          const orig = overload;
          orig.implementation = function (...callArgs: any[]) {
            try {
              const args: Record<string, string> = {
                arg_count: String(callArgs.length),
              };
              if (callArgs.length > 0 && callArgs[0] !== null && callArgs[0] !== undefined) {
                args.param0 = safeStr(callArgs[0], 160);
              }
              emitEvent("location", `FusedLocationProviderClient.${methodName}`, args);
            } catch {
              // Observe-only.
            }
            return orig.apply(this, callArgs);
          };
          registerTeardown(() => {
            orig.implementation = null;
          });
          hookedCount += 1;
        } catch {
          // Play Services 21+ defines FusedLocationProviderClient as an interface (abstract methods).
        }
      }
    }

    if (hookedCount === 0) {
      emitWarning(
        "FusedLocationProviderClient present as interface or non-hookable; Play Services location hooks skipped."
      );
    }
  } catch {
    emitWarning(
      "Google Play Services FusedLocationProviderClient not loaded; FusedLocation hooks skipped."
    );
  }
}

export function installLocationJavaHooks(): void {
  installLocationManagerHooks();
  installFusedLocationHooks();
}
