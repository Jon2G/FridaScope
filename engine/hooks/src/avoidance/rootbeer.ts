import Java from "frida-java-bridge";
import { emitDetection, registerTeardown, safeStr } from "../common/runtime";

const ROOTBEER_ZERO_ARG_METHODS = [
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
] as const;

export function installRootBeerJavaHooks(): void {
  let RootBeer: any;
  try {
    RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
  } catch {
    // Class not present in this application — silent no-op.
    return;
  }

  for (const methodName of ROOTBEER_ZERO_ARG_METHODS) {
    try {
      const member = RootBeer[methodName];
      if (!member || typeof member.overload !== "function") continue;
      const ov = member.overload();
      ov.implementation = function () {
        emitDetection("root-probe", `RootBeer.${methodName}`, methodName);
        return false;
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    } catch {
      // Overload unavailable on this RootBeer version.
    }
  }

  try {
    const checkForBinary = RootBeer.checkForBinary;
    if (checkForBinary && typeof checkForBinary.overload === "function") {
      const ov = checkForBinary.overload("java.lang.String");
      ov.implementation = function (filename: any) {
        const detail = safeStr(filename, 128) || "binary";
        emitDetection("root-probe", "RootBeer.checkForBinary", detail);
        return false;
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    }
  } catch {
    // Overload unavailable on this RootBeer version.
  }
}
