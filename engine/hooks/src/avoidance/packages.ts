import Java from "frida-java-bridge";
import {
  emitDetection,
  emitWarning,
  registerTeardown,
  safeStr,
} from "../common/runtime";
import { isHiddenRootPackage } from "./paths";

let cachedSelfPkg: string | null = null;
let activityThreadCls: any = null;

export function getCachedSelfPackageName(): string | null {
  return cachedSelfPkg;
}

export function setCachedSelfPackageName(pkg: string): void {
  if (pkg && pkg.length > 0 && !cachedSelfPkg) {
    cachedSelfPkg = pkg;
  }
}

export function getSelfPackageNameJava(): string | null {
  if (cachedSelfPkg !== null && cachedSelfPkg.length > 0) {
    return cachedSelfPkg;
  }
  try {
    if (activityThreadCls === null) {
      activityThreadCls = Java.use("android.app.ActivityThread");
    }
    const pkg = activityThreadCls.currentPackageName();
    if (typeof pkg === "string" && pkg.length > 0) {
      cachedSelfPkg = pkg;
      return cachedSelfPkg;
    }
  } catch {
    // ActivityThread may not be bound yet during early spawn startup.
  }
  return null;
}

function tryGetOverload(cls: any, methodName: string, sig: string[]): any | null {
  try {
    const member = cls[methodName];
    if (!member || typeof member.overload !== "function") {
      return null;
    }
    return member.overload(...sig);
  } catch {
    return null;
  }
}

export function installPackagesJavaHooks(): void {
  const targetClasses = [
    "android.app.ApplicationPackageManager",
    "android.content.pm.PackageManager",
  ];

  let pmCls: any = null;
  for (const name of targetClasses) {
    try {
      pmCls = Java.use(name);
      break;
    } catch {
      // Try next candidate.
    }
  }

  if (pmCls === null) {
    emitWarning("PackageManager class unavailable; package visibility avoidance skipped.");
    return;
  }

  let nameNotFoundCls: any = null;
  let illegalArgCls: any = null;
  let arrayListCls: any = null;
  let packageInfoCls: any = null;
  let applicationInfoCls: any = null;
  let resolveInfoCls: any = null;

  const getNameNotFoundCls = () => {
    if (nameNotFoundCls === null) {
      nameNotFoundCls = Java.use(
        "android.content.pm.PackageManager$NameNotFoundException"
      );
    }
    return nameNotFoundCls;
  };
  const getIllegalArgCls = () => {
    if (illegalArgCls === null) {
      illegalArgCls = Java.use("java.lang.IllegalArgumentException");
    }
    return illegalArgCls;
  };
  const getArrayListCls = () => {
    if (arrayListCls === null) {
      arrayListCls = Java.use("java.util.ArrayList");
    }
    return arrayListCls;
  };
  const getPackageInfoCls = () => {
    if (packageInfoCls === null) {
      packageInfoCls = Java.use("android.content.pm.PackageInfo");
    }
    return packageInfoCls;
  };
  const getApplicationInfoCls = () => {
    if (applicationInfoCls === null) {
      applicationInfoCls = Java.use("android.content.pm.ApplicationInfo");
    }
    return applicationInfoCls;
  };
  const getResolveInfoCls = () => {
    if (resolveInfoCls === null) {
      resolveInfoCls = Java.use("android.content.pm.ResolveInfo");
    }
    return resolveInfoCls;
  };

  const hookThrowNotFound = (
    methodName: string,
    signal: string,
    sigs: string[][]
  ): void => {
    for (const sig of sigs) {
      const ov = tryGetOverload(pmCls, methodName, sig);
      if (ov === null) continue;
      ov.implementation = function (pkgName: any, arg2: any) {
        let shouldHide = false;
        let pkgStr = "";
        try {
          if (typeof pkgName === "string" && pkgName.length > 0) {
            pkgStr = pkgName;
            shouldHide = isHiddenRootPackage(pkgStr, getSelfPackageNameJava());
          }
        } catch {
          shouldHide = false;
        }
        if (shouldHide) {
          emitDetection("root-probe", signal, pkgStr);
          throw getNameNotFoundCls().$new(pkgStr);
        }
        return ov.call(this, pkgName, arg2);
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    }
  };

  // 1. getPackageInfo (legacy int + API 33+ PackageInfoFlags)
  hookThrowNotFound("getPackageInfo", "PackageManager.getPackageInfo", [
    ["java.lang.String", "int"],
    ["java.lang.String", "android.content.pm.PackageManager$PackageInfoFlags"],
  ]);

  // 2. getApplicationInfo (legacy int + API 33+ ApplicationInfoFlags)
  hookThrowNotFound("getApplicationInfo", "PackageManager.getApplicationInfo", [
    ["java.lang.String", "int"],
    ["java.lang.String", "android.content.pm.PackageManager$ApplicationInfoFlags"],
  ]);

  // 3. getPackageUid (optional; legacy int + API 33+ PackageInfoFlags)
  hookThrowNotFound("getPackageUid", "PackageManager.getPackageUid", [
    ["java.lang.String", "int"],
    ["java.lang.String", "android.content.pm.PackageManager$PackageInfoFlags"],
  ]);

  // 4. getLaunchIntentForPackage(String)
  try {
    const ov = tryGetOverload(pmCls, "getLaunchIntentForPackage", [
      "java.lang.String",
    ]);
    if (ov !== null) {
      ov.implementation = function (pkgName: any) {
        try {
          if (
            typeof pkgName === "string" &&
            isHiddenRootPackage(pkgName, getSelfPackageNameJava())
          ) {
            emitDetection(
              "root-probe",
              "PackageManager.getLaunchIntentForPackage",
              pkgName
            );
            return null;
          }
        } catch {
          // Fall through cleanly.
        }
        return ov.call(this, pkgName);
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    }
  } catch {
    // Optional hook failure degrades cleanly.
  }

  // 5. resolveActivity (Intent, int) & API 33+ (Intent, ResolveInfoFlags)
  for (const sig of [
    ["android.content.Intent", "int"],
    ["android.content.Intent", "android.content.pm.PackageManager$ResolveInfoFlags"],
  ]) {
    const ov = tryGetOverload(pmCls, "resolveActivity", sig);
    if (ov === null) continue;
    ov.implementation = function (intent: any, flags: any) {
      const res = ov.call(this, intent, flags);
      if (res === null || res === undefined) return res;
      try {
        const ri = Java.cast(res, getResolveInfoCls());
        const actInfo = ri.activityInfo ? ri.activityInfo.value : null;
        const pkg = actInfo && actInfo.packageName ? actInfo.packageName.value : null;
        if (
          typeof pkg === "string" &&
          isHiddenRootPackage(pkg, getSelfPackageNameJava())
        ) {
          emitDetection("root-probe", "PackageManager.resolveActivity", pkg);
          return null;
        }
      } catch {
        // Leave original result untouched on inspection failure.
      }
      return res;
    };
    registerTeardown(() => {
      ov.implementation = null;
    });
  }

  // 6. getInstallerPackageName(String)
  try {
    const ov = tryGetOverload(pmCls, "getInstallerPackageName", [
      "java.lang.String",
    ]);
    if (ov !== null) {
      ov.implementation = function (pkgName: any) {
        let hideTarget = false;
        let pkgStr = "";
        try {
          if (typeof pkgName === "string" && pkgName.length > 0) {
            pkgStr = pkgName;
            hideTarget = isHiddenRootPackage(pkgStr, getSelfPackageNameJava());
          }
        } catch {
          hideTarget = false;
        }
        if (hideTarget) {
          emitDetection(
            "root-probe",
            "PackageManager.getInstallerPackageName",
            pkgStr
          );
          throw getIllegalArgCls().$new(`Unknown package: ${pkgStr}`);
        }
        const installer = ov.call(this, pkgName);
        try {
          if (
            typeof installer === "string" &&
            isHiddenRootPackage(installer, getSelfPackageNameJava())
          ) {
            emitDetection(
              "root-probe",
              "PackageManager.getInstallerPackageName",
              installer
            );
            return null;
          }
        } catch {
          // Return original installer on inspection error.
        }
        return installer;
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    }
  } catch {
    // Optional hook failure degrades cleanly.
  }

  // 7. getInstallSourceInfo(String) (API 30+)
  try {
    const ov = tryGetOverload(pmCls, "getInstallSourceInfo", [
      "java.lang.String",
    ]);
    if (ov !== null) {
      ov.implementation = function (pkgName: any) {
        let hideTarget = false;
        let pkgStr = "";
        try {
          if (typeof pkgName === "string" && pkgName.length > 0) {
            pkgStr = pkgName;
            hideTarget = isHiddenRootPackage(pkgStr, getSelfPackageNameJava());
          }
        } catch {
          hideTarget = false;
        }
        if (hideTarget) {
          emitDetection(
            "root-probe",
            "PackageManager.getInstallSourceInfo",
            pkgStr
          );
          throw getNameNotFoundCls().$new(pkgStr);
        }
        return ov.call(this, pkgName);
      };
      registerTeardown(() => {
        ov.implementation = null;
      });
    }
  } catch {
    // API < 30 or unavailable; ignore cleanly.
  }

  // 8. List-returning queries (always return a fresh ArrayList, never mutate in-place)
  const filterListResult = (
    list: any,
    signal: string,
    extractPkg: (item: any) => string | null
  ): any => {
    if (list === null || list === undefined) return list;
    try {
      const size = Number(list.size());
      if (!Number.isFinite(size) || size <= 0) return list;
      const selfPkg = getSelfPackageNameJava();
      const fresh = getArrayListCls().$new();
      const hiddenFound: string[] = [];
      for (let i = 0; i < size; i++) {
        const item = list.get(i);
        let pkg: string | null = null;
        try {
          pkg = extractPkg(item);
        } catch {
          pkg = null;
        }
        if (pkg !== null && isHiddenRootPackage(pkg, selfPkg)) {
          hiddenFound.push(pkg);
        } else {
          fresh.add(item);
        }
      }
      if (hiddenFound.length > 0) {
        emitDetection("root-probe", signal, hiddenFound.slice(0, 6).join(","));
        return fresh;
      }
      return list;
    } catch {
      return list;
    }
  };

  // getInstalledPackages (int & PackageInfoFlags)
  for (const sig of [
    ["int"],
    ["android.content.pm.PackageManager$PackageInfoFlags"],
  ]) {
    const ov = tryGetOverload(pmCls, "getInstalledPackages", sig);
    if (ov === null) continue;
    ov.implementation = function (flags: any) {
      const res = ov.call(this, flags);
      return filterListResult(
        res,
        "PackageManager.getInstalledPackages",
        (item) => {
          const info = Java.cast(item, getPackageInfoCls());
          const p = info.packageName ? info.packageName.value : null;
          return typeof p === "string" ? p : null;
        }
      );
    };
    registerTeardown(() => {
      ov.implementation = null;
    });
  }

  // getInstalledApplications (int & ApplicationInfoFlags)
  for (const sig of [
    ["int"],
    ["android.content.pm.PackageManager$ApplicationInfoFlags"],
  ]) {
    const ov = tryGetOverload(pmCls, "getInstalledApplications", sig);
    if (ov === null) continue;
    ov.implementation = function (flags: any) {
      const res = ov.call(this, flags);
      return filterListResult(
        res,
        "PackageManager.getInstalledApplications",
        (item) => {
          const info = Java.cast(item, getApplicationInfoCls());
          const p = info.packageName ? info.packageName.value : null;
          return typeof p === "string" ? p : null;
        }
      );
    };
    registerTeardown(() => {
      ov.implementation = null;
    });
  }

  // queryIntentActivities (Intent, int & Intent, ResolveInfoFlags)
  for (const sig of [
    ["android.content.Intent", "int"],
    ["android.content.Intent", "android.content.pm.PackageManager$ResolveInfoFlags"],
  ]) {
    const ov = tryGetOverload(pmCls, "queryIntentActivities", sig);
    if (ov === null) continue;
    ov.implementation = function (intent: any, flags: any) {
      const res = ov.call(this, intent, flags);
      return filterListResult(
        res,
        "PackageManager.queryIntentActivities",
        (item) => {
          const ri = Java.cast(item, getResolveInfoCls());
          const actInfo = ri.activityInfo ? ri.activityInfo.value : null;
          const p = actInfo && actInfo.packageName ? actInfo.packageName.value : null;
          return typeof p === "string" ? p : null;
        }
      );
    };
    registerTeardown(() => {
      ov.implementation = null;
    });
  }
}
