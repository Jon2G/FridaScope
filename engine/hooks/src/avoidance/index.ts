import type { FileOpenObserver } from "../profiles/file";
import { installCommandsJavaHooks, installCommandsNativeHooks } from "./commands";
import { installFilesystemJavaHooks, installFilesystemNativeHooks } from "./filesystem";
import { installPackagesJavaHooks } from "./packages";
import {
  installProcMaskingNativeHooks,
  setProcMaskingArmed,
} from "./proc_masking";
import { installPropertiesJavaHooks, installPropertiesNativeHooks } from "./properties";
import { installRootBeerJavaHooks } from "./rootbeer";

export { setProcMaskingArmed };

export function installRootAvoidanceNativeHooks(options?: {
  fileOpenObserver?: FileOpenObserver;
}): void {
  installFilesystemNativeHooks();
  installPropertiesNativeHooks();
  installProcMaskingNativeHooks({ fileOpenObserver: options?.fileOpenObserver });
  installCommandsNativeHooks();
}

export function installRootAvoidanceJavaHooks(): void {
  installFilesystemJavaHooks();
  installPropertiesJavaHooks();
  installPackagesJavaHooks();
  installCommandsJavaHooks();
  installRootBeerJavaHooks();
}
