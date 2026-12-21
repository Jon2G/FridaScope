export interface FridaScopeConfig {
  profiles?: string[];
  noiseFilter?: boolean;
  detections?: boolean;
}

declare global {
  var __FRIDASCOPE_CONFIG__: FridaScopeConfig | undefined;

  interface NativePointer {
    isNull(): boolean;
    add(rhs: number | NativePointer): NativePointer;
    sub(rhs: number | NativePointer): NativePointer;
    compare(rhs: number | NativePointer): number;
    toInt32(): number;
    toUInt32(): number;
    toString(radix?: number): string;
    readU8(): number;
    readU16(): number;
    readU32(): number;
    readUtf8String(size?: number): string | null;
    readCString(size?: number): string | null;
    readByteArray(length: number): ArrayBuffer | null;
  }

  interface RangeDetails {
    base: NativePointer;
    size: number;
    protection: string;
  }

  interface InvocationContext {
    threadId: number;
    [key: string]: any;
  }

  interface InvocationListenerCallbacks {
    onEnter?: (this: InvocationContext, args: NativePointer[]) => void;
    onLeave?: (this: InvocationContext, retval: NativePointer) => void;
  }

  interface FridaModule {
    name: string;
    findExportByName(exportName: string): NativePointer | null;
  }

  const Interceptor: {
    attach(target: NativePointer, callbacks: InvocationListenerCallbacks): { detach(): void };
    detachAll(): void;
  };

  const Process: {
    id: number;
    getCurrentThreadId(): number;
    findModuleByName(name: string): FridaModule | null;
    findRangeByAddress?(address: NativePointer): RangeDetails | null;
  };

  const Module: {
    findGlobalExportByName?: (exportName: string) => NativePointer | null;
    findExportByName?: (moduleName: string | null, exportName: string) => NativePointer | null;
  };

  function send(message: unknown, data?: ArrayBuffer | number[] | null): void;
  function recv(
    type: string,
    callback: (message: Record<string, unknown>, data: ArrayBuffer | null) => void
  ): void;

  const rpc: {
    exports: Record<string, (...args: any[]) => any>;
  };
}
