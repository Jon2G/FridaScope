export interface FridaScopeConfig {
  profiles?: string[];
  noiseFilter?: boolean;
  detections?: boolean;
  avoidRootDetection?: boolean;
  captureNetworkBodies?: boolean;
}

declare global {
  var __FRIDASCOPE_CONFIG__: FridaScopeConfig | undefined;

  interface NativePointer {
    isNull(): boolean;
    add(rhs: number | NativePointer): NativePointer;
    sub(rhs: number | NativePointer): NativePointer;
    and?(rhs: number | NativePointer): NativePointer;
    not(): NativePointer;
    compare(rhs: number | NativePointer): number;
    toInt32(): number;
    toUInt32(): number;
    toString(radix?: number): string;
    readU8(): number;
    readU16(): number;
    readU32(): number;
    readS32(): number;
    readUtf8String(size?: number): string | null;
    readCString(size?: number): string | null;
    readByteArray(length: number): ArrayBuffer | null;
    writeU8(value: number): NativePointer;
    writeU16(value: number): NativePointer;
    writeU32(value: number): NativePointer;
    writeS32(value: number): NativePointer;
    writeUtf8String(str: string): NativePointer;
    writeByteArray(value: ArrayBuffer | number[] | Uint8Array): NativePointer;
  }

  interface InvocationReturnValue extends NativePointer {
    replace(value: NativePointer | number): void;
  }

  interface RangeDetails {
    base: NativePointer;
    size: number;
    protection: string;
    file?: {
      path: string;
      offset?: number;
      size?: number;
    };
  }

  interface InvocationContext {
    threadId: number;
    returnAddress?: NativePointer;
    [key: string]: any;
  }

  interface InvocationListenerCallbacks {
    onEnter?: (this: InvocationContext, args: NativePointer[]) => void;
    onLeave?: (this: InvocationContext, retval: InvocationReturnValue) => void;
  }

  interface FridaModule {
    name: string;
    base?: NativePointer;
    size?: number;
    path?: string;
    findExportByName(exportName: string): NativePointer | null;
  }

  interface NativeFunctionCallable {
    (...args: any[]): any;
  }

  const NativeFunction: {
    new (
      address: NativePointer,
      retType: string,
      argTypes: readonly string[]
    ): NativeFunctionCallable;
  };

  const NativeCallback: {
    new (
      func: (...args: any[]) => any,
      retType: string,
      argTypes: readonly string[]
    ): NativePointer;
  };

  function ptr(value: string | number): NativePointer;

  const Memory: {
    alloc(size: number): NativePointer;
    allocUtf8String(str: string): NativePointer;
  };

  const Interceptor: {
    attach(target: NativePointer, callbacks: InvocationListenerCallbacks): { detach(): void };
    detachAll(): void;
  };

  const Process: {
    id: number;
    getCurrentThreadId(): number;
    findModuleByName(name: string): FridaModule | null;
    findRangeByAddress?(address: NativePointer): RangeDetails | null;
    enumerateModules?(): FridaModule[];
    enumerateRanges?(protection: string): RangeDetails[];
  };

  const Cloak:
    | {
        hasRangeContaining?(address: NativePointer): boolean;
      }
    | undefined;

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
