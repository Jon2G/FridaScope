export interface HookEvent {
  kind: "event";
  t: number;
  category: string;
  api: string;
  args: Record<string, string>;
}

const startedAtMs = Date.now();
// Generous IPC DoS bound only; Kotlin SecretRedactor performs redact-before-truncate to 256 chars.
const MAX_IPC_ARG_LEN = 8192;
const FLUSH_INTERVAL_MS = 100;
const MAX_BATCH_SIZE = 32;

const pendingEvents: HookEvent[] = [];
const teardownCallbacks: Array<() => void> = [];
let javaTeardownRunner: ((fn: () => void) => void) | null = null;
let flushTimer: ReturnType<typeof setInterval> | null = null;
let disposed = false;

export function elapsedSeconds(): number {
  return Math.max(0, Math.round(Date.now() - startedAtMs) / 1000);
}

export function safeStr(value: unknown, maxLen: number = MAX_IPC_ARG_LEN): string {
  try {
    if (value === null || value === undefined) return "";
    const text = String(value);
    if (text.length <= maxLen) return text;
    return text.slice(0, Math.max(8, maxLen - 3)) + "...";
  } catch {
    return "<unreadable>";
  }
}

export function flushEvents(): void {
  if (pendingEvents.length === 0) return;
  const batch = pendingEvents.splice(0, pendingEvents.length);
  try {
    send({ kind: "batch", events: batch });
  } catch {
    // Ignore IPC errors during teardown.
  }
}

export function emitEvent(
  category: string,
  api: string,
  args: Record<string, string>
): void {
  if (disposed) return;
  const safeArgs: Record<string, string> = {};
  for (const [k, v] of Object.entries(args)) {
    safeArgs[safeStr(k, 128)] = safeStr(v, MAX_IPC_ARG_LEN);
  }
  pendingEvents.push({
    kind: "event",
    t: elapsedSeconds(),
    category,
    api,
    args: safeArgs,
  });
  if (pendingEvents.length >= MAX_BATCH_SIZE) {
    flushEvents();
  }
}

export function emitWarning(message: string): void {
  if (disposed) return;
  try {
    send({ kind: "warning", message: safeStr(message, 256) });
  } catch {
    // Ignore IPC errors during teardown.
  }
}

export function setJavaTeardownRunner(runner: (fn: () => void) => void): void {
  javaTeardownRunner = runner;
}

export function registerTeardown(fn: () => void): void {
  teardownCallbacks.push(fn);
}

export function startRuntime(): void {
  if (flushTimer === null) {
    flushTimer = setInterval(() => {
      flushEvents();
    }, FLUSH_INTERVAL_MS);
  }

  recv("fridascope:dispose", () => {
    disposeAll();
  });
}

export function disposeAll(): void {
  if (disposed) return;
  disposed = true;
  if (flushTimer !== null) {
    clearInterval(flushTimer);
    flushTimer = null;
  }
  flushEvents();

  const callbacks = teardownCallbacks.splice(0, teardownCallbacks.length);
  const runCallbacks = () => {
    for (const cb of callbacks) {
      try {
        cb();
      } catch {
        // Best-effort clean restore.
      }
    }
  };

  if (callbacks.length > 0) {
    if (javaTeardownRunner !== null) {
      try {
        javaTeardownRunner(runCallbacks);
      } catch {
        runCallbacks();
      }
    } else {
      runCallbacks();
    }
  }

  try {
    Interceptor.detachAll();
  } catch {
    // Ignore if no native interceptors were attached.
  }

  try {
    send({ kind: "dispose-ack" });
  } catch {
    // Best-effort ack.
  }
}
