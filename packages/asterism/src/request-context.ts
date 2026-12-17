import { AsyncLocalStorage } from "node:async_hooks";

export interface RequestContext {
  requestId: string;
  /** Set by flow code once a login/consent/device flow is known; lets support join log lines of one flow. */
  flowRef?: string;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Runs `fn` (and everything it starts, async included) with `ctx` as the current request context. */
export function runWithRequestContext<T>(ctx: RequestContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function currentRequestContext(): RequestContext | undefined {
  return storage.getStore();
}

/** Tags the current request's log lines with a flow reference. No-op outside a request. */
export function setFlowRef(flowRef: string): void {
  const store = storage.getStore();
  if (store) store.flowRef = flowRef;
}
