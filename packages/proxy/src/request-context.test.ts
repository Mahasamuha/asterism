import { describe, expect, it } from "vitest";
import { currentRequestContext, runWithRequestContext, setFlowRef } from "./request-context.js";

describe("request context", () => {
  it("is empty outside a context, and setFlowRef is a no-op there", () => {
    expect(currentRequestContext()).toBeUndefined();
    expect(() => setFlowRef("flow-1")).not.toThrow();
    expect(currentRequestContext()).toBeUndefined();
  });

  it("is visible across awaits and timers", async () => {
    await runWithRequestContext({ requestId: "req-1" }, async () => {
      await new Promise((r) => setTimeout(r, 1));
      await Promise.resolve();
      expect(currentRequestContext()?.requestId).toBe("req-1");
    });
  });

  it("setFlowRef mutates the current store only", async () => {
    await runWithRequestContext({ requestId: "a" }, async () => {
      setFlowRef("flow-a");
      await Promise.resolve();
      expect(currentRequestContext()).toEqual({ requestId: "a", flowRef: "flow-a" });
    });
    await runWithRequestContext({ requestId: "b" }, async () => {
      expect(currentRequestContext()).toEqual({ requestId: "b" });
    });
  });
});

describe("request context through Express", () => {
  it("survives next() into a later async handler", async () => {
    const { default: express } = await import("express");
    const app = express();
    app.use((_req, _res, next) => runWithRequestContext({ requestId: "req-x" }, () => next()));
    app.get("/", async (_req, res) => {
      await new Promise((r) => setTimeout(r, 1));
      res.json({ seen: currentRequestContext()?.requestId });
    });
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((r) => server.once("listening", r));
    try {
      const { port } = server.address() as { port: number };
      const body = (await (await fetch(`http://127.0.0.1:${port}/`)).json()) as { seen: string };
      expect(body.seen).toBe("req-x");
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });
});
