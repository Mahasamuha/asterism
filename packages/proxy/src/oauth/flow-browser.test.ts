import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Router } from "express";
import { createPrismaMock, getPath, startRouterApp, type RouterApp } from "../test-helpers/oauth-harness.js";
import { cookieClient } from "../test-helpers/http.js";
import { bindBrowser, bindRouter } from "../test-helpers/fix-f-bind.js";

vi.mock("../db.js", async () => ({ prisma: (await import("../test-helpers/oauth-harness.js")).createPrismaMock() }));

import { prisma } from "../db.js";
import { currentRequestContext, runWithRequestContext } from "../request-context.js";
import { clientFormTargets, isDeviceFlow, loadFlow, loadFlowByNonce, requireFlowBrowser } from "./flow-browser.js";

const db = prisma as unknown as ReturnType<typeof createPrismaMock>;
const m = (model: string, method: string) => db[model]![method]!;

const row = (over: Record<string, unknown> = {}) => ({ handle: "h1", flowRef: "ref-1", flowType: "oauth", subject: "u1", expiresAt: new Date(Date.now() + 60_000), ...over });

let app: RouterApp;
beforeAll(async () => {
  const router = Router();
  router.get("/__test/guard", async (_req, res) => {
    const flow = await loadFlow("h1");
    if (!flow) {
      res.status(404).send("no flow");
      return;
    }
    if (await requireFlowBrowser(_req, res, flow)) res.status(200).send("ok");
  });
  app = await startRouterApp(router, bindRouter);
});
afterAll(() => app.close());

beforeEach(() => {
  db.reset();
  m("authorizationRequest", "findFirst").mockResolvedValue(row());
  m("user", "findFirst").mockResolvedValue({ id: "u1" });
});

describe("loadFlow", () => {
  it.each([
    ["unknown handle", null],
    ["expired", row({ expiresAt: new Date(Date.now() - 1) })],
    ["no subject yet", row({ subject: null })],
    ["a self-login row", row({ flowType: "self_login" })],
  ])("rejects %s", async (_n, found) => {
    m("authorizationRequest", "findFirst").mockResolvedValue(found);
    expect((await getPath(app.baseUrl, "/__test/guard")).status).toBe(404);
  });
});

describe("requireFlowBrowser", () => {
  it("passes for the bound browser signed in as the subject", async () => {
    const c = cookieClient();
    await bindBrowser(app.baseUrl, c, "h1", "u1");
    expect((await getPath(app.baseUrl, "/__test/guard", c.fetch)).text).toBe("ok");
  });

  it("renders the wrong-browser page for an unbound browser or a different user", async () => {
    const unbound = await getPath(app.baseUrl, "/__test/guard", (() => cookieClient().fetch)());
    expect(unbound.status).toBe(400);
    expect(unbound.text).toContain("browser that started it");
    const other = cookieClient();
    await bindBrowser(app.baseUrl, other, "h1", "u2");
    m("user", "findFirst").mockResolvedValue({ id: "u2" });
    expect((await getPath(app.baseUrl, "/__test/guard", other.fetch)).status).toBe(400);
  });
});

describe("flow reference", () => {
  it("loadFlow records the flow's reference on the request context", async () => {
    await runWithRequestContext({ requestId: "r1" }, async () => {
      await loadFlow("h1");
      expect(currentRequestContext()?.flowRef).toBe("ref-1");
    });
  });

  it("loadFlow records it even for a flow that is not usable", async () => {
    m("authorizationRequest", "findFirst").mockResolvedValue(row({ expiresAt: new Date(Date.now() - 1) }));
    await runWithRequestContext({ requestId: "r1" }, async () => {
      expect(await loadFlow("h1")).toBeNull();
      expect(currentRequestContext()?.flowRef).toBe("ref-1");
    });
  });
});

describe("loadFlowByNonce", () => {
  it("finds the flow by its link nonce, whatever its state, and records its reference", async () => {
    const expired = row({ expiresAt: new Date(Date.now() - 1), linkNonce: "n1" });
    m("authorizationRequest", "findFirst").mockResolvedValue(expired);
    await runWithRequestContext({ requestId: "r1" }, async () => {
      expect(await loadFlowByNonce("n1")).toBe(expired);
      expect(currentRequestContext()?.flowRef).toBe("ref-1");
    });
    expect(m("authorizationRequest", "findFirst")).toHaveBeenCalledWith({ where: { linkNonce: "n1" } });
  });

  it("returns null for an unknown nonce", async () => {
    m("authorizationRequest", "findFirst").mockResolvedValue(null);
    expect(await loadFlowByNonce("nope")).toBeNull();
  });
});

describe("isDeviceFlow", () => {
  it("is true only for the device flow type", () => {
    expect(isDeviceFlow({ flowType: "device" })).toBe(true);
    expect(isDeviceFlow({ flowType: "oauth" })).toBe(false);
  });
});

describe("clientFormTargets", () => {
  it("is the redirect_uri for a browser flow and nothing for a device flow", () => {
    expect(clientFormTargets({ flowType: "oauth", redirectUri: "https://client.example.test/cb" })).toEqual(["https://client.example.test/cb"]);
    expect(clientFormTargets({ flowType: "device", redirectUri: "urn:sentinel" })).toEqual([]);
  });
});
