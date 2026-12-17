import { createHash, randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Router } from "express";
import { RESOURCE, REDIRECT_URI, createPrismaMock, fakeResourceRegistry, getPath, postForm, startRouterApp, type RouterApp } from "../test-helpers/oauth-harness.js";
import { cookieClient, csrfFrom, type CookieClient } from "../test-helpers/http.js";
import { bindBrowser, bindRouter } from "../test-helpers/fix-f-bind.js";
import { metaRefreshUrl } from "../test-helpers/link-redirect.js";

vi.mock("../db.js", async () => ({ prisma: (await import("../test-helpers/oauth-harness.js")).createPrismaMock() }));
vi.mock("../metrics.js", () => ({ incrementCounter: vi.fn() }));

// Link state is stubbed as "state.<sub>.<resource>.<jti>"; the real signing is covered in signing-keys.test.ts.
vi.mock("../crypto/signing-keys.js", () => ({
  signLinkState: vi.fn(async (c: { sub: string; resource: string; jti: string; ttlMs: number }) => `state.${c.sub}.${c.resource}.${c.jti}`),
  verifyOwnLinkState: vi.fn(async (state: string) => {
    const m = /^state\.([^.]+)\.(.+)\.([^.]+)$/.exec(state);
    if (!m) throw new Error("invalid");
    return { sub: m[1], resource: m[2], jti: m[3] };
  }),
}));

// Real cookies, but with the max age bindFlow is given observable.
vi.mock("../identity/flow-binding.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../identity/flow-binding.js")>();
  return { ...actual, bindFlow: vi.fn(actual.bindFlow) };
});

// One server whose link settings the tests change.
const linkSettings: { linkUrl: string | null; linkPolicy: "required" | "optional"; releaseClaims: string[] } = { linkUrl: "https://backend.example.test/link?tenant=a", linkPolicy: "required", releaseClaims: [] };
vi.mock("../identity/released-claims.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../identity/released-claims.js")>()), loadReleasedClaims: vi.fn(async () => ({})) }));
vi.mock("../resource-registry.js", async () => {
  const base = (await import("../test-helpers/oauth-harness.js")).fakeResourceRegistry();
  return { ...base, lookupResourceServer: (id: string) => { const s = base.lookupResourceServer(id); return s ? { ...s, ...linkSettings } : s; } };
});

import { prisma } from "../db.js";
import { incrementCounter } from "../metrics.js";
import { signLinkState } from "../crypto/signing-keys.js";
import { bindFlow } from "../identity/flow-binding.js";
import { createLinkRouter, beginLink, hasLinkUrl, LINK_STATE_TTL_MS } from "./link.js";
import { logger } from "../logger.js";
import { loadReleasedClaims } from "../identity/released-claims.js";

const db = prisma as unknown as ReturnType<typeof createPrismaMock>;
const m = (model: string, method: string) => db[model]![method]!;
const counter = vi.mocked(incrementCounter);
const signSpy = vi.mocked(signLinkState);
const bindSpy = vi.mocked(bindFlow);
void fakeResourceRegistry;

const complete = vi.fn(async (res: { status: (n: number) => { send: (s: string) => void } }) => { res.status(200).send("completed"); });
const deny = vi.fn(async (res: { status: (n: number) => { send: (s: string) => void } }) => { res.status(200).send("denied"); });

let app: RouterApp;
beforeAll(async () => {
  const router = Router();
  router.use((_req, res, next) => { res.locals["requestReference"] = "REQ-123"; next(); });
  router.use(createLinkRouter({ complete: complete as never, deny: deny as never }));
  // Test-only: begin a link for the stored flow, as the consent step will.
  router.get("/__test/begin", async (req, res) => {
    const row = row_ as Record<string, unknown>;
    const server = (await import("../resource-registry.js")).lookupResourceServer(RESOURCE);
    await beginLink(req, res, row as never, server as never);
  });
  app = await startRouterApp(router, bindRouter);
});
afterAll(() => app.close());

/** The flow row the mocked table holds; the link nonce on it is what updateMany sets. */
let row_: Record<string, unknown>;
const NONCE = "nonce-1";
const stateFor = (over: { sub?: string; resource?: string; jti?: string } = {}) => `state.${over.sub ?? "u1"}.${over.resource ?? RESOURCE}.${over.jti ?? NONCE}`;

beforeEach(() => {
  db.reset();
  counter.mockClear();
  signSpy.mockClear();
  bindSpy.mockClear();
  complete.mockClear();
  deny.mockClear();
  linkSettings.linkUrl = "https://backend.example.test/link?tenant=a";
  linkSettings.linkPolicy = "required";
  linkSettings.releaseClaims = [];
  vi.mocked(loadReleasedClaims).mockClear();
  row_ = {
    handle: "secret-handle-h1", flowRef: "ref1", clientId: "https://client.example.test/client.json", resource: RESOURCE, scopes: ["read"], redirectUri: REDIRECT_URI,
    state: "st", flowType: "oauth", subject: "u1", requireFreshLogin: false, approvedAt: new Date(), shownClaims: [], linkNonce: NONCE, expiresAt: new Date(Date.now() + 60_000), createdAt: new Date(),
  };
  m("authorizationRequest", "findFirst").mockImplementation(async ({ where }: { where: { handle?: string; linkNonce?: string; linkCodeHash?: string } }) => {
    if (where.linkNonce !== undefined) return row_["linkNonce"] === where.linkNonce ? row_ : null;
    if (where.linkCodeHash !== undefined) return row_["linkCodeHash"] === where.linkCodeHash ? { ...row_ } : null; // a copy, as a real read returns
    return row_;
  });
  m("authorizationRequest", "updateMany").mockImplementation(async ({ where, data }: { where: { linkNonce?: string; linkCodeHash?: string; linkCodeExpiresAt?: { gt: Date } }; data: Record<string, unknown> }) => {
    if (where.linkNonce !== undefined && row_["linkNonce"] !== where.linkNonce) return { count: 0 };
    if (where.linkCodeHash !== undefined && row_["linkCodeHash"] !== where.linkCodeHash) return { count: 0 };
    if (where.linkCodeExpiresAt && !((row_["linkCodeExpiresAt"] as Date | null) && (row_["linkCodeExpiresAt"] as Date) > where.linkCodeExpiresAt.gt)) return { count: 0 };
    Object.assign(row_, data);
    return { count: 1 };
  });
  m("deviceCode", "findFirst").mockResolvedValue(null);
  m("user", "findFirst").mockResolvedValue({ id: "u1" });
});

const expiresAt_ = (row: Record<string, unknown>) => (row["expiresAt"] as Date).getTime();
const FLOW = "secret-handle-h1";
async function bound(userId = "u1"): Promise<CookieClient> {
  const c = cookieClient();
  await bindBrowser(app.baseUrl, c, FLOW, userId);
  return c;
}
const ret = (client: CookieClient, query: Record<string, string>) => getPath(app.baseUrl, `/oauth/link/return?${new URLSearchParams(query).toString()}`, client.fetch);

describe("beginLink", () => {
  it("renders the no-store link-redirect page: meta refresh and Continue link to linkUrl with the state, its query kept, and sets the nonce and approvedAt", async () => {
    row_["approvedAt"] = null;
    row_["linkNonce"] = null;
    const r = await getPath(app.baseUrl, "/__test/begin");
    expect(r.status).toBe(200);
    expect(r.headers.get("location")).toBeNull();
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.text).toContain("Continuing to Test MCP to link your account");
    const target = metaRefreshUrl(r.text);
    expect(r.text).toContain(`<a class="maha-focus maha-button" href="${target.replaceAll("&", "&amp;")}">Continue</a>`);
    // A spinner while the refresh runs; Continue sits in the fallback block CSS reveals after a delay.
    expect(r.text).toContain('class="maha-spinner link-redirect-spinner" role="status"');
    expect(r.text).toMatch(/<div class="link-redirect-fallback">\s*<p class="actions"><a class="maha-focus maha-button"/);
    const loc = new URL(target);
    expect(loc.origin + loc.pathname).toBe("https://backend.example.test/link");
    expect(loc.searchParams.get("tenant")).toBe("a");
    const state = loc.searchParams.get("state")!;
    const jti = state.split(".").pop()!;
    expect(row_["linkNonce"]).toBe(jti);
    expect(row_["approvedAt"]).toBeInstanceOf(Date);
    expect(signSpy).toHaveBeenCalledTimes(1);
    const signed = signSpy.mock.calls[0]![0];
    expect(signed).toEqual({ sub: "u1", resource: RESOURCE, jti: row_["linkNonce"], ttlMs: expect.any(Number) });
    expect(signed.ttlMs).toBeGreaterThan(LINK_STATE_TTL_MS - 5_000);
    expect(signed.ttlMs).toBeLessThanOrEqual(LINK_STATE_TTL_MS);
    expect(m("authorizationRequest", "updateMany")).toHaveBeenCalledWith({
      where: { handle: FLOW, expiresAt: { gt: expect.any(Date) } },
      data: expect.objectContaining({ linkNonce: jti }),
    });
    const bindMaxAge = bindSpy.mock.calls[0]![3]!;
    expect(Math.abs(bindMaxAge - (expiresAt_(row_) - Date.now()))).toBeLessThan(2_000);
    const expiresAt = (row_["expiresAt"] as Date).getTime();
    expect(expiresAt).toBeGreaterThan(Date.now() + LINK_STATE_TTL_MS - 5_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + LINK_STATE_TTL_MS);
  });

  it("never extends a device flow's request past the device code's expiry", async () => {
    row_["flowType"] = "device";
    row_["state"] = "ABCD2345";
    const deviceExpiry = new Date(Date.now() + 90_000);
    m("deviceCode", "findFirst").mockResolvedValue({ expiresAt: deviceExpiry });
    const r = await getPath(app.baseUrl, "/__test/begin");
    expect(r.status).toBe(200);
    expect(row_["expiresAt"]).toEqual(deviceExpiry);
    expect(Math.abs(signSpy.mock.calls[0]![0].ttlMs - 90_000)).toBeLessThan(5_000);
    expect(Math.abs(bindSpy.mock.calls[0]![3]! - 90_000)).toBeLessThan(2_000);
  });

  it("errors, updates nothing and does not redirect when the request is past its 60 minute life", async () => {
    row_["createdAt"] = new Date(Date.now() - 61 * 60_000);
    const r = await getPath(app.baseUrl, "/__test/begin");
    expect(r.status).toBe(400);
    expect(r.headers.get("location")).toBeNull();
    expect(m("authorizationRequest", "updateMany")).not.toHaveBeenCalled();
  });

  it("errors the same way when the device code's expiry is already past, or the code is gone", async () => {
    row_["flowType"] = "device";
    row_["state"] = "ABCD2345";
    m("deviceCode", "findFirst").mockResolvedValue({ expiresAt: new Date(Date.now() - 1_000) });
    const past = await getPath(app.baseUrl, "/__test/begin");
    m("deviceCode", "findFirst").mockResolvedValue(null);
    const gone = await getPath(app.baseUrl, "/__test/begin");
    for (const r of [past, gone]) {
      expect(r.status).toBe(400);
      expect(r.text).toContain("already been used or has expired");
      expect(r.headers.get("location")).toBeNull();
    }
    expect(m("authorizationRequest", "updateMany")).not.toHaveBeenCalled();
  });

  it("keeps the original approvedAt on a later link attempt", async () => {
    const approvedAt = new Date(Date.now() - 5 * 60_000);
    row_["approvedAt"] = approvedAt;
    await getPath(app.baseUrl, "/__test/begin");
    expect(row_["approvedAt"]).toEqual(approvedAt);
  });

  it("re-issues the flow-binding cookie to last at least as long as the request's remaining life", async () => {
    const client = await bound();
    const r = await getPath(app.baseUrl, "/__test/begin", client.fetch);
    const maxAge = Number(/flow_binding=[^;]*;[^]*?Max-Age=(\d+)/i.exec(r.headers.get("set-cookie") ?? "")?.[1]);
    const remainingMs = (row_["expiresAt"] as Date).getTime() - Date.now();
    expect(maxAge * 1000).toBeGreaterThanOrEqual(remainingMs - 2_000);
  });

  it("caps the request's total lifetime at 60 minutes from creation", async () => {
    const createdAt = new Date(Date.now() - 55 * 60_000);
    row_["createdAt"] = createdAt;
    await getPath(app.baseUrl, "/__test/begin");
    expect(row_["expiresAt"]).toEqual(new Date(createdAt.getTime() + 60 * 60_000));
    expect(Math.abs(signSpy.mock.calls[0]![0].ttlMs - 300_000)).toBeLessThan(5_000);
  });

  it("renders the request-used error when no row is updated", async () => {
    m("authorizationRequest", "updateMany").mockResolvedValue({ count: 0 });
    const r = await getPath(app.baseUrl, "/__test/begin");
    expect(r.status).toBe(400);
    expect(r.text).toContain("already been used or has expired");
  });

  it("hasLinkUrl narrows on a non-empty linkUrl only", () => {
    expect(hasLinkUrl({ linkUrl: "https://backend.example.test/link" } as never)).toBe(true);
    expect(hasLinkUrl({ linkUrl: null } as never)).toBe(false);
    expect(hasLinkUrl({ linkUrl: "" } as never)).toBe(false);
  });
});

describe("GET /oauth/link/return", () => {
  it("rejects an invalid state", async () => {
    const r = await ret(await bound(), { state: "garbage", outcome: "linked" });
    expect(r.status).toBe(400);
    expect(r.text).toContain("expired or is invalid");
    expect(complete).not.toHaveBeenCalled();
  });

  it("rejects a missing state", async () => {
    expect((await ret(await bound(), { outcome: "linked" })).status).toBe(400);
  });

  it("rejects an unknown nonce", async () => {
    const r = await ret(await bound(), { state: stateFor({ jti: "other" }), outcome: "linked" });
    expect(r.status).toBe(400);
    expect(complete).not.toHaveBeenCalled();
  });

  it.each([
    ["subject", { sub: "u2" }],
    ["resource", { resource: "https://other.example.test" }],
  ])("rejects a state whose %s differs from the flow", async (_n, over) => {
    const r = await ret(await bound(), { state: stateFor(over), outcome: "linked" });
    expect(r.status).toBe(400);
    expect(complete).not.toHaveBeenCalled();
    expect(row_["linkNonce"]).toBe(NONCE);
  });

  it("rejects a flow that is expired or was never approved", async () => {
    row_["expiresAt"] = new Date(Date.now() - 1);
    expect((await ret(await bound(), { state: stateFor(), outcome: "linked" })).status).toBe(400);
    row_["expiresAt"] = new Date(Date.now() + 60_000);
    row_["approvedAt"] = null;
    expect((await ret(await bound(), { state: stateFor(), outcome: "linked" })).status).toBe(400);
    expect(complete).not.toHaveBeenCalled();
  });

  it("rejects the wrong browser without spending the nonce", async () => {
    const r = await ret(cookieClient(), { state: stateFor(), outcome: "linked" });
    expect(r.status).toBe(400);
    expect(r.text).toContain("browser that started it");
    expect(row_["linkNonce"]).toBe(NONCE);
  });

  it("loses the race for the nonce: findFirst finds the row, the claim updates nothing -> 400 and no completion", async () => {
    m("authorizationRequest", "updateMany").mockResolvedValue({ count: 0 });
    const r = await ret(await bound(), { state: stateFor(), outcome: "linked" });
    expect(r.status).toBe(400);
    expect(r.text).toContain("expired or is invalid");
    expect(complete).not.toHaveBeenCalled();
    expect(counter).not.toHaveBeenCalled();
  });

  it("rejects a replay of the same state", async () => {
    const client = await bound();
    expect((await ret(client, { state: stateFor(), outcome: "linked" })).status).toBe(200);
    const second = await ret(client, { state: stateFor(), outcome: "linked" });
    expect(second.status).toBe(400);
    expect(complete).toHaveBeenCalledTimes(1);
  });

  it("completes once on outcome=linked", async () => {
    const r = await ret(await bound(), { state: stateFor(), outcome: "linked" });
    expect(r.text).toBe("completed");
    expect(complete).toHaveBeenCalledTimes(1);
    expect(deny).not.toHaveBeenCalled();
    expect(row_["linkNonce"]).toBeNull();
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "linked" });
  });

  it.each(["cancelled", "error", "bogus", ""])("shows the interstitial for outcome=%j", async (outcome) => {
    const r = await ret(await bound(), { state: stateFor(), outcome });
    expect(r.status).toBe(200);
    expect(r.text).toContain("account didn't finish");
    expect(r.text).toContain("Test MCP");
    expect(r.text).toContain("REQ-123");
    expect(complete).not.toHaveBeenCalled();
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: outcome === "cancelled" ? "cancelled" : "error" });
  });

  it("words the interstitial by outcome", async () => {
    expect((await ret(await bound(), { state: stateFor(), outcome: "cancelled" })).text).toContain("You cancelled linking.");
    row_["linkNonce"] = NONCE;
    expect((await ret(await bound(), { state: stateFor(), outcome: "error" })).text).toContain("Test MCP couldn&#39;t complete linking.");
  });

  it("offers continue only when the policy is optional", async () => {
    const required = await ret(await bound(), { state: stateFor(), outcome: "error" });
    expect(required.text).not.toContain("/oauth/link/continue");
    row_["linkNonce"] = NONCE;
    linkSettings.linkPolicy = "optional";
    const optional = await ret(await bound(), { state: stateFor(), outcome: "error" });
    expect(optional.text).toContain("/oauth/link/continue");
  });

  it("widens form-action to the client redirect only, never the link URL", async () => {
    const r = await ret(await bound(), { state: stateFor(), outcome: "error" });
    const csp = r.headers.get("content-security-policy")!;
    expect(csp).toContain("form-action 'self' https://client.example.test;");
    expect(csp).not.toContain("backend.example.test");
  });

  it("leaves form-action alone for a device flow", async () => {
    row_["flowType"] = "device";
    row_["state"] = "ABCD2345";
    const r = await ret(await bound(), { state: stateFor(), outcome: "error" });
    expect(r.status).toBe(200);
    expect(r.headers.get("content-security-policy")).toBeNull();
  });

  it("claims the nonce with exactly the handle and the nonce", async () => {
    await ret(await bound(), { state: stateFor(), outcome: "linked" });
    expect(m("authorizationRequest", "updateMany")).toHaveBeenCalledWith({ where: { handle: FLOW, linkNonce: NONCE }, data: { linkNonce: null } });
  });

  it("carries the flow handle in a hidden field for the POSTs", async () => {
    const r = await ret(await bound(), { state: stateFor(), outcome: "error" });
    expect(r.text).toContain(`<input type="hidden" name="flow" value="${FLOW}">`);
  });

  it("logs error_description but never renders it", async () => {
    const warn = vi.spyOn(logger, "warn");
    const desc = "bad password for bob\u0007<script>alert(1)</script>" + "x".repeat(500);
    const r = await ret(await bound(), { state: stateFor(), outcome: "error", error_description: desc });
    expect(r.text).not.toContain("bad password");
    expect(r.text).not.toContain("<script>alert");
    const logged = JSON.stringify(warn.mock.calls);
    expect(logged).toContain("bad password for bob");
    expect(logged).not.toContain("\\u0007");
    expect(logged).not.toContain("x".repeat(250));
    expect(logged).not.toContain(FLOW);
    warn.mockRestore();
  });

  it("errors when the server's link URL was removed meanwhile", async () => {
    linkSettings.linkUrl = null;
    const r = await ret(await bound(), { state: stateFor(), outcome: "error" });
    expect(r.status).toBe(400);
    expect(r.text).toContain("no longer available");
  });
});

describe("interstitial POSTs", () => {
  /** Lands on the interstitial (nonce spent) and returns the client plus the page's CSRF token. */
  async function atInterstitial() {
    const client = await bound();
    const page = await ret(client, { state: stateFor(), outcome: "error" });
    expect(page.status).toBe(200);
    return { client, csrf: csrfFrom(page.text) };
  }
  const post = (client: CookieClient, action: string, fields: Record<string, string>) => postForm(app.baseUrl, `/oauth/link/${action}`, { flow: FLOW, ...fields }, client.fetch);

  it("the page never carries the handle in anything but the hidden flow field", async () => {
    const client = await bound();
    const page = await ret(client, { state: stateFor(), outcome: "error" });
    const withoutFields = page.text.replace(/<input type="hidden" name="flow" value="[^"]*">/g, "");
    expect(withoutFields).not.toContain(FLOW);
  });

  it.each(["retry", "cancel", "continue"])("%s rejects a missing or wrong CSRF token", async (action) => {
    linkSettings.linkPolicy = "optional";
    const { client } = await atInterstitial();
    expect((await post(client, action, {})).status).toBe(403);
    expect((await post(client, action, { csrf_token: "0".repeat(64) })).status).toBe(403);
    expect(complete).not.toHaveBeenCalled();
    expect(deny).not.toHaveBeenCalled();
  });

  it("rejects a POST while a link step is still outstanding", async () => {
    const client = await bound();
    // Token for this flow, taken from a page rendered earlier; the nonce is then set again by a new link.
    const page = await ret(client, { state: stateFor(), outcome: "error" });
    const csrf = csrfFrom(page.text);
    row_["linkNonce"] = "outstanding";
    const r = await post(client, "retry", { csrf_token: csrf });
    expect(r.status).toBe(400);
    expect(r.text).toContain("not waiting");
    expect(row_["linkNonce"]).toBe("outstanding");
  });

  it("rejects the wrong browser", async () => {
    const { csrf } = await atInterstitial();
    expect((await post(cookieClient(), "cancel", { csrf_token: csrf })).status).toBe(400);
    expect(deny).not.toHaveBeenCalled();
  });

  it("cancel denies", async () => {
    const { client, csrf } = await atInterstitial();
    const r = await post(client, "cancel", { csrf_token: csrf });
    expect(r.text).toBe("denied");
    expect(deny).toHaveBeenCalledTimes(1);
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "denied" });
  });

  it("continue is refused when linking is required", async () => {
    const { client, csrf } = await atInterstitial();
    const r = await post(client, "continue", { csrf_token: csrf });
    expect(r.status).toBe(403);
    expect(complete).not.toHaveBeenCalled();
  });

  it("continue completes when linking is optional", async () => {
    linkSettings.linkPolicy = "optional";
    const { client, csrf } = await atInterstitial();
    const r = await post(client, "continue", { csrf_token: csrf });
    expect(r.text).toBe("completed");
    expect(complete).toHaveBeenCalledTimes(1);
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "continued" });
  });

  it("retry issues a new nonce and answers with the redirect page to the link URL with a fresh state", async () => {
    const { client, csrf } = await atInterstitial();
    const r = await post(client, "retry", { csrf_token: csrf });
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toBe("no-store");
    const loc = new URL(metaRefreshUrl(r.text));
    expect(loc.origin).toBe("https://backend.example.test");
    const jti = loc.searchParams.get("state")!.split(".").pop()!;
    expect(jti).not.toBe(NONCE);
    expect(row_["linkNonce"]).toBe(jti);
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "retried" });
  });

  it("a POST whose flow was never approved is refused as not waiting", async () => {
    const { client, csrf } = await atInterstitial();
    row_["approvedAt"] = null;
    const r = await post(client, "cancel", { csrf_token: csrf });
    expect(r.status).toBe(400);
    expect(r.text).toContain("not waiting");
    expect(deny).not.toHaveBeenCalled();
  });

  it("continue is refused when the policy turned from optional to required after the page was shown", async () => {
    linkSettings.linkPolicy = "optional";
    const { client, csrf } = await atInterstitial();
    linkSettings.linkPolicy = "required";
    const r = await post(client, "continue", { csrf_token: csrf });
    expect(r.status).toBe(403);
    expect(complete).not.toHaveBeenCalled();
  });

  it("retry is refused with the no-link message when the link URL was removed after the page was shown", async () => {
    const { client, csrf } = await atInterstitial();
    m("authorizationRequest", "updateMany").mockClear();
    linkSettings.linkUrl = null;
    const r = await post(client, "retry", { csrf_token: csrf });
    expect(r.status).toBe(400);
    expect(r.text).toContain("no longer available");
    expect(m("authorizationRequest", "updateMany")).not.toHaveBeenCalled();
  });

  it("retry keeps the original approvedAt", async () => {
    const approvedAt = new Date(Date.now() - 3 * 60_000);
    row_["approvedAt"] = approvedAt;
    const { client, csrf } = await atInterstitial();
    await post(client, "retry", { csrf_token: csrf });
    expect(row_["approvedAt"]).toEqual(approvedAt);
  });

  it("retry on a device flow whose device code is gone: error, nothing updated", async () => {
    row_["flowType"] = "device";
    row_["state"] = "ABCD2345";
    const { client, csrf } = await atInterstitial();
    m("deviceCode", "findFirst").mockResolvedValue(null);
    m("authorizationRequest", "updateMany").mockClear();
    const r = await post(client, "retry", { csrf_token: csrf });
    expect(r.status).toBe(400);
    expect(r.text).toContain("already been used or has expired");
    expect(m("authorizationRequest", "updateMany")).not.toHaveBeenCalled();
  });

  it("retry on a device flow is capped by the device code's expiry", async () => {
    row_["flowType"] = "device";
    row_["state"] = "ABCD2345";
    const deviceExpiry = new Date(Date.now() + 120_000);
    m("deviceCode", "findFirst").mockResolvedValue({ expiresAt: deviceExpiry });
    const { client, csrf } = await atInterstitial();
    const r = await post(client, "retry", { csrf_token: csrf });
    expect(r.status).toBe(200);
    expect(row_["expiresAt"]).toEqual(deviceExpiry);
  });
});

const challengeOf = (verifier: string) => createHash("sha256").update(verifier).digest("base64url");
const newVerifier = () => randomBytes(32).toString("base64url");
const sha = (v: string) => createHash("sha256").update(v).digest("hex");

describe("GET /oauth/link/confirm", () => {
  const verifier = newVerifier();
  const confirmQuery = (over: Record<string, string> = {}) => new URLSearchParams({ state: stateFor(), code_challenge: challengeOf(verifier), code_challenge_method: "S256", ...over }).toString();
  const confirm = (client: CookieClient, over: Record<string, string> = {}) => getPath(app.baseUrl, `/oauth/link/confirm?${confirmQuery(over)}`, client.fetch);
  const noCodeStored = () => expect(row_["linkCodeHash"]).toBeUndefined();

  it("stores the code's hash, the challenge and a 2 minute expiry, and redirects to the link URL with the code and no state", async () => {
    const r = await confirm(await bound());
    expect(m("authorizationRequest", "updateMany")).toHaveBeenCalledWith({
      where: { handle: FLOW, linkNonce: NONCE, expiresAt: { gt: expect.any(Date) } },
      data: expect.objectContaining({ linkCodeChallenge: challengeOf(verifier) }),
    });
    expect(r.status).toBe(302);
    const loc = new URL(r.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe("https://backend.example.test/link");
    expect(loc.searchParams.get("tenant")).toBe("a");
    expect(loc.searchParams.has("state")).toBe(false);
    const code = loc.searchParams.get("code")!;
    expect(code).toMatch(/^[0-9a-f]{64}$/);
    expect(row_["linkCodeHash"]).toBe(sha(code));
    expect(row_["linkCodeChallenge"]).toBe(challengeOf(verifier));
    const expiresAt = (row_["linkCodeExpiresAt"] as Date).getTime();
    expect(expiresAt).toBeGreaterThan(Date.now() + 115_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 120_000);
    expect(row_["linkNonce"]).toBe(NONCE);
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "confirmed" });
  });

  it("drops a state parameter already on the link URL", async () => {
    linkSettings.linkUrl = "https://backend.example.test/link?state=stale&tenant=a";
    const loc = new URL((await confirm(await bound())).headers.get("location")!);
    expect(loc.searchParams.has("state")).toBe(false);
    expect(loc.searchParams.get("tenant")).toBe("a");
  });

  it("a newer confirm replaces the older code", async () => {
    const client = await bound();
    const first = new URL((await confirm(client)).headers.get("location")!).searchParams.get("code")!;
    const second = new URL((await confirm(client)).headers.get("location")!).searchParams.get("code")!;
    expect(row_["linkCodeHash"]).toBe(sha(second));
    expect(row_["linkCodeHash"]).not.toBe(sha(first));
  });

  it("refuses a browser without the flow cookie (the forwarded-link attack): no code is stored", async () => {
    const r = await confirm(cookieClient());
    expect(r.status).toBe(400);
    expect(r.text).toContain("browser that started it");
    expect(r.headers.get("location")).toBeNull();
    noCodeStored();
  });

  it("refuses a browser signed in as someone else", async () => {
    m("user", "findFirst").mockImplementation(async ({ where }: { where: { id: string } }) => ({ id: where.id }));
    const r = await confirm(await bound("attacker"));
    expect(r.status).toBe(400);
    expect(r.headers.get("location")).toBeNull();
    noCodeStored();
  });

  it("rejects a bad state", async () => {
    const r = await confirm(await bound(), { state: "garbage" });
    expect(r.status).toBe(400);
    expect(r.text).toContain("expired or is invalid");
    noCodeStored();
  });

  it.each([
    ["subject", { sub: "u2" }],
    ["resource", { resource: "https://other.example.test" }],
  ])("rejects a state whose %s differs from the flow", async (_n, over) => {
    const r = await confirm(await bound(), { state: stateFor(over) });
    expect(r.status).toBe(400);
    noCodeStored();
  });

  it("rejects a flow that was never approved or is expired", async () => {
    row_["approvedAt"] = null;
    expect((await confirm(await bound())).status).toBe(400);
    row_["approvedAt"] = new Date();
    row_["expiresAt"] = new Date(Date.now() - 1);
    expect((await confirm(await bound())).status).toBe(400);
    noCodeStored();
  });

  it.each([
    ["a missing challenge", { code_challenge: "" }],
    ["a short challenge", { code_challenge: "abc" }],
    ["a challenge with other characters", { code_challenge: "+".repeat(43) }],
    ["the plain method", { code_challenge_method: "plain" }],
    ["no method", { code_challenge_method: "" }],
  ])("rejects %s", async (_n, over) => {
    const r = await confirm(await bound(), over);
    expect(r.status).toBe(400);
    expect(r.headers.get("location")).toBeNull();
    noCodeStored();
  });

  it("errors when the link URL was removed meanwhile", async () => {
    linkSettings.linkUrl = null;
    const r = await confirm(await bound());
    expect(r.status).toBe(400);
    expect(r.text).toContain("no longer available");
    noCodeStored();
  });
});

describe("POST /oauth/link/redeem", () => {
  const verifier = newVerifier();
  const CODE = "c".repeat(64);
  beforeEach(() => {
    row_["linkCodeHash"] = sha(CODE);
    row_["linkCodeChallenge"] = challengeOf(verifier);
    row_["linkCodeExpiresAt"] = new Date(Date.now() + 60_000);
  });
  const redeem = (fields: Record<string, string>) => postForm(app.baseUrl, "/oauth/link/redeem", fields);
  const invalidGrant = (r: { status: number; json: Record<string, unknown> }) => {
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ error: "invalid_grant" });
    expect(r.json).not.toHaveProperty("claims");
    expect(loadReleasedClaims).not.toHaveBeenCalled();
  };

  it("returns sub, resource and jti uncached, and burns the code", async () => {
    const r = await redeem({ code: CODE, code_verifier: verifier });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ sub: "u1", resource: RESOURCE, jti: NONCE, claims: {} });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(row_["linkCodeHash"]).toBeNull();
    expect(row_["linkCodeChallenge"]).toBeNull();
    expect(row_["linkCodeExpiresAt"]).toBeNull();
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "redeemed" });
  });

  it("loads the claims for shown names that the server still releases (registry order) and returns them", async () => {
    linkSettings.releaseClaims = ["groups", "email", "name"];
    row_["shownClaims"] = ["name", "email", "phone"];
    vi.mocked(loadReleasedClaims).mockResolvedValueOnce({ email: "a@example.test", name: "Ada" });
    const r = await redeem({ code: CODE, code_verifier: verifier });
    expect(r.status).toBe(200);
    expect(r.json["claims"]).toEqual({ email: "a@example.test", name: "Ada" });
    expect(loadReleasedClaims).toHaveBeenCalledWith("u1", ["email", "name"]);
  });

  it("asks for no names when nothing shown is released", async () => {
    linkSettings.releaseClaims = ["groups"];
    row_["shownClaims"] = ["email"];
    const r = await redeem({ code: CODE, code_verifier: verifier });
    expect(r.json["claims"]).toEqual({});
    expect(loadReleasedClaims).toHaveBeenCalledWith("u1", []);
  });

  it("is 200 with empty claims when the resource server is no longer registered", async () => {
    row_["resource"] = "https://gone.example.test/api";
    row_["shownClaims"] = ["email"];
    const r = await redeem({ code: CODE, code_verifier: verifier });
    expect(r.status).toBe(200);
    expect(r.json["claims"]).toEqual({});
    expect(loadReleasedClaims).toHaveBeenCalledWith("u1", []);
  });

  it("a replay of the code fails", async () => {
    expect((await redeem({ code: CODE, code_verifier: verifier })).status).toBe(200);
    vi.mocked(loadReleasedClaims).mockClear();
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
    expect(counter).toHaveBeenCalledWith("link_total", { outcome: "redeem_failed" });
  });

  it("a wrong verifier fails and burns the code, so the right verifier fails after it", async () => {
    invalidGrant(await redeem({ code: CODE, code_verifier: newVerifier() }));
    expect(row_["linkCodeHash"]).toBeNull();
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
  });

  it("an expired code fails", async () => {
    row_["linkCodeExpiresAt"] = new Date(Date.now() - 1);
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
  });

  it("an unknown code fails", async () => {
    invalidGrant(await redeem({ code: "d".repeat(64), code_verifier: verifier }));
  });

  it("no code fails", async () => {
    invalidGrant(await redeem({ code_verifier: "x".repeat(43) }));
    expect(row_["linkCodeHash"]).toBe(sha(CODE));
  });

  it.each([
    ["no verifier", { code: CODE }],
    ["a malformed verifier", { code: CODE, code_verifier: "short" }],
  ])("%s fails and burns the code, so the correct verifier fails after it", async (_n, fields) => {
    invalidGrant(await redeem(fields));
    expect(row_["linkCodeHash"]).toBeNull();
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
  });

  it.each([
    ["expired", () => { row_["expiresAt"] = new Date(Date.now() - 1); }],
    ["not approved", () => { row_["approvedAt"] = null; }],
    ["already returned (nonce used)", () => { row_["linkNonce"] = null; }],
  ])("fails when the flow is %s", async (_n, arrange) => {
    arrange();
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
  });

  it("loses the race for the code: updateMany burns nothing -> invalid_grant", async () => {
    m("authorizationRequest", "updateMany").mockResolvedValue({ count: 0 });
    invalidGrant(await redeem({ code: CODE, code_verifier: verifier }));
  });
});
