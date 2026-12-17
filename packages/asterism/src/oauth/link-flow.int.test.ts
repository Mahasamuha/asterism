import { randomUUID } from "node:crypto";
import { Router } from "express";
import { Prisma } from "../generated/prisma/client.js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { TokenValidationError, createVerifier } from "../../../asterism-verify/src/index.js";
import { GRANT_TYPE_DEVICE, REDIRECT_URI, RESOURCE, getPath, postForm, startRouterApp, type RouterApp } from "../test-helpers/oauth-harness.js";
import { TEST_ISSUER_URL } from "../test-helpers/env.js";
import { cookieClient, csrfFrom, type CookieClient } from "../test-helpers/http.js";
import { bindBrowser, bindRouter } from "../test-helpers/fix-f-bind.js";
import { metaRefreshUrl } from "../test-helpers/link-redirect.js";
import { disconnectDb, truncateAll } from "../test-helpers/db.js";
import { pkce, seedClient, seedDeniedClient, seedDeviceCode, seedResourceServer, seedUser } from "../test-helpers/seed.js";

// Real pino with a capturing destination and level info, so the end-to-end log test sees what the flow logs.
const sink = vi.hoisted(() => ({ lines: [] as string[] }));
vi.mock("pino", async (importOriginal) => {
  const { Writable } = await import("node:stream");
  const real = (await importOriginal<{ default: (opts: object, stream: unknown) => unknown }>()).default;
  const stream = new Writable({
    write(chunk, _enc, cb) {
      sink.lines.push(String(chunk));
      cb();
    },
  });
  return { default: (opts: object) => real({ ...opts, level: "info" }, stream) };
});

// The harness registry, with link settings the tests change. `realRegistry` switches to the
// DB-loaded registry; `removed` and `readGroups` change the stub after the user approved.
const linkSettings: { linkUrl: string | null; linkPolicy: "required" | "optional" } = { linkUrl: "https://backend.example.test/link", linkPolicy: "required" };
const tweaks: { realRegistry: boolean; removed: boolean; readGroups: string[] | undefined } = { realRegistry: false, removed: false, readGroups: undefined };
vi.mock("../resource-registry.js", async () => {
  const base = (await import("../test-helpers/oauth-harness.js")).fakeResourceRegistry();
  const actual = await vi.importActual<typeof import("../resource-registry.js")>("../resource-registry.js");
  const stub = (id: string) => {
    const s = base.lookupResourceServer(id);
    if (!s || tweaks.removed) return undefined;
    const scopes = s.scopes.map((sc) => (sc.name === "read" && tweaks.readGroups ? { ...sc, requireGroups: tweaks.readGroups } : sc));
    return { ...s, ...linkSettings, scopes };
  };
  return {
    ...actual,
    lookupResourceServer: (id: string) => (tweaks.realRegistry ? actual.lookupResourceServer(id) : stub(id)),
    isRegisteredResource: (id: string) => (tweaks.realRegistry ? actual.isRegisteredResource(id) : stub(id) !== undefined),
  };
});

import { prisma } from "../db.js";
import { ensureActiveSigningKey } from "../crypto/signing-keys.js";
import { config } from "../config.js";
import { DEVICE_FLOW_REDIRECT_URI_SENTINEL } from "./device.js";
import { consentRouter, completeApprovedFlow, denyApprovedFlow } from "./consent.js";
import { createLinkRouter } from "./link.js";
import { getJwks } from "../crypto/signing-keys.js";
import { loadRegistry } from "../resource-registry.js";
import { setLinkConfig } from "../resource-servers/service.js";
import { runWithRequestContext } from "../request-context.js";
import { tokenRouter } from "./token.js";

let app: RouterApp;
beforeAll(async () => {
  // What server.ts does for every request, and the JWKS the module-side verifier fetches.
  const extras = Router();
  extras.use((_req, _res, next) => runWithRequestContext({ requestId: randomUUID() }, () => next()));
  extras.get("/.well-known/jwks.json", async (_req, res) => {
    res.json(await getJwks());
  });
  app = await startRouterApp(extras, bindRouter, consentRouter, createLinkRouter({ complete: completeApprovedFlow, deny: denyApprovedFlow }), tokenRouter);
});
afterAll(async () => {
  await app.close();
  await disconnectDb();
});
beforeEach(async () => {
  await truncateAll();
  await ensureActiveSigningKey();
  linkSettings.linkUrl = "https://backend.example.test/link";
  linkSettings.linkPolicy = "required";
  tweaks.realRegistry = false;
  tweaks.removed = false;
  tweaks.readGroups = undefined;
  sink.lines.length = 0;
});
afterEach(() => vi.restoreAllMocks());

interface Started {
  browser: CookieClient;
  handle: string;
  clientId: string;
  userId: string;
  verifier: string;
  /** The link URL the approve POST redirected to. */
  linkLocation: URL;
  state: string;
  /** The CSRF token the consent page carried, and the approve POST's response. */
  csrfToken: string;
  approve: { headers: Headers };
}

/** An authenticated flow whose user has approved on the consent page: the browser is at the resource server's link URL. */
async function approved(opts: { device?: { userCode: string } } = {}): Promise<Started> {
  const user = await seedUser();
  const client = await seedClient();
  const pair = pkce();
  const handle = `flow-${Math.random().toString(36).slice(2)}`;
  await prisma.authorizationRequest.create({
    data: {
      handle, flowType: opts.device ? "device" : "oauth", clientId: client.clientId, resource: RESOURCE, scopes: ["read"], subject: user.id,
      state: opts.device?.userCode ?? "st", redirectUri: opts.device ? DEVICE_FLOW_REDIRECT_URI_SENTINEL : REDIRECT_URI,
      codeChallenge: opts.device ? "c".repeat(43) : pair.challenge, expiresAt: new Date(Date.now() + 60_000),
    },
  });
  const browser = cookieClient();
  await bindBrowser(app.baseUrl, browser, handle, user.id);
  const page = await getPath(app.baseUrl, `/oauth/consent?flow=${handle}`, browser.fetch);
  expect(page.status).toBe(200);
  // Only the client's redirect_uri: the link step is a meta-refresh page, not a form redirect.
  expect(page.headers.get("content-security-policy")).toContain("form-action 'self' https://client.example.test;");
  expect(page.headers.get("content-security-policy")).not.toContain("backend.example.test");
  const csrfToken = csrfFrom(page.text);
  const post = await postForm(app.baseUrl, "/oauth/consent", { flow: handle, action: "approve", csrf_token: csrfToken }, browser.fetch);
  expect(post.status).toBe(200);
  expect(post.headers.get("cache-control")).toBe("no-store");
  const linkLocation = new URL(metaRefreshUrl(post.text));
  expect(linkLocation.origin + linkLocation.pathname).toBe("https://backend.example.test/link");
  return { browser, handle, clientId: client.clientId, userId: user.id, verifier: pair.verifier, linkLocation, state: linkLocation.searchParams.get("state")!, csrfToken, approve: post };
}

const returnFromLink = (s: Started, state: string, outcome: string, browser: CookieClient = s.browser) =>
  getPath(app.baseUrl, `/oauth/link/return?state=${encodeURIComponent(state)}&outcome=${outcome}`, browser.fetch);

async function interstitialPost(s: Started, action: "cancel" | "continue" | "retry", page: { text: string }) {
  return postForm(app.baseUrl, `/oauth/link/${action}`, { flow: s.handle, csrf_token: csrfFrom(page.text) }, s.browser.fetch);
}

const redeem = (s: Started, code: string) =>
  postForm(app.baseUrl, "/oauth/token", { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, client_id: s.clientId, code_verifier: s.verifier });

function codeFrom(r: { status: number; headers: Headers }): string {
  expect(r.status).toBe(302);
  const url = new URL(r.headers.get("location")!);
  expect(url.origin + url.pathname).toBe(REDIRECT_URI);
  expect(url.searchParams.get("iss")).toBe(config.issuerUrl);
  return url.searchParams.get("code")!;
}

describe("browser flow", () => {
  it("approve redirects to the link URL with a state; nothing is issued yet", async () => {
    const s = await approved();
    expect(s.state).toBeTruthy();
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    expect(row.approvedAt).not.toBeNull();
    expect(row.linkNonce).not.toBeNull();
  });

  it("a replayed consent POST or GET after approval is refused and cannot skip linking", async () => {
    const s = await approved();
    const get = await getPath(app.baseUrl, `/oauth/consent?flow=${s.handle}`, s.browser.fetch);
    expect(get.status).toBe(400);
    expect(get.text).toContain("already been used");
    const replay = await postForm(app.baseUrl, "/oauth/consent", { flow: s.handle, action: "approve", csrf_token: s.csrfToken }, s.browser.fetch);
    expect(replay.status).toBe(400);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
  });

  it("linked: the code goes to the redirect_uri, redeems at /oauth/token, and the grant exists", async () => {
    const s = await approved();
    const code = codeFrom(await returnFromLink(s, s.state, "linked"));
    expect(await prisma.grant.count()).toBe(1);
    expect(await prisma.authorizationRequest.count()).toBe(0);
    const tokens = await redeem(s, code);
    expect(tokens.status).toBe(200);
    expect(tokens.json["access_token"]).toBeTruthy();
  });

  it("the state is single-use: replaying a linked return issues nothing more", async () => {
    const s = await approved();
    codeFrom(await returnFromLink(s, s.state, "linked"));
    const again = await returnFromLink(s, s.state, "linked");
    expect(again.status).toBe(400);
    expect(await prisma.authCode.count()).toBe(1);
  });

  it("cancelled -> interstitial -> cancel: access_denied to the client, no grant, no code", async () => {
    const s = await approved();
    const page = await returnFromLink(s, s.state, "cancelled");
    expect(page.status).toBe(200);
    expect(page.text).toContain("You cancelled linking.");
    // The interstitial's CSP names only the client's redirect_uri (retry is a meta-refresh page).
    expect(page.headers.get("content-security-policy")).toContain("form-action 'self' https://client.example.test;");
    expect(page.headers.get("content-security-policy")).not.toContain("backend.example.test");
    const r = await interstitialPost(s, "cancel", page);
    expect(r.status).toBe(302);
    const url = new URL(r.headers.get("location")!);
    expect(url.searchParams.get("error")).toBe("access_denied");
    expect(url.searchParams.get("code")).toBeNull();
    expect(await prisma.grant.count()).toBe(0);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.authorizationRequest.count()).toBe(0);
  });

  it("error -> interstitial -> continue (optional): the code is issued", async () => {
    linkSettings.linkPolicy = "optional";
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    expect(page.status).toBe(200);
    expect(page.text).toContain("continue without linking");
    const code = codeFrom(await interstitialPost(s, "continue", page));
    expect((await redeem(s, code)).status).toBe(200);
    expect(await prisma.grant.count()).toBe(1);
  });

  it("continue is refused when linking is required, and nothing is issued", async () => {
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    expect(page.text).not.toContain("continue without linking");
    const r = await interstitialPost(s, "continue", page);
    expect(r.status).toBe(403);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
  });

  it("retry issues a new state; the old state no longer works", async () => {
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    const retry = await interstitialPost(s, "retry", page);
    expect(retry.status).toBe(200);
    const next = new URL(metaRefreshUrl(retry.text)).searchParams.get("state")!;
    expect(next).not.toBe(s.state);
    const stale = await returnFromLink(s, s.state, "linked");
    expect(stale.status).toBe(400);
    expect(await prisma.authCode.count()).toBe(0);
    codeFrom(await returnFromLink(s, next, "linked"));
  });

  it("an expired request is refused at the return", async () => {
    const s = await approved();
    await prisma.authorizationRequest.update({ where: { handle: s.handle }, data: { expiresAt: new Date(Date.now() - 1000) } });
    const r = await returnFromLink(s, s.state, "linked");
    expect(r.status).toBe(400);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
  });

  it("a return from a browser that did not start the flow is refused", async () => {
    const s = await approved();
    const r = await returnFromLink(s, s.state, "linked", cookieClient());
    expect(r.status).toBe(400);
    expect(r.text).toContain("browser that started it");
    expect(await prisma.authCode.count()).toBe(0);
    // The state was not burned by the stranger: the real browser can still finish.
    codeFrom(await returnFromLink(s, s.state, "linked"));
  });

  it("a server that lost its linkUrl while the user was away still completes on a linked return", async () => {
    const s = await approved();
    linkSettings.linkUrl = null;
    codeFrom(await returnFromLink(s, s.state, "linked"));
  });

  it("a server with no linkUrl issues the code straight from consent, as before", async () => {
    linkSettings.linkUrl = null;
    const user = await seedUser();
    const client = await seedClient();
    const handle = `flow-${Math.random().toString(36).slice(2)}`;
    await prisma.authorizationRequest.create({
      data: { handle, flowType: "oauth", clientId: client.clientId, resource: RESOURCE, scopes: ["read"], subject: user.id, state: "st", redirectUri: REDIRECT_URI, codeChallenge: "c".repeat(43), expiresAt: new Date(Date.now() + 60_000) },
    });
    const browser = cookieClient();
    await bindBrowser(app.baseUrl, browser, handle, user.id);
    const page = await getPath(app.baseUrl, `/oauth/consent?flow=${handle}`, browser.fetch);
    const post = await postForm(app.baseUrl, "/oauth/consent", { flow: handle, action: "approve", csrf_token: csrfFrom(page.text) }, browser.fetch);
    expect(new URL(post.headers.get("location")!).searchParams.get("code")).toBeTruthy();
  });
});

describe("device flow", () => {
  const USER_CODE = "ABCD2345";

  async function startDevice() {
    const user = await seedUser();
    const client = await seedClient();
    const { deviceCode } = await seedDeviceCode({ clientId: client.clientId, userCode: USER_CODE, resource: RESOURCE, scopes: ["read"] });
    const handle = `flow-${Math.random().toString(36).slice(2)}`;
    const deviceRow = await prisma.deviceCode.findFirstOrThrow({ where: { userCode: USER_CODE } });
    await prisma.authorizationRequest.create({
      data: {
        handle, flowType: "device", clientId: client.clientId, resource: RESOURCE, scopes: ["read"], subject: user.id, state: USER_CODE,
        redirectUri: DEVICE_FLOW_REDIRECT_URI_SENTINEL, codeChallenge: "c".repeat(43), expiresAt: deviceRow.expiresAt,
      },
    });
    const browser = cookieClient();
    await bindBrowser(app.baseUrl, browser, handle, user.id);
    const page = await getPath(app.baseUrl, `/oauth/consent?flow=${handle}`, browser.fetch);
    expect(page.status).toBe(200);
    // Device mode: nothing is added to form-action.
    expect(page.headers.get("content-security-policy")).toBeNull();
    const post = await postForm(app.baseUrl, "/oauth/consent", { flow: handle, action: "approve", csrf_token: csrfFrom(page.text) }, browser.fetch);
    expect(post.status).toBe(200);
    const linkLocation = new URL(metaRefreshUrl(post.text));
    const state = linkLocation.searchParams.get("state")!;
    const s: Started = { browser, handle, clientId: client.clientId, userId: user.id, verifier: "", linkLocation, state, csrfToken: "", approve: post };
    return { s, deviceCode };
  }

  const poll = (clientId: string, deviceCode: string) => postForm(app.baseUrl, "/oauth/token", { grant_type: GRANT_TYPE_DEVICE, device_code: deviceCode, client_id: clientId });

  it("approve -> link -> linked: the device_code stays pending until linked, then yields tokens", async () => {
    const { s, deviceCode } = await startDevice();
    expect((await poll(s.clientId, deviceCode)).json["error"]).toBe("authorization_pending");
    expect(await prisma.grant.count()).toBe(0);

    const done = await returnFromLink(s, s.state, "linked");
    expect(done.status).toBe(200);
    expect(done.text).toContain("Access granted.");

    await prisma.deviceCode.updateMany({ data: { lastPolledAt: new Date(0) } });
    const tokens = await poll(s.clientId, deviceCode);
    expect(tokens.status).toBe(200);
    expect(tokens.json["access_token"]).toBeTruthy();
  });

  it("cancel at the interstitial denies the device code", async () => {
    const { s, deviceCode } = await startDevice();
    const page = await returnFromLink(s, s.state, "cancelled");
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toBeNull();
    const r = await interstitialPost(s, "cancel", page);
    expect(r.status).toBe(200);
    await prisma.deviceCode.updateMany({ data: { lastPolledAt: new Date(0) } });
    const denied = await poll(s.clientId, deviceCode);
    expect(denied.status).toBe(400);
    expect(denied.json["error"]).toBe("access_denied");
    expect(await prisma.grant.count()).toBe(0);
  });

  it.each([
    ["denied", { status: "denied" }],
    ["expired", { expiresAt: new Date(Date.now() - 1000) }],
  ])("retry after the device code is %s is refused and sends the user nowhere", async (_name, change) => {
    const { s } = await startDevice();
    const page = await returnFromLink(s, s.state, "error");
    expect(page.status).toBe(200);
    await prisma.deviceCode.updateMany({ where: { userCode: USER_CODE }, data: change });
    const retry = await interstitialPost(s, "retry", page);
    expect(retry.status).toBe(400);
    expect(retry.headers.get("location")).toBeNull();
    expect(retry.text).toContain("already been used or has expired");
    expect(await prisma.grant.count()).toBe(0);
  });
});

// ---- T23 PKCE confirmation, through the real module-side helper ----

/** The module's backend talks to the issuer at its configured URL; the test app is on a loopback port. */
function routeIssuerToApp(): void {
  if (vi.isMockFunction(globalThis.fetch)) return;
  const real = globalThis.fetch;
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    return real(url.startsWith(TEST_ISSUER_URL) ? app.baseUrl + url.slice(TEST_ISSUER_URL.length) : input, init);
  });
}

function makeVerifier() {
  routeIssuerToApp();
  return createVerifier({ issuer: TEST_ISSUER_URL, audience: RESOURCE, jwksUri: `${app.baseUrl}/.well-known/jwks.json`, insecureCookies: true });
}

/** The module's `start` at its link URL, then `browser` following the redirect to asterism's confirm endpoint. */
async function viaModule(s: Started, browser: CookieClient = s.browser) {
  const verifier = makeVerifier();
  const start = await verifier.link.start(s.state);
  const confirm = await browser.fetch(start.redirectTo);
  return { verifier, start, confirm, cookieHeader: start.cookie.split(";")[0]! };
}

/** GET /oauth/link/confirm directly with a PKCE pair of the test's own; returns the code from the redirect. */
async function confirmDirect(s: Started, pair = pkce()): Promise<string> {
  const q = new URLSearchParams({ state: s.state, code_challenge: pair.challenge, code_challenge_method: "S256" });
  const r = await getPath(app.baseUrl, `/oauth/link/confirm?${q}`, s.browser.fetch);
  expect(r.status).toBe(302);
  const code = new URL(r.headers.get("location")!).searchParams.get("code");
  expect(code).toBeTruthy();
  return code!;
}

const redeemLink = (code: string, verifier: string) => postForm(app.baseUrl, "/oauth/link/redeem", { code, code_verifier: verifier });

describe("link confirmation (PKCE) end to end", () => {
  it("module start -> asterism confirm -> module finish -> return -> token", async () => {
    const s = await approved();
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    const { verifier, start, confirm, cookieHeader } = await viaModule(s);
    expect(start.cookie.startsWith("asterism-link=")).toBe(true);
    expect(start.redirectTo.startsWith(`${TEST_ISSUER_URL}/oauth/link/confirm?`)).toBe(true);

    expect(confirm.status).toBe(302);
    const back = new URL(confirm.headers.get("location")!);
    expect(back.origin + back.pathname).toBe("https://backend.example.test/link");
    expect(back.searchParams.get("state")).toBeNull();
    const code = back.searchParams.get("code")!;

    const finished = await verifier.link.finish(code, cookieHeader);
    expect(finished.sub).toBe(s.userId);
    expect(finished.jti).toBe(row.linkNonce);
    // The code is spent: a second finish with the same code fails.
    await expect(verifier.link.finish(code, cookieHeader)).rejects.toBeInstanceOf(TokenValidationError);

    const done = await s.browser.fetch(finished.returnUrl("linked"));
    const authCode = codeFrom({ status: done.status, headers: done.headers });
    expect((await redeem(s, authCode)).status).toBe(200);
    expect(await prisma.grant.count()).toBe(1);
  });

  it("a module using the DB-backed registry (setLinkConfig + loadRegistry) gets the same flow", async () => {
    tweaks.realRegistry = true;
    await seedResourceServer({ identifier: RESOURCE, scopes: [{ name: "read" }] });
    await setLinkConfig(RESOURCE, { linkUrl: "https://backend.example.test/link", linkPolicy: "optional" }, "test");
    await loadRegistry();
    const s = await approved();
    const { verifier, confirm, cookieHeader } = await viaModule(s);
    const code = new URL(confirm.headers.get("location")!).searchParams.get("code")!;
    const finished = await verifier.link.finish(code, cookieHeader);
    const done = await s.browser.fetch(finished.returnUrl("error", "backend down"));
    // optional policy from the DB: the interstitial offers to continue
    expect(done.status).toBe(200);
    expect(await done.text()).toContain("continue without linking");
  });

  it("a DB-backed required policy refuses continue", async () => {
    tweaks.realRegistry = true;
    await seedResourceServer({ identifier: RESOURCE, scopes: [{ name: "read" }] });
    await setLinkConfig(RESOURCE, { linkUrl: "https://backend.example.test/link", linkPolicy: "required" }, "test");
    await loadRegistry();
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    expect(page.text).not.toContain("continue without linking");
    expect((await interstitialPost(s, "continue", page)).status).toBe(403);
    expect(await prisma.authCode.count()).toBe(0);
  });

  it("log lines carry requestId and the row's flowRef, never the handle, state or code", async () => {
    const s = await approved();
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    const { verifier, confirm, cookieHeader } = await viaModule(s);
    const code = new URL(confirm.headers.get("location")!).searchParams.get("code")!;
    const finished = await verifier.link.finish(code, cookieHeader);
    const done = await s.browser.fetch(finished.returnUrl("linked"));
    const authCode = codeFrom({ status: done.status, headers: done.headers });

    const raw = sink.lines.join("");
    const lines = raw.split("\n").filter(Boolean).map((l) => JSON.parse(l) as { msg?: string; requestId?: string; flowRef?: string });
    for (const msg of ["Redirecting to resource server link URL", "Link confirmed; code issued", "Link code redeemed", "Link step finished", "Authorization code issued"]) {
      const line = lines.find((l) => l.msg === msg);
      expect(line, msg).toBeDefined();
      expect(line!.requestId, msg).toEqual(expect.any(String));
      expect(line!.flowRef, msg).toBe(row.flowRef);
    }
    for (const secret of [s.handle, s.state, code, authCode]) expect(raw).not.toContain(secret);
  });
});

describe("the forwarded-URL attack", () => {
  it("another signed-in user's browser cannot confirm the attacker's state; no code is issued", async () => {
    const attacker = await approved();
    const victim = await seedUser();
    const victimBrowser = cookieClient();
    await bindBrowser(app.baseUrl, victimBrowser, "", victim.id);
    const { confirm } = await viaModule(attacker, victimBrowser);
    expect(confirm.status).toBe(400);
    expect(await confirm.text()).toContain("browser that started it");
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: attacker.handle } });
    expect(row.linkCodeHash).toBeNull();
    // The refused attempt burned nothing: the real browser still confirms.
    expect((await viaModule(attacker)).confirm.status).toBe(302);
  });

  it("a browser with no asterism session at all is refused too", async () => {
    const attacker = await approved();
    const { confirm } = await viaModule(attacker, cookieClient());
    expect(confirm.status).toBe(400);
    expect(await confirm.text()).toContain("browser that started it");
    expect((await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: attacker.handle } })).linkCodeHash).toBeNull();
  });

  it("a browser holding the flow cookie but signed in as someone else is refused", async () => {
    const attacker = await approved();
    const victim = await seedUser();
    const mixed = cookieClient();
    await bindBrowser(app.baseUrl, mixed, attacker.handle, victim.id);
    const { confirm } = await viaModule(attacker, mixed);
    expect(confirm.status).toBe(400);
    expect((await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: attacker.handle } })).linkCodeHash).toBeNull();
  });
});

describe("link code misuse", () => {
  it("a wrong verifier is invalid_grant and burns the code: the right verifier then fails too", async () => {
    const s = await approved();
    const pair = pkce();
    const code = await confirmDirect(s, pair);
    const wrong = await redeemLink(code, pkce().verifier);
    expect(wrong.status).toBe(400);
    expect(wrong.json["error"]).toBe("invalid_grant");
    const right = await redeemLink(code, pair.verifier);
    expect(right.status).toBe(400);
    expect(right.json["error"]).toBe("invalid_grant");
  });

  it("redeems once: sub, resource and jti on the first call, invalid_grant on the second", async () => {
    const s = await approved();
    const pair = pkce();
    const code = await confirmDirect(s, pair);
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    const first = await redeemLink(code, pair.verifier);
    expect(first.status).toBe(200);
    expect(first.json).toEqual({ sub: s.userId, resource: RESOURCE, jti: row.linkNonce, claims: {} });
    const second = await redeemLink(code, pair.verifier);
    expect(second.status).toBe(400);
    expect(second.json["error"]).toBe("invalid_grant");
  });

  describe("redeem claims", () => {
    // Registers RESOURCE as releasing `released`, gives the user upstream claims,
    // records `shown` on the flow as the consent page would, and redeems.
    async function redeemWith(opts: { released: string[]; shown: string[]; lastKnownClaims: Prisma.InputJsonObject | null }) {
      tweaks.realRegistry = true;
      await seedResourceServer({ identifier: RESOURCE, scopes: [{ name: "read" }], releaseClaims: opts.released });
      await setLinkConfig(RESOURCE, { linkUrl: "https://backend.example.test/link", linkPolicy: "required" }, "test");
      await loadRegistry();
      const s = await approved();
      await prisma.user.update({ where: { id: s.userId }, data: { lastKnownClaims: opts.lastKnownClaims ?? Prisma.DbNull } });
      await prisma.authorizationRequest.update({ where: { handle: s.handle }, data: { shownClaims: opts.shown } });
      const pair = pkce();
      const code = await confirmDirect(s, pair);
      const r = await redeemLink(code, pair.verifier);
      expect(r.status).toBe(200);
      return r.json["claims"];
    }
    const upstream = { email: "a@example.test", name: "Ada", groups: ["ops"] };

    it("returns the claims shown at consent and still released, with the stored values", async () => {
      expect(await redeemWith({ released: ["email", "name"], shown: ["email", "name"], lastKnownClaims: upstream })).toEqual({ email: "a@example.test", name: "Ada" });
    });

    it("omits a claim released now but not shown at consent", async () => {
      expect(await redeemWith({ released: ["email", "name"], shown: ["email"], lastKnownClaims: upstream })).toEqual({ email: "a@example.test" });
    });

    it("omits a shown claim the operator no longer releases", async () => {
      expect(await redeemWith({ released: ["email"], shown: ["email", "name"], lastKnownClaims: upstream })).toEqual({ email: "a@example.test" });
    });

    it("is empty when the server releases nothing", async () => {
      expect(await redeemWith({ released: [], shown: ["email"], lastKnownClaims: upstream })).toEqual({});
    });

    it("omits a released claim whose value is over 4 KiB and keeps the others, with no 500", async () => {
      const groups = Array.from({ length: 1000 }, (_, i) => `group-${i}`);
      expect(JSON.stringify(groups).length).toBeGreaterThan(4096);
      expect(await redeemWith({ released: ["email", "groups"], shown: ["email", "groups"], lastKnownClaims: { ...upstream, groups } })).toEqual({ email: "a@example.test" });
    });

    it("is empty for a local-account user (no upstream claims)", async () => {
      expect(await redeemWith({ released: ["email"], shown: ["email"], lastKnownClaims: null })).toEqual({});
    });
  });

  it("a code past its two minutes is invalid_grant", async () => {
    const s = await approved();
    const pair = pkce();
    const code = await confirmDirect(s, pair);
    await prisma.authorizationRequest.update({ where: { handle: s.handle }, data: { linkCodeExpiresAt: new Date(Date.now() - 1000) } });
    const r = await redeemLink(code, pair.verifier);
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_grant");
  });

  it("a second confirm replaces the first code", async () => {
    const s = await approved();
    const first = pkce();
    const second = pkce();
    const oldCode = await confirmDirect(s, first);
    const newCode = await confirmDirect(s, second);
    expect(newCode).not.toBe(oldCode);
    expect((await redeemLink(oldCode, first.verifier)).status).toBe(400);
    expect((await redeemLink(newCode, second.verifier)).status).toBe(200);
  });

  it("a malformed confirm (no or weak challenge) issues nothing", async () => {
    const s = await approved();
    const r = await getPath(app.baseUrl, `/oauth/link/confirm?state=${encodeURIComponent(s.state)}&code_challenge=short&code_challenge_method=S256`, s.browser.fetch);
    expect(r.status).toBe(400);
    expect((await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } })).linkCodeHash).toBeNull();
  });
});

describe("re-validation after the link step", () => {
  async function expectNothingIssued(r: { status: number; text: string }, text: string) {
    expect(r.status).toBe(400);
    expect(r.text).toContain(text);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
  }

  it("a client denylisted while the user was away is refused at the linked return", async () => {
    const s = await approved();
    await seedDeniedClient({ kind: "client_id", value: s.clientId });
    await expectNothingIssued(await returnFromLink(s, s.state, "linked"), "could not be verified");
  });

  it("a scope that became group-gated while the user was away is refused", async () => {
    const s = await approved();
    tweaks.readGroups = ["admins"];
    await expectNothingIssued(await returnFromLink(s, s.state, "linked"), "not permitted to grant read");
  });

  it("a resource server removed from the registry while the user was away is refused", async () => {
    const s = await approved();
    tweaks.removed = true;
    await expectNothingIssued(await returnFromLink(s, s.state, "linked"), "no longer registered");
  });

  it("continue without linking (optional) re-validates the denylist too", async () => {
    linkSettings.linkPolicy = "optional";
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    expect(page.text).toContain("continue without linking");
    await seedDeniedClient({ kind: "client_id", value: s.clientId });
    await expectNothingIssued(await interstitialPost(s, "continue", page), "could not be verified");
  });
});

describe("consent replay and the flow cookie", () => {
  it.each(["approve", "deny"])("a replayed consent POST with the real CSRF token as %s is refused and leaves the request alone", async (action) => {
    const s = await approved();
    const before = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    const r = await postForm(app.baseUrl, "/oauth/consent", { flow: s.handle, action, csrf_token: s.csrfToken }, s.browser.fetch);
    expect(r.status).toBe(400);
    expect(r.text).toContain("already been used");
    const after = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    expect(after.linkNonce).not.toBeNull();
    expect(after.linkNonce).toBe(before.linkNonce);
    expect(await prisma.authCode.count()).toBe(0);
    expect(await prisma.grant.count()).toBe(0);
  });

  const maxAgeOf = (headers: Headers): number => {
    const cookie = headers.getSetCookie().find((c) => c.startsWith("flow_binding="));
    expect(cookie, "flow_binding Set-Cookie").toBeDefined();
    return Number(/Max-Age=(\d+)/i.exec(cookie!)![1]);
  };

  it("approve re-sets the flow-binding cookie for at least the link leg, and that cookie alone carries the flow", async () => {
    const s = await approved();
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    const remainingS = Math.floor((row.expiresAt.getTime() - Date.now()) / 1000);
    expect(remainingS).toBeGreaterThan(500);
    expect(maxAgeOf(s.approve.headers)).toBeGreaterThanOrEqual(remainingS - 2);

    // A jar made only of the cookies the responses set (nothing left from before consent) still returns.
    const fresh = cookieClient();
    for (const [k, v] of s.browser.cookies) fresh.cookies.set(k, v);
    expect((await viaModule(s, fresh)).confirm.status).toBe(302);
  });

  it("retry re-sets the cookie for the new link leg", async () => {
    const s = await approved();
    const page = await returnFromLink(s, s.state, "error");
    const retry = await interstitialPost(s, "retry", page);
    expect(retry.status).toBe(200);
    const row = await prisma.authorizationRequest.findUniqueOrThrow({ where: { handle: s.handle } });
    expect(maxAgeOf(retry.headers)).toBeGreaterThanOrEqual(Math.floor((row.expiresAt.getTime() - Date.now()) / 1000) - 2);
  });
});
