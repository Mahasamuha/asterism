import { createHash } from "node:crypto";
import { SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import { createVerifier, TokenValidationError, type TokenValidationReason, type Verifier, type VerifierConfig } from "./index.js";
import { jwksOf, makeEs256Key, type TestKey } from "../../asterism/src/test-helpers/keys.js";
import { startRouteServer, type RouteServer } from "../../asterism/src/test-helpers/servers.js";

const NOW_MS = Date.UTC(2030, 0, 1, 12, 0, 0);
const NOW = NOW_MS / 1000;
const AUD = "https://mcp.example.test/mcp";
const ISS = "https://auth.example.test";
const REDEEM = `${ISS}/oauth/link/redeem`;

let server: RouteServer;
let key: TestKey;
const realFetch = globalThis.fetch;
let redeemFetch: Mock<(input: unknown, init?: RequestInit) => Promise<Response>>;

const config = (over: Partial<VerifierConfig> = {}): VerifierConfig => ({ issuer: ISS, audience: AUD, jwksUri: `${server.url}/jwks`, ...over });
const linkToken = (over: Record<string, unknown> = {}, header: Record<string, unknown> = { typ: "link-state+jwt" }) =>
  new SignJWT({ iss: ISS, resource: AUD, sub: "user-1", jti: "nonce-1", iat: NOW, exp: NOW + 600, ...over } as never)
    .setProtectedHeader({ alg: key.alg, kid: key.kid, ...header })
    .sign(key.privateKey);

const redeemOk = (body: unknown = { sub: "user-1", resource: AUD, jti: "nonce-1" }, status = 200) =>
  new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

async function reasonOf(promise: Promise<unknown>): Promise<TokenValidationReason> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(TokenValidationError);
    return (err as TokenValidationError).reason;
  }
  throw new Error("expected rejection");
}

/** Runs `start` and returns the Cookie request header a browser would send back. */
async function started(v: Verifier, state?: string) {
  const s = await v.link.start(state ?? (await linkToken()));
  return { ...s, cookieHeader: s.cookie.split(";")[0]! };
}

beforeAll(async () => {
  server = await startRouteServer();
});
afterAll(() => server.close());
beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW_MS);
  key = await makeEs256Key("kid-1");
  for (const path of Object.keys(server.routes)) delete server.routes[path];
  server.routes["/jwks"] = { body: jwksOf(key) };
  redeemFetch = vi.fn(async () => redeemOk());
  vi.stubGlobal("fetch", (input: Parameters<typeof fetch>[0], init?: RequestInit) => (String(input) === REDEEM ? redeemFetch(input, init) : realFetch(input, init)));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("link.start", () => {
  it("P0 sets the __Host- cookie with exact attributes", async () => {
    const { cookie } = await createVerifier(config()).link.start(await linkToken());
    expect(cookie).toMatch(/^__Host-asterism-link=[A-Za-z0-9_-]+; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=600$/);
  });

  it("P0 redirects to confirm with state and an S256 challenge of the cookie's verifier", async () => {
    const state = await linkToken();
    const { redirectTo, cookie } = await createVerifier(config()).link.start(state);
    const url = new URL(redirectTo);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISS}/oauth/link/confirm`);
    expect(url.searchParams.get("state")).toBe(state);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    const value = cookie.split(";")[0]!.split("=")[1]!;
    const stored = JSON.parse(Buffer.from(value, "base64url").toString()) as { v: string; s: string };
    expect(stored.s).toBe(state);
    expect(stored.v).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("code_challenge")).toBe(createHash("sha256").update(stored.v).digest("base64url"));
    expect([...url.searchParams.keys()].sort()).toEqual(["code_challenge", "code_challenge_method", "state"]);
  });

  it("P1 uses a fresh verifier each time", async () => {
    const v = createVerifier(config());
    const state = await linkToken();
    expect((await v.link.start(state)).cookie).not.toBe((await v.link.start(state)).cookie);
  });

  it("P1 normalises a trailing slash on the issuer", async () => {
    const { redirectTo } = await createVerifier(config({ issuer: `${ISS}/` })).link.start(await linkToken({ iss: `${ISS}/` }));
    expect(redirectTo.startsWith(`${ISS}/oauth/link/confirm?`)).toBe(true);
  });

  it("P0 rejects invalid, expired and wrong-resource state", async () => {
    const v = createVerifier(config());
    expect(await reasonOf(v.link.start("garbage"))).toBe("malformed");
    expect(await reasonOf(v.link.start(await linkToken({ exp: NOW - 1 })))).toBe("expired");
    expect(await reasonOf(v.link.start(await linkToken({ resource: "https://other.example.test" })))).toBe("invalid_audience");
    expect(await reasonOf(v.link.start(await linkToken({}, { typ: "at+jwt" })))).toBe("invalid_token_type");
    expect(await reasonOf(v.link.start(await linkToken({ aud: AUD })))).toBe("invalid_link_state");
  });
});

describe("link.finish", () => {
  it("P0 redeems the code with the cookie's verifier and returns the confirmation", async () => {
    const v = createVerifier(config());
    const { cookie, cookieHeader } = await started(v);
    const stored = JSON.parse(Buffer.from(cookie.split(";")[0]!.split("=")[1]!, "base64url").toString()) as { v: string; s: string };
    const done = await v.link.finish("code-1", `other=1; ${cookieHeader}; more=2`);
    expect(done.sub).toBe("user-1");
    expect(done.state).toBe(stored.s);
    expect(new URL(done.returnUrl("linked")).searchParams.get("state")).toBe(done.state);
    expect(done.jti).toBe("nonce-1");
    expect(done.claims).toEqual({});
    expect(redeemFetch).toHaveBeenCalledOnce();
    const [url, init] = redeemFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(REDEEM);
    expect(init.method).toBe("POST");
    expect((init.headers as Record<string, string>)["content-type"]).toBe("application/x-www-form-urlencoded");
    expect(String(init.body)).toBe(new URLSearchParams({ code: "code-1", code_verifier: stored.v }).toString());
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.redirect).toBe("error");
  });

  it("P0 passes the redeemed claims through, and treats absent claims as {}", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    const claims = { email: "a@example.test", groups: ["ops"] };
    redeemFetch.mockResolvedValueOnce(redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1", claims }));
    expect((await v.link.finish("c", cookieHeader)).claims).toEqual(claims);
    redeemFetch.mockResolvedValueOnce(redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1" }));
    expect((await v.link.finish("c", cookieHeader)).claims).toEqual({});
  });

  it("P0 accepts a large claims response and rejects one over the cap", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    const claims = { groups: Array.from({ length: 1000 }, (_, i) => `group-${i}`) };
    expect(JSON.stringify(claims).length).toBeGreaterThan(9_000);
    redeemFetch.mockResolvedValueOnce(redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1", claims }));
    expect((await v.link.finish("c", cookieHeader)).claims).toEqual(claims);
    redeemFetch.mockResolvedValueOnce(redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1", claims: { big: "x".repeat(70_000) } }));
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
  });

  it("P0 rejects claims that are not a plain object", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    for (const claims of [[], null, "email", 1, true]) {
      redeemFetch.mockResolvedValueOnce(redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1", claims }));
      expect(await reasonOf(v.link.finish("c", cookieHeader)), JSON.stringify(claims)).toBe("link_confirmation_failed");
    }
  });

  it("P0 rejects a missing cookie, an empty code, and a different cookie name", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    expect(await reasonOf(v.link.finish("c", undefined))).toBe("link_confirmation_failed");
    expect(await reasonOf(v.link.finish("c", "a=b"))).toBe("link_confirmation_failed");
    expect(await reasonOf(v.link.finish("", cookieHeader))).toBe("link_confirmation_failed");
    expect(await reasonOf(v.link.finish("c", cookieHeader.replace("__Host-", "")))).toBe("link_confirmation_failed");
    expect(redeemFetch).not.toHaveBeenCalled();
  });

  it("P0 rejects tampered or garbage cookies without redeeming", async () => {
    const v = createVerifier(config());
    const state = await linkToken();
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const good = "A".repeat(43);
    for (const value of ["!!!", "", enc("str"), enc(null), enc({ s: state }), enc({ v: good }), enc({ v: "short", s: state }), enc({ v: good, s: 5 }), enc({ v: `${good}x`, s: state })]) {
      expect(await reasonOf(v.link.finish("c", `__Host-asterism-link=${value}`)), value).toBe("link_confirmation_failed");
    }
    // A well-formed cookie whose state was altered fails state verification.
    expect(await reasonOf(v.link.finish("c", `__Host-asterism-link=${enc({ v: good, s: `${state}x` })}`))).toBe("invalid_signature");
    expect(redeemFetch).not.toHaveBeenCalled();
  });

  it("P0 rejects when the stored state has expired", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    vi.setSystemTime(NOW_MS + 601_000);
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("expired");
    expect(redeemFetch).not.toHaveBeenCalled();
  });

  it("P0 treats a 400 invalid_grant as failure", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    redeemFetch.mockResolvedValue(redeemOk({ error: "invalid_grant" }, 400));
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
  });

  it("P0 treats a 500, a non-JSON 200, wrong shapes, and network errors as failure", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    const bodies: Response[] = [
      redeemOk({}, 500),
      redeemOk("<html>", 200),
      redeemOk({ sub: "user-1", resource: AUD }),
      redeemOk({ sub: 1, resource: AUD, jti: "nonce-1" }),
      redeemOk("null"),
      redeemOk("[]"),
      redeemOk({ sub: "user-1", resource: AUD, jti: "nonce-1", pad: "x".repeat(70_000) }),
      new Response(JSON.stringify({ sub: "user-1", resource: AUD, jti: "nonce-1" }), { status: 201 }),
    ];
    for (const res of bodies) {
      redeemFetch.mockResolvedValueOnce(res);
      expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
    }
    redeemFetch.mockRejectedValueOnce(new TypeError("fetch failed"));
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
    redeemFetch.mockRejectedValueOnce(new DOMException("timed out", "TimeoutError"));
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
  });

  it("P0 rejects resource, sub and jti mismatches", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    for (const body of [
      { sub: "user-1", resource: "https://other.example.test", jti: "nonce-1" },
      { sub: "user-2", resource: AUD, jti: "nonce-1" },
      { sub: "user-1", resource: AUD, jti: "nonce-2" },
    ]) {
      redeemFetch.mockResolvedValueOnce(redeemOk(body));
      expect(await reasonOf(v.link.finish("c", cookieHeader)), JSON.stringify(body)).toBe("link_confirmation_failed");
    }
  });

  it("P0 does not follow a redirect from the redeem endpoint (real loopback server)", async () => {
    server.routes["/oauth/link/redeem"] = { status: 302, headers: { location: `${server.url}/elsewhere` } };
    server.routes["/elsewhere"] = { body: { sub: "user-1", resource: AUD, jti: "nonce-1" } };
    const v = createVerifier(config({ issuer: server.url }));
    const { cookieHeader } = await started(v, await linkToken({ iss: server.url }));
    server.hits.length = 0;
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
    expect(server.hits).toEqual(["/oauth/link/redeem"]);
  });

  it("P0 refuses a plain-http, non-loopback issuer", async () => {
    const issuer = "http://auth.example.test";
    const v = createVerifier(config({ issuer }));
    const { cookieHeader } = await started(v, await linkToken({ iss: issuer }));
    expect(await reasonOf(v.link.finish("c", cookieHeader))).toBe("link_confirmation_failed");
    expect(redeemFetch).not.toHaveBeenCalled();
  });

  it("P1 allows a loopback http issuer", async () => {
    const issuer = "http://localhost:9999";
    const v = createVerifier(config({ issuer }));
    const { cookieHeader } = await started(v, await linkToken({ iss: issuer }));
    vi.stubGlobal("fetch", (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input) === `${issuer}/oauth/link/redeem` ? Promise.resolve(redeemOk()) : realFetch(input, init),
    );
    expect((await v.link.finish("c", cookieHeader)).sub).toBe("user-1");
  });
});

describe("link.finish result", () => {
  it("P0 builds the exact return URL for each outcome", async () => {
    const v = createVerifier(config());
    const state = await linkToken();
    const { cookieHeader } = await started(v, state);
    const done = await v.link.finish("c", cookieHeader);
    const enc = encodeURIComponent(state);
    expect(done.returnUrl("linked")).toBe(`${ISS}/oauth/link/return?state=${enc}&outcome=linked`);
    expect(done.returnUrl("cancelled")).toBe(`${ISS}/oauth/link/return?state=${enc}&outcome=cancelled`);
    expect(done.returnUrl("error", "Backend said no & more")).toBe(`${ISS}/oauth/link/return?state=${enc}&outcome=error&error_description=Backend+said+no+%26+more`);
  });

  it("P0 exposes a deleting cookie with the same attributes", async () => {
    const v = createVerifier(config());
    const { cookieHeader } = await started(v);
    const done = await v.link.finish("c", cookieHeader);
    expect(done.clearCookie).toBe("__Host-asterism-link=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
    expect(v.link.clearCookie).toBe(done.clearCookie);
  });
});

describe("insecureCookies", () => {
  it("P0 drops the __Host- prefix and Secure, and keeps the rest", async () => {
    const v = createVerifier(config({ insecureCookies: true }));
    const { cookie, cookieHeader } = await started(v);
    expect(cookie).toMatch(/^asterism-link=[A-Za-z0-9_-]+; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600$/);
    expect(v.link.clearCookie).toBe("asterism-link=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    expect((await v.link.finish("c", cookieHeader)).sub).toBe("user-1");
  });

  it("P0 does not accept the insecure cookie name when secure cookies are on, or the reverse", async () => {
    const insecure = createVerifier(config({ insecureCookies: true }));
    const secure = createVerifier(config());
    const a = await started(insecure);
    const b = await started(secure);
    expect(await reasonOf(secure.link.finish("c", a.cookieHeader))).toBe("link_confirmation_failed");
    expect(await reasonOf(insecure.link.finish("c", b.cookieHeader))).toBe("link_confirmation_failed");
  });
});
