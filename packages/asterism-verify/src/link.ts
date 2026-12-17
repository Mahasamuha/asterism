import { createHash, randomBytes } from "node:crypto";
import { assertSecureUrl } from "./jwks-cache.js";
import { TokenValidationError, type LinkState, type VerifierConfig } from "./verify.js";

/** What a module may report back to asterism when the link attempt ends. */
export type LinkOutcome = "linked" | "cancelled" | "error";

/** The result of `LinkHelper.start`. */
export interface LinkStart {
  /** Send the browser here (a 302). */
  redirectTo: string;
  /** A complete `Set-Cookie` header value; send it with the redirect. */
  cookie: string;
}

/** A confirmed link attempt: asterism proved the browser belongs to `sub`. Only now may the
 * module run its backend sign-in and store the link. */
export interface LinkConfirmation {
  /** The asterism user id to link. */
  sub: string;
  /** The identity claims the user consented to release to this resource, as the first access
   * token will carry them (for example `email`). `{}` when none. */
  claims: Readonly<Record<string, unknown>>;
  /** The link state's nonce. */
  jti: string;
  /** The link-state JWT this attempt started from. The return URL carries it; a module that
   * finishes linking later (for example after a backend round-trip) keeps it to build that URL.
   * It is a bearer token, valid for up to 10 minutes: do not log it, and keep it no longer than the
   * link attempt. */
  state: string;
  /** The URL to send the browser to when the module is done. `errorDescription` is only used
   * with outcome `error`. */
  returnUrl(outcome: LinkOutcome, errorDescription?: string): string;
}

/** The result of `LinkHelper.finish`. */
export interface LinkFinish extends LinkConfirmation {
  /** A `Set-Cookie` header value that deletes the link cookie. Send it with the response. */
  clearCookie: string;
}

/**
 * Module side of the account-linking protocol (T23). Two calls:
 *
 * 1. `start(state)` at `GET <link_url>?state=...`: verifies the state, creates a PKCE verifier,
 *    and returns the redirect to asterism's confirm endpoint plus the cookie to set.
 * 2. `finish(code, cookieHeader)` at `GET <link_url>?code=...`: redeems the one-time code with
 *    the verifier from the cookie and checks that asterism confirmed the same user, resource
 *    and link attempt.
 *
 * Both throw `TokenValidationError` on any failure. The module must then render its own error
 * page and must NOT link anything.
 */
export interface LinkHelper {
  /** Verifies the `state` and returns the redirect to asterism's confirm endpoint and the cookie to set. */
  start(state: string): Promise<LinkStart>;
  /** Redeems `code` with the verifier from the cookie (`cookieHeader` is the request's `Cookie` header)
   * and checks the confirmation matches the state. */
  finish(code: string, cookieHeader: string | undefined): Promise<LinkFinish>;
  /** The same deleting `Set-Cookie` value `finish` returns, for callers that want to clear the
   * cookie before (or even when) `finish` fails. */
  readonly clearCookie: string;
}

const COOKIE_NAME = "__Host-asterism-link";
const INSECURE_COOKIE_NAME = "asterism-link";
const COOKIE_MAX_AGE_S = 600;
// Bounds the redeem request so a hung issuer can't hang the callback; same as the JWKS fetch.
const FETCH_TIMEOUT_MS = 10_000;
// Compared against text.length. Each released claim may be up to 4096 JSON chars, so leave room for several.
const MAX_REDEEM_LENGTH = 65_536;
// RFC 7636 §4.1: 32 random bytes, base64url, is 43 characters.
const VERIFIER_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function fail(message: string): TokenValidationError {
  return new TokenValidationError("link_confirmation_failed", message);
}

/** Extracts one cookie's value from a `Cookie` request header; undefined if absent. */
function readCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

function parseCookieValue(value: string): { verifier: string; state: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    throw fail("Link cookie is malformed");
  }
  const { v, s } = (typeof parsed === "object" && parsed !== null ? parsed : {}) as { v?: unknown; s?: unknown };
  if (typeof v !== "string" || !VERIFIER_PATTERN.test(v) || typeof s !== "string" || s === "") {
    throw fail("Link cookie is malformed");
  }
  return { verifier: v, state: s };
}

export function createLinkHelper(config: VerifierConfig, verifyLinkState: (state: string) => Promise<LinkState>): LinkHelper {
  const base = config.issuer.replace(/\/+$/, "");
  const insecure = config.insecureCookies === true;
  const name = insecure ? INSECURE_COOKIE_NAME : COOKIE_NAME;
  // `__Host-` requires Secure, Path=/ and no Domain: that is what stops a sibling subdomain
  // from planting the cookie. SameSite=Lax still sends it on asterism's top-level redirect back.
  const attributes = `Path=/; ${insecure ? "" : "Secure; "}HttpOnly; SameSite=Lax`;
  const clearCookie = `${name}=; ${attributes}; Max-Age=0`;

  async function redeem(code: string, verifier: string): Promise<{ sub: string; resource: string; jti: string; claims: Record<string, unknown> }> {
    try {
      assertSecureUrl(base, "Issuer");
    } catch (err) {
      throw fail((err as Error).message);
    }
    let res: Response;
    try {
      res = await fetch(`${base}/oauth/link/redeem`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ code, code_verifier: verifier }),
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        redirect: "error",
      });
    } catch {
      throw fail("Link code could not be redeemed: issuer unreachable");
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      throw fail("Link code was not accepted by the issuer");
    }
    let json: unknown;
    try {
      const text = await res.text();
      if (text.length > MAX_REDEEM_LENGTH) throw new Error("too large");
      json = JSON.parse(text);
    } catch {
      throw fail("Link redeem response is not valid JSON");
    }
    const { sub, resource, jti, claims } = (typeof json === "object" && json !== null ? json : {}) as Record<string, unknown>;
    if (typeof sub !== "string" || typeof resource !== "string" || typeof jti !== "string") {
      throw fail("Link redeem response is malformed");
    }
    // Absent: an older asterism that does not send claims.
    if (claims !== undefined && (typeof claims !== "object" || claims === null || Array.isArray(claims))) {
      throw fail("Link redeem response is malformed");
    }
    return { sub, resource, jti, claims: (claims as Record<string, unknown> | undefined) ?? {} };
  }

  return {
    clearCookie,

    async start(state: string): Promise<LinkStart> {
      await verifyLinkState(state);
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      // Not signed or encrypted: the verifier is the secret, and anyone who can write this
      // cookie in the user's browser could already plant any value they like. The `__Host-`
      // prefix is what keeps sibling subdomains from doing that. Planting does not help an
      // attacker anyway: the code redeems only with the verifier whose challenge asterism saw.
      const value = Buffer.from(JSON.stringify({ v: verifier, s: state })).toString("base64url");
      const params = new URLSearchParams({ state, code_challenge: challenge, code_challenge_method: "S256" });
      return {
        redirectTo: `${base}/oauth/link/confirm?${params}`,
        cookie: `${name}=${value}; ${attributes}; Max-Age=${COOKIE_MAX_AGE_S}`,
      };
    },

    async finish(code: string, cookieHeader: string | undefined): Promise<LinkFinish> {
      if (typeof code !== "string" || code === "") throw fail("Link code is missing");
      const raw = readCookie(cookieHeader, name);
      if (raw === undefined) throw fail("Link cookie is missing");
      const { verifier, state } = parseCookieValue(raw);
      const linkState = await verifyLinkState(state);
      const redeemed = await redeem(code, verifier);
      if (redeemed.resource !== config.audience) throw fail("Link confirmation is for a different resource");
      if (redeemed.sub !== linkState.sub) throw fail("Link confirmation is for a different user");
      if (redeemed.jti !== linkState.jti) throw fail("Link confirmation is for a different link attempt");
      return {
        sub: linkState.sub,
        jti: linkState.jti,
        state,
        claims: redeemed.claims,
        returnUrl(outcome, errorDescription) {
          const params = new URLSearchParams({ state, outcome });
          if (errorDescription !== undefined) params.set("error_description", errorDescription);
          return `${base}/oauth/link/return?${params}`;
        },
        clearCookie,
      };
    },
  };
}
