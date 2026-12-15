import { importJWK, jwtVerify, decodeProtectedHeader, errors as joseErrors, type JWTPayload } from "jose";
import { JwksCache } from "./jwks-cache.js";
import { createLinkHelper, type LinkHelper } from "./link.js";

/** Configuration for `createVerifier` and the Express helpers. */
export interface VerifierConfig {
  /** The asterism proxy's issuer URL (its `ISSUER_URL`). Tokens must carry exactly this `iss`. */
  issuer: string;
  /** This server's resource identifier, exactly one. Tokens must carry exactly this string as `aud`. */
  audience: string;
  /** Where to fetch the signing keys. Defaults to discovery from `issuer` (RFC 8414). Must be
   * https; http is accepted only for loopback hosts. */
  jwksUri?: string;
  /** Longest, in ms, cached signing keys are still used after the last successful JWKS fetch
   * when refreshes fail. Default 24 hours. Past it, verify throws `jwks_unavailable`. */
  maxStaleMs?: number;
  /** Actor client ids (the `act.sub` of RFC 8693 delegated tokens) this server accepts tokens
   * from. A delegated token still names the user's original client in `client_id`, so a server
   * that has not opted in cannot tell a call through an actor from the client's own: by default
   * (absent or empty) any token with an `act` claim is rejected, as `actor_not_allowed`. Entries
   * must be non-empty strings. */
  allowedActors?: readonly string[];
  /** LOCAL HTTP DEVELOPMENT ONLY. Drops the `__Host-` prefix and the `Secure` attribute from the
   * account-linking cookie so it works on `http://localhost`. Without `Secure` and the prefix,
   * the cookie can be planted or read over plain http and sibling subdomains can overwrite it,
   * which defeats the forwarded-URL protection of `verifier.link`. Never set it in production.
   * Default false. */
  insecureCookies?: boolean;
}

const MAX_IAT_SKEW_S = 60;

/** The authenticated caller of a request, taken from a verified access token. */
export interface Principal {
  /** The asterism user id (the token's `sub`). */
  subject: string;
  /** The OAuth client the token was issued to (`client_id`). */
  clientId: string;
  /** The scopes granted, from the space-separated `scope` claim. */
  scopes: string[];
  /** When the token expires (`exp`). */
  expiresAt: Date;
  /** Set when the token was issued by RFC 8693 token exchange: the client acting on the user's
   * behalf (the `act` claim's `sub`). `subject` is still the user and `clientId` the user's
   * original client. Undefined for ordinary tokens; delegated tokens are rejected unless the
   * actor is in `VerifierConfig.allowedActors`. */
  actor?: {
    /** The actor's client id (the `act` claim's `sub`). */
    sub: string;
  };
  /** Every payload claim except the registered/protocol ones (`iss`, `sub`, `aud`, `exp`, `nbf`,
   * `iat`, `jti`, `client_id`, `scope`, `act`), e.g. `email` or `groups`. Values are passed through
   * unvalidated: checking their shape is the resource server's job. Always present; a plain
   * object that is fresh per call, and never carries `__proto__`, `constructor` or `prototype`. */
  claims: Record<string, unknown>;
}

const PROTOCOL_CLAIMS = new Set(["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "client_id", "scope", "act"]);
// A JSON payload can carry an own "__proto__" key; copying it by assignment would swap the
// prototype of the result, so these keys are dropped rather than copied.
const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function extraClaims(payload: JWTPayload): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(payload)) {
    if (PROTOCOL_CLAIMS.has(name) || UNSAFE_KEYS.has(name)) continue;
    out[name] = value;
  }
  return out;
}

// RFC 8693 §4.1. Only `sub` is kept: nested `act` (the delegation chain) and other members are
// ignored. Returns null when `act` is present but has no non-empty string `sub`.
function actorOf(act: unknown): { sub: string } | null {
  if (typeof act !== "object" || act === null || Array.isArray(act)) return null;
  const sub = (act as Record<string, unknown>)["sub"];
  return typeof sub === "string" && sub !== "" ? { sub } : null;
}

/** Why a token was rejected; the `reason` of a `TokenValidationError`. */
export type TokenValidationReason =
  | "malformed"
  | "unknown_kid"
  | "jwks_unavailable"
  | "invalid_signature"
  | "invalid_token_type"
  | "invalid_issuer"
  | "array_audience"
  | "invalid_audience"
  | "expired"
  | "not_yet_valid"
  | "missing_claims"
  | "actor_not_allowed"
  | "invalid_link_state"
  | "link_confirmation_failed";

/** Thrown when a token, link state or link confirmation fails verification. `reason` says why. */
export class TokenValidationError extends Error {
  /** The machine-readable failure reason. */
  readonly reason: TokenValidationReason;
  /** Creates an error with the given `reason` and a human-readable `message`. */
  constructor(reason: TokenValidationReason, message: string) {
    super(message);
    this.name = "TokenValidationError";
    this.reason = reason;
  }
}

/** The checked content of a link-state JWT (see `Verifier.verifyLinkState`). */
export interface LinkState {
  /** The asterism user id the link is for. */
  sub: string;
  /** The state's nonce. Not tracked here: asterism enforces single use when the browser returns. */
  jti: string;
  /** When the state expires (`exp`). */
  expiresAt: Date;
}

/** A verifier bound to one issuer and audience; create it with `createVerifier`. */
export interface Verifier {
  /** Verifies an access token (signature, `iss`, `aud`, `exp`, `nbf`, `typ`, required claims) and
   * returns the caller. Throws `TokenValidationError`. */
  verify(token: string): Promise<Principal>;
  /** Verifies the `state` JWT asterism puts on a resource server's link URL (T23): signature
   * against the issuer's JWKS, `typ` `link-state+jwt`, `iss`, `resource` = this server (and no
   * `aud` claim), `sub`, `jti`
   * and a future `exp`. Throws `TokenValidationError`. Does not enforce single use of `jti`. */
  verifyLinkState(state: string): Promise<LinkState>;
  /** Account-linking helper (T23): `start` at the link URL, `finish` when asterism sends the
   * browser back with a code. See `LinkHelper`. */
  link: LinkHelper;
}

/** The `typ` rule for one kind of JWT this issuer signs. */
interface TokenType {
  pattern: RegExp;
  /** Whether a token with no `typ` header is rejected. */
  required: boolean;
  /** Shown in the rejection message. */
  name: string;
  /** The claim that names this server. Access tokens use the registered `aud`. Link state uses
   * the private `resource` and must carry no `aud` at all, so a leaked state can't pass as an
   * access token at a module whose JWT check ignores `typ`. */
  audienceClaim: "aud" | "resource";
}

// RFC 9068 §4: an access token's typ is "at+jwt" (case-insensitive, optionally the full media
// type). A missing typ is accepted (proxies before this release did not set it).
const ACCESS_TOKEN: TokenType = { pattern: /^(?:application\/)?at\+jwt$/i, required: false, name: "at+jwt", audienceClaim: "aud" };
// Link state has always carried a typ, so a missing one is rejected.
const LINK_STATE: TokenType = { pattern: /^(?:application\/)?link-state\+jwt$/i, required: true, name: "link-state+jwt", audienceClaim: "resource" };

/** Creates a verifier. JWKS are fetched lazily on first use and cached in memory. Throws if
 * `allowedActors` has an entry that is not a non-empty string. */
export function createVerifier(config: VerifierConfig): Verifier {
  const allowedActors = new Set(config.allowedActors ?? []);
  for (const actor of allowedActors) {
    if (typeof actor !== "string" || actor === "") throw new Error("Invalid allowedActors entry: must be a non-empty string");
  }
  const jwksCache = new JwksCache(config.issuer, config.jwksUri, { maxStaleMs: config.maxStaleMs });

  // The one code path for key lookup, typ check, signature, iss/exp/nbf and aud. Callers add
  // their own claim checks on the returned payload.
  async function verifyJwt(token: string, tokenType: TokenType): Promise<JWTPayload> {
    let kid: string | undefined;
    let typ: string | undefined;
    try {
      ({ kid, typ } = decodeProtectedHeader(token));
    } catch {
      throw new TokenValidationError("malformed", "Token is not a well-formed JWT");
    }
    if (!kid) {
      throw new TokenValidationError("malformed", "Token header is missing kid");
    }

    let jwk: Awaited<ReturnType<JwksCache["getKey"]>>;
    try {
      jwk = await jwksCache.getKey(kid);
    } catch {
      // Only reachable on a cold cache — once keys are cached, refresh failures are served stale.
      throw new TokenValidationError("jwks_unavailable", "Signing keys could not be fetched from the issuer");
    }
    if (!jwk) {
      throw new TokenValidationError("unknown_kid", `No key found for kid "${kid}"`);
    }

    let key: Awaited<ReturnType<typeof importJWK>>;
    try {
      key = await importJWK(jwk, jwk.alg);
    } catch {
      // The issuer published a key we can't use (no alg, bad parameters).
      // Nothing can be verified against it, so it is a signature failure.
      throw new TokenValidationError("invalid_signature", `Signing key "${kid}" could not be imported`);
    }

    // Rejects other JWTs from the same issuer, e.g. an ID token.
    if ((typ === undefined && tokenType.required) || (typ !== undefined && !tokenType.pattern.test(typ))) {
      throw new TokenValidationError("invalid_token_type", `Token typ is not ${tokenType.name}`);
    }

    let payload: JWTPayload;
    try {
      // Deliberately not passing `audience` here — jose's own audience
      // check accepts a payload.aud ARRAY that merely contains the
      // expected value, which is exactly the multi-audience confusion
      // this whole design exists to prevent (§1 requirement 2). Verify
      // signature/iss/exp/nbf via jose, then check aud manually below.
      ({ payload } = await jwtVerify(token, key, {
        issuer: config.issuer,
        // Pinned to the key's own alg, so the token's header can't pick another.
        algorithms: [jwk.alg as string],
      }));
    } catch (err) {
      if (err instanceof joseErrors.JWTExpired) {
        throw new TokenValidationError("expired", "Token has expired");
      }
      if (err instanceof joseErrors.JWTClaimValidationFailed) {
        if (err.claim === "iss") throw new TokenValidationError("invalid_issuer", "Token issuer does not match");
        if (err.claim === "nbf") throw new TokenValidationError("not_yet_valid", "Token is not yet valid");
        throw new TokenValidationError("missing_claims", "Token is missing a required claim");
      }
      throw new TokenValidationError("invalid_signature", "Token signature verification failed");
    }

    // Requirement 2 (§1): the audience must be a single string. Reject an array
    // outright, even one that happens to contain the right value.
    if (tokenType.audienceClaim === "resource" && payload.aud !== undefined) {
      throw new TokenValidationError("invalid_link_state", "Link state must not carry an aud claim");
    }
    const audience: unknown = payload[tokenType.audienceClaim];
    if (Array.isArray(audience)) {
      throw new TokenValidationError("array_audience", "Token audience must be a single string, not an array");
    }
    if (audience !== config.audience) {
      throw new TokenValidationError("invalid_audience", "Token audience does not match this server");
    }
    return payload;
  }

  async function verifyLinkState(state: string): Promise<LinkState> {
    const payload = await verifyJwt(state, LINK_STATE);
    if (typeof payload.sub !== "string" || payload.sub === "" || typeof payload.jti !== "string" || payload.jti === "" || typeof payload.exp !== "number") {
      throw new TokenValidationError("invalid_link_state", "Link state is missing required claims (sub, jti, exp)");
    }
    return { sub: payload.sub, jti: payload.jti, expiresAt: new Date(payload.exp * 1000) };
  }

  return {
    verifyLinkState,
    link: createLinkHelper(config, verifyLinkState),

    async verify(token: string): Promise<Principal> {
      const payload = await verifyJwt(token, ACCESS_TOKEN);

      if (typeof payload.sub !== "string" || payload.sub === "" || typeof payload["client_id"] !== "string" || typeof payload.exp !== "number") {
        throw new TokenValidationError("missing_claims", "Token is missing required claims (sub, client_id, exp)");
      }

      // iat is informational, but a far-future value signals a broken or
      // malicious issuer clock; allow 60 s of skew.
      if (payload.iat !== undefined && typeof payload.iat !== "number") {
        throw new TokenValidationError("missing_claims", "Token iat claim is not a number");
      }
      if (payload.iat !== undefined && payload.iat > Date.now() / 1000 + MAX_IAT_SKEW_S) {
        throw new TokenValidationError("not_yet_valid", "Token was issued in the future");
      }

      // Delegated tokens (RFC 8693) are opt-in: once `act` is present it must be understood and
      // its actor allowed, because client_id still names the user's original client.
      let actor: { sub: string } | undefined;
      if (payload["act"] !== undefined) {
        const parsed = actorOf(payload["act"]);
        if (!parsed) throw new TokenValidationError("actor_not_allowed", "Token act claim is malformed");
        if (!allowedActors.has(parsed.sub)) throw new TokenValidationError("actor_not_allowed", "Token was issued to an actor this server does not accept");
        actor = parsed;
      }

      const scopeClaim = typeof payload["scope"] === "string" ? payload["scope"] : "";

      const principal: Principal = {
        subject: payload.sub,
        clientId: payload["client_id"],
        scopes: scopeClaim.split(" ").filter(Boolean),
        expiresAt: new Date(payload.exp * 1000),
        claims: extraClaims(payload),
      };
      if (actor) principal.actor = actor;
      return principal;
    },
  };
}
