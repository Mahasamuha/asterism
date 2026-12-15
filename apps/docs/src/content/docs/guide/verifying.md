---
title: Verifying tokens
description: Create a verifier, configure it, read the principal, and understand revocation and token lifetime.
---

[`createVerifier`](/asterism-proxy/api/functions/createverifier/) returns a [`Verifier`](/asterism-proxy/api/interfaces/verifier/) bound to one issuer and one audience. Create it once at startup and reuse it: it owns the JWKS cache.

```ts
import { createVerifier } from "@mahasamuha/asterism-verify";

const verifier = createVerifier({
  issuer: "https://auth.example.com",
  audience: "https://files.example.com/mcp",
});

const principal = await verifier.verify(token); // throws TokenValidationError
```

`verify` takes the bare token (no `Bearer ` prefix) and throws [`TokenValidationError`](/asterism-proxy/api/classes/tokenvalidationerror/) on any failure. See [Errors](/asterism-proxy/guide/errors/).

## Configuration

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/):

| Option | Required | Meaning |
| --- | --- | --- |
| `issuer` | yes | The proxy's issuer URL (its `ISSUER_URL`). Tokens must carry exactly this `iss`. |
| `audience` | yes | This server's registered resource identifier. Exactly one string. |
| `jwksUri` | no | Where to fetch signing keys. Defaults to discovery from the issuer. |
| `maxStaleMs` | no | How long cached keys stay usable when the issuer is unreachable. Default 24 hours. |
| `allowedActors` | no | Actor client ids accepted on delegated tokens. See [Delegated tokens](/asterism-proxy/guide/delegated-tokens/). |
| `insecureCookies` | no | Local HTTP development only; see [Linking accounts](/asterism-proxy/guide/linking/#local-development). |

Discovery (RFC 8414) fetches `/.well-known/oauth-authorization-server` from the issuer, with the issuer's path appended if it has one.

## What `verify` checks

- The signature, against the issuer's JWKS. The signing key's `alg` is the only algorithm accepted. A published key that cannot be imported (for example one without `alg`) fails as `invalid_signature`.
- `iss` equals the configured issuer exactly; `exp` and `nbf` are honored.
- `aud` is a **single string** equal to `audience`. An array is rejected even if it contains your identifier, so a token minted for one MCP server cannot be replayed against another.
- A header `typ` other than `at+jwt` (or `application/at+jwt`, case-insensitive) is rejected as `invalid_token_type`. A missing `typ` is accepted, because older proxies did not set it.
- `sub` is a non-empty string, `client_id` is a string and `exp` is a number. An `iat` more than 60 seconds in the future is rejected as `not_yet_valid`.
- A token with an `act` claim is rejected unless the actor is allowed.

## The JWKS cache

- Keys are cached in memory and honor `Cache-Control: max-age` on the JWKS response (default one hour), and are refreshed on an unknown `kid`. Refreshes are rate limited, so a stream of junk `kid` values cannot hammer the issuer.
- If a refresh fails, the cached keys are still used, so a proxy outage does not break tokens that were already issued. This lasts only `maxStaleMs` after the last successful fetch. Past that, `verify` throws `jwks_unavailable`, so a key removed after a compromise cannot stay trusted indefinitely.
- A `jwks_uri` (discovered or configured) must be `https:`; `http:` is accepted only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) for development. With discovery, the document's `issuer` must exactly equal the configured one.
- Requests time out after 10 seconds, redirects are not followed, and responses are capped at 256 KB (JWKS) and 64 KB (discovery).

## The principal

[`Principal`](/asterism-proxy/api/interfaces/principal/):

| Field | Meaning |
| --- | --- |
| `subject` | The asterism user id (`sub`). |
| `clientId` | The OAuth client the token was issued to. |
| `scopes` | Granted scopes, split from the `scope` claim. |
| `expiresAt` | A `Date` from `exp`. |
| `claims` | Extra identity claims; see below. |
| `actor` | Set only for delegated tokens: `{ sub }`. |

## Identity claims

`principal.claims` holds every payload claim except the registered and protocol ones (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `client_id`, `scope`, `act`). For example `email`, `groups` or `constellation_username`, when the proxy releases them to your server. It is always present (an empty object when there are none), and a fresh plain object per call.

Values are passed through as-is: validate their shape yourself. Keys named `__proto__`, `constructor` and `prototype` are dropped, so a hostile payload cannot tamper with prototypes downstream.

## Revocation and token lifetime

Access tokens are self-contained JWTs. The proxy issues them with a 15-minute lifetime, or 5 minutes when the token carries a short-lived scope such as a step-up scope. Revoking a grant at the proxy stops refresh, but an outstanding access token stays valid until it expires. That is the deliberate trade-off for not needing an introspection call on every request.

If 15 minutes is too long for an operation, put it behind a [step-up scope](/asterism-proxy/guide/scopes/#step-up-and-insufficient_scope), which gets the shorter lifetime.
