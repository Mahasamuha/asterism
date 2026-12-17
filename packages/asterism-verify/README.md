# @mahasamuha/asterism-verify

Verifies JWT access tokens issued by [asterism](https://github.com/Mahasamuha/asterism) inside an MCP resource server. It does no database work and makes no network calls other than fetching asterism's JWKS (and discovery document) and, only when you use `link.finish`, the account-linking flow's server-to-server `POST <issuer>/oauth/link/redeem`.

- Checks the signature against asterism's JWKS. Keys are cached in memory, honoring `Cache-Control: max-age`, and refreshed on an unknown `kid`. If a refresh fails the cached keys are still used, so an asterism outage doesn't break tokens that were already issued, but only for `maxStaleMs` (default 24 hours) after the last successful fetch. Past that, `verify` throws `jwks_unavailable`, so a key removed after a compromise can't stay trusted indefinitely.
- Requires an exact `iss`, and checks `exp` and `nbf`. `sub` must be a non-empty string, and an `iat` more than 60 seconds in the future is rejected as `not_yet_valid`.
- With discovery, the discovery document's `issuer` must exactly equal the configured `issuer`. A `jwks_uri` (discovered or configured) must be `https:`; `http:` is accepted only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) for development. Redirects are not followed, and responses are capped at 256 KB (JWKS) and 64 KB (discovery).
- `aud` must be a **single string** equal to this server's identifier. Array audiences are rejected outright, so a token minted for one MCP server can't be replayed against another.
- JWKS and discovery requests time out after 10 seconds. A signing key the issuer publishes but that can't be imported (for example one without `alg`) fails as `invalid_signature`.
- The key's `alg` is the only algorithm accepted. A token whose header `typ` is something other than `at+jwt` (or `application/at+jwt`, case-insensitive) is rejected as `invalid_token_type`; a missing `typ` is accepted, since earlier asterism releases did not set it.
- Failures throw a typed `TokenValidationError` with a `reason`.
- Optional Express helpers: bearer-auth middleware that emits RFC 9728 `WWW-Authenticate` challenges, and a protected-resource metadata handler.

## Install

```sh
npm install @mahasamuha/asterism-verify
```

Node 22 or later, ESM only. `express` is an optional peer dependency; you only need it for the Express helpers.

## Verify a token

```ts
import { createVerifier, TokenValidationError } from "@mahasamuha/asterism-verify";

const verifier = createVerifier({
  issuer: "https://auth.example.com",        // asterism's ISSUER_URL
  audience: "https://files.example.com/mcp", // this server's registered resource identifier
  // jwksUri is optional; it defaults to discovery from the issuer
  // (RFC 8414: /.well-known/oauth-authorization-server, with the issuer's path appended if it has one)
  // maxStaleMs is optional (default 24 hours): how long cached keys stay usable when the issuer is unreachable
});

try {
  const principal = await verifier.verify(token);
  // principal: { subject, clientId, scopes, expiresAt, claims, actor? }
} catch (err) {
  if (err instanceof TokenValidationError) console.warn(err.reason);
  throw err;
}
```

## Express

```ts
import express from "express";
import {
  createBearerAuthMiddleware,
  protectedResourceMetadataHandler,
  protectedResourceMetadataPath,
} from "@mahasamuha/asterism-verify";

const config = { issuer: "https://auth.example.com", audience: "https://files.example.com/mcp" };
const app = express();

// RFC 9728 §3.1: served at /.well-known/oauth-protected-resource/mcp for this audience.
// asterism won't register a server that declares no scopes; see https://mahasamuha.github.io/asterism/guide/scopes/
app.get(protectedResourceMetadataPath(config.audience), protectedResourceMetadataHandler(config));

// 401s carry WWW-Authenticate with resource_metadata pointing at the document above
app.use("/mcp", createBearerAuthMiddleware(config));
```

If the signing keys can't be fetched (`jwks_unavailable`), the middleware answers **503** with `Retry-After: 30` and a JSON error, and no `WWW-Authenticate` challenge, because the token was not shown to be bad and re-authenticating won't help. Every other failure stays 401.

On success the middleware sets `req.principal`; type the request as `AuthenticatedRequest`. Browser-based MCP clients can only read the challenge if your CORS config lists `WWW-Authenticate` in `Access-Control-Expose-Headers`.

## Documentation

Full docs: https://mahasamuha.github.io/asterism/

- [Verifying tokens](https://mahasamuha.github.io/asterism/guide/verifying/): configuration, the JWKS cache, identity claims, revocation and token lifetime.
- [Express helpers](https://mahasamuha.github.io/asterism/guide/express/): bearer middleware, `requireScopes`, RFC 9728 metadata handlers.
- [Scopes and step-up](https://mahasamuha.github.io/asterism/guide/scopes/): advertising scopes, `asterism_scopes`, `insufficient_scope`.
- [Delegated tokens](https://mahasamuha.github.io/asterism/guide/delegated-tokens/): `allowedActors`, the `act` claim, the token-exchange actor contract.
- [Linking accounts](https://mahasamuha.github.io/asterism/guide/linking/): the link hook from the module's side.
- [Errors](https://mahasamuha.github.io/asterism/guide/errors/): every `TokenValidationReason` and what to return.
- [API reference](https://mahasamuha.github.io/asterism/api/functions/createverifier/)

## Account linking: what a module must enforce

If you use account linking, asterism cannot enforce the safety of the flow for you. The `state` on your link URL is a bearer token, so never act on it alone: confirm the browser with the PKCE step (`createLinkHandlers` or `verifier.link` does this), and link nothing before the code has been redeemed. `finish` resolves with `{ sub, jti, state, claims, returnUrl }`. `state` is the link-state JWT, kept for building the return URL after a later backend round-trip. It is a bearer token valid for up to 10 minutes: do not log it, and keep it no longer than the link attempt; `claims` holds the identity claims the user consented to release to your server (as the first access token will carry them; `{}` when none), so you can bind the backend account by identity without waiting for a token. A `required` link policy only shapes the user's path through asterism, and the `linked` outcome is not authenticated, so your server must itself refuse users it has not linked. `insecureCookies` is for local development only. Details and the full list of requirements for modules that skip the helper: https://mahasamuha.github.io/asterism/guide/linking/

## License

MIT
