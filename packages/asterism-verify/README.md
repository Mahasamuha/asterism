# @mahasamuha/asterism-verify

Verifies JWT access tokens issued by [asterism-proxy](https://github.com/Mahasamuha/asterism-proxy) inside an MCP resource server. It does no database work and makes no network calls other than fetching the proxy's JWKS (and discovery document) and, only when you use `link.finish`, the account-linking flow's server-to-server `POST <issuer>/oauth/link/redeem`.

- Checks the signature against the proxy's JWKS. Keys are cached in memory, honoring `Cache-Control: max-age`, and refreshed on an unknown `kid`. If a refresh fails the cached keys are still used, so a proxy outage doesn't break tokens that were already issued, but only for `maxStaleMs` (default 24 hours) after the last successful fetch. Past that, `verify` throws `jwks_unavailable`, so a key removed after a compromise can't stay trusted indefinitely.
- Requires an exact `iss`, and checks `exp` and `nbf`. `sub` must be a non-empty string, and an `iat` more than 60 seconds in the future is rejected as `not_yet_valid`.
- With discovery, the discovery document's `issuer` must exactly equal the configured `issuer`. A `jwks_uri` (discovered or configured) must be `https:`; `http:` is accepted only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) for development. Redirects are not followed, and responses are capped at 256 KB (JWKS) and 64 KB (discovery).
- `aud` must be a **single string** equal to this server's identifier. Array audiences are rejected outright, so a token minted for one MCP server can't be replayed against another.
- JWKS and discovery requests time out after 10 seconds. A signing key the issuer publishes but that can't be imported (for example one without `alg`) fails as `invalid_signature`.
- The key's `alg` is the only algorithm accepted. A token whose header `typ` is something other than `at+jwt` (or `application/at+jwt`, case-insensitive) is rejected as `invalid_token_type`; a missing `typ` is accepted, since proxies before this release did not set it.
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
  issuer: "https://auth.example.com",        // the proxy's ISSUER_URL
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
// asterism won't register a server that declares no scopes; see "Advertising scopes".
app.get(protectedResourceMetadataPath(config.audience), protectedResourceMetadataHandler(config));

// 401s carry WWW-Authenticate with resource_metadata pointing at the document above
app.use("/mcp", createBearerAuthMiddleware(config));
```

If the signing keys can't be fetched (`jwks_unavailable`), the middleware answers **503** with `Retry-After: 30` and a JSON error, and no `WWW-Authenticate` challenge, because the token was not shown to be bad and re-authenticating won't help. Every other failure stays 401.

On success the middleware sets `req.principal`; type the request as `AuthenticatedRequest`. Browser-based MCP clients can only read the challenge if your CORS config lists `WWW-Authenticate` in `Access-Control-Expose-Headers`.

## Identity claims

`principal.claims` holds every payload claim except the registered/protocol ones (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `client_id`, `scope`, `act`), for example `email`, `groups` or `constellation_username` when the proxy releases them to your server. It is always present (an empty object when there are none). Values are passed through as-is; validate their shape yourself.

It is a fresh plain object per call. Keys named `__proto__`, `constructor` and `prototype` are dropped, so a hostile payload can't tamper with prototypes downstream.

## Delegated tokens

A token issued by RFC 8693 token exchange carries an `act` claim naming the client acting on the user's behalf. Its `client_id` is still the user's original client, so a server that ignores `act` could not tell a call made through an actor from the client's own. Delegated tokens are therefore **rejected unless you opt in** with `allowedActors`, the actor client ids you accept:

```ts
const config = { issuer, audience, allowedActors: ["https://module.example.test/client.json"] };
```

- A token with `act` is rejected with `TokenValidationError` reason `actor_not_allowed` when `allowedActors` is absent or empty, when `act.sub` is not listed, or when `act` is malformed (no non-empty string `sub`). The Express middleware answers it like any invalid token (401, `error="invalid_token"`).
- An accepted token yields `principal.actor = { sub }`; `principal.subject` is still the user and `principal.clientId` the user's original client. `actor` is undefined for ordinary tokens. Only `act.sub` is read (nested `act` chains are ignored), and `act` never appears in `claims`.
- `allowedActors` entries must be non-empty strings; `createVerifier` throws otherwise.

## Advertising scopes

```ts
app.get(protectedResourceMetadataPath(config.audience), protectedResourceMetadataHandler(config, { scopesSupported: ["read", "write"] }));
```

The optional second argument adds `scopes_supported` to the metadata; without it the member is omitted. The document is valid RFC 9728 either way, but the asterism proxy refuses to register a server whose metadata declares no scopes ("Metadata declares no scopes"), so pass `scopesSupported` or `scopes` with at least one scope of your own (`offline_access` doesn't count; it's only a hint to clients). Claude.ai requests exactly the scopes listed there, so leave step-up-only scopes such as `admin` out.

To describe the server and its scopes to the proxy, pass `resourceName` and `scopes` instead:

```ts
app.get(
  protectedResourceMetadataPath(config.audience),
  protectedResourceMetadataHandler(config, {
    resourceName: "Constellation",
    offlineAccess: true,
    scopes: [
      { name: "relay", description: "Use your Constellation shares" },
      { name: "admin", description: "Administer the relay", stepUp: true },
      { name: "wipe", description: "Delete every share", freshSignIn: true },
    ],
  }),
);
```

This emits `resource_name` and an `asterism_scopes` member, an extension to RFC 9728 (which has no per-scope descriptions and no way to mark a scope step-up only or as needing a fresh sign-in):

```json
{
  "resource": "https://relay.example/mcp",
  "resource_name": "Constellation",
  "authorization_servers": ["https://asterism.example"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["relay", "offline_access"],
  "asterism_scopes": [
    { "name": "relay", "description": "Use your Constellation shares" },
    { "name": "admin", "description": "Administer the relay", "step_up": true },
    { "name": "wipe", "description": "Delete every share", "fresh_sign_in": true }
  ]
}
```

- Each scope is at one of three levels, and the levels nest:

  | Level | In `scopes_supported` | Kept for refresh | Fresh sign-in |
  | --- | --- | --- | --- |
  | normal | yes | yes | no |
  | `stepUp` (implies `shortLived`) | no | no | no |
  | `freshSignIn` (implies `stepUp`) | no | no | yes |

  `shortLived` on its own gives a scope a 5-minute access token that is not kept on the grant, while it stays in `scopes_supported`.
- What asterism enforces: a `stepUp` scope is never stored on the grant and never refreshed, so getting it again means a new authorization and a consent screen. A `freshSignIn` scope additionally makes asterism re-authenticate the user (not a silent SSO sign-in) before consent. asterism cannot tell whether a request followed a 403 challenge, so "only on a step-up" is the client's behaviour; it is kept honest by keeping the scope out of `scopes_supported`, which is what Claude.ai requests from. Request a step-up scope through an `insufficient_scope` challenge.
- `scopes_supported` is derived: exactly the scopes that are neither `stepUp` nor `freshSignIn`, in order, then `offline_access` when `offlineAccess` is set.
- `stepUp`, `shortLived` and `freshSignIn` are omitted from the output when false. The implications are applied by asterism, so `freshSignIn: true` alone is enough.
- `offlineAccess: true` adds `offline_access` to `scopes_supported`. The proxy issues refresh tokens only to clients that ask for it, and Claude.ai asks for exactly what is listed, so set it unless every connection should end when its access token expires. It is the proxy's scope, not yours: it never appears in `asterism_scopes`, and declaring `offline_access` or `openid` in `scopes` throws.
- `scopes` and `scopesSupported` are alternatives; passing both throws.
- Options are validated when the handler is created, with the same rules the proxy applies when it fetches your metadata, so a document the proxy would refuse fails here instead: scope names follow the same rules as `requireScopes` (RFC 6749 scope tokens), must be unique, at most 50 scopes (also for `scopesSupported`, which may not list `openid`); each description is a non-empty string of at most 300 characters; `resourceName` is non-empty and at most 200 characters; `resourceName` and descriptions may not contain control or format characters (bidi overrides, zero-width characters) or line/paragraph separators. Ordinary non-ASCII text such as `Café` is fine.

Servers that don't use Express can serve the same document with `buildProtectedResourceMetadata(config, options)`, which returns the JSON object and throws on the same validation errors.

## Step-up (`insufficient_scope`)

```ts
import { requireScopes, sendInsufficientScope } from "@mahasamuha/asterism-verify";

app.use("/mcp", createBearerAuthMiddleware(config));
app.post("/mcp/admin", requireScopes(config, "admin"), handler);

// or by hand, inside a handler:
sendInsufficientScope(res, config, ["admin"], "Admin scope required");
```

A missing scope answers **403** with `WWW-Authenticate: Bearer realm="<aud>", resource_metadata="<url>", error="insufficient_scope", scope="admin"` (RFC 6750 §3.1) and a JSON `{ error, error_description }` body. `requireScopes` must run after the bearer middleware; with no `req.principal` it fails closed with the same 401 challenge. Scope strings that are not RFC 6749 scope tokens (printable ASCII only; no whitespace, `"` or backslash; not empty) throw when the middleware is created (or when `sendInsufficientScope` is called).

## Account linking (T23)

After a user consents, asterism can send the browser to a resource server's approved link URL so the server can link the user's backend account. The URL carries a `state` JWT, which is a bearer token: whoever holds the URL can complete the flow. If a victim opens a URL forwarded by an attacker, the module would link the victim's backend account to the attacker's asterism user. So the module must not act on `state` alone. The flow adds a proof that the browser finishing it is the one asterism authenticated as the user (PKCE, RFC 7636):

Publish the link URL with the metadata helpers' `linkUrl` option (`protectedResourceMetadataHandler(config, { scopes, linkUrl: "https://module.example/link" })`), which emits `link_url` and checks it against asterism's rules (https on the default port or http on a loopback host, no credentials or fragment, at most 2048 characters, not the issuer's origin). It takes effect only after an asterism operator approves it.

1. Asterism redirects the browser to `GET <link_url>?state=<JWT>`. The module verifies the state, generates a PKCE verifier, stores it (and the state) in a cookie, and redirects the browser to `<issuer>/oauth/link/confirm?state=...&code_challenge=...&code_challenge_method=S256`.
2. Asterism checks that the browser is the user's and redirects back to `<link_url>?code=<one-time code>`.
3. The module reads and clears its cookie, then POSTs `code` and `code_verifier` to `<issuer>/oauth/link/redeem`. A 200 returns `{ sub, resource, jti }`; the module checks `resource` is its own identifier and that `sub` and `jti` match the state.
4. Only then does the module run its backend sign-in and store the link for `sub`. Afterwards it redirects to `<issuer>/oauth/link/return?state=<original JWT>&outcome=linked|cancelled|error[&error_description=...]`.

`verifier.link` does steps 1 to 3 and builds the step 4 URL; `createLinkHandlers` wraps it for Express.

```ts
import { createLinkHandlers, createVerifier, TokenValidationError } from "@mahasamuha/asterism-verify";

const verifier = createVerifier(config);
const link = createLinkHandlers(verifier);

app.get("/asterism/link", async (req, res) => {
  try {
    if (typeof req.query.state === "string") return await link.start(req, res); // sets cookie, 302 to asterism
    const { sub, returnUrl } = await link.finish(req, res); // redeemed and checked; clears the cookie
    try {
      await signInToBackendAndStoreLink(sub); // your code; nothing is linked before this point
      res.redirect(returnUrl("linked"));
    } catch {
      res.redirect(returnUrl("error", "Could not sign in to the backend"));
    }
  } catch (err) {
    if (!(err instanceof TokenValidationError)) throw err;
    res.status(400).send("This link request could not be confirmed. Start again from your MCP client.");
  }
});
```

`start` and `finish` throw `TokenValidationError` on any failure: an invalid or expired state (the usual reasons), or `link_confirmation_failed` for a missing or malformed cookie, a code the issuer refuses, an unreachable issuer, or a `resource`, `sub` or `jti` mismatch. Render your own error page and do not link. Use `returnUrl("cancelled")` if the user backs out in your UI.

Without Express, call `verifier.link.start(state)` (returns `{ redirectTo, cookie }`; send a 302 and a `Set-Cookie` header) and `verifier.link.finish(code, cookieHeader)` (returns `{ sub, jti, returnUrl, clearCookie }`; send `clearCookie` as a `Set-Cookie` header).

The cookie is named `__Host-asterism-link` with `Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`, and holds the verifier and state. It is not signed, on purpose: the verifier is itself the secret, and the `__Host-` prefix stops sibling subdomains from planting one. The module's link URL must therefore be served over https on a host that can set a `__Host-` cookie (no `Domain`, path `/`).

`insecureCookies: true` in the verifier config drops the `__Host-` prefix and `Secure` so the flow works on `http://localhost`. **Use it for local development only.** Without those attributes the cookie can be planted over plain http and from sibling subdomains, which removes the protection described above. The issuer itself must still be https, or an http loopback host.

If you do not use the helper, all of these are required. Asterism cannot enforce them; the module is responsible:

- Verify the state with `verifier.verifyLinkState(state)` (signature, `typ` `link-state+jwt`, `iss`, `resource` equal to your identifier and no `aud`, `sub`, `jti`, unexpired `exp`).
- Generate a PKCE S256 verifier (32 random bytes, base64url) per attempt, and keep it in a `__Host-` `Secure` `HttpOnly` cookie. Never take the verifier from the URL or any other attacker-controllable input.
- Redeem the code at `/oauth/link/redeem` with that verifier before doing anything else, and treat anything other than a 200 with `{ sub, resource, jti }` as failure.
- Check `resource` is your own identifier, and that `sub` and `jti` equal the state's.
- Clear the cookie when the code comes back, whether or not redemption succeeds.
- Never store a link, or sign in to the backend on the user's behalf, before redemption has succeeded.

`verifyLinkState` uses the same keys and issuer as `verify`, and your configured `audience`. A link state names its resource in a private `resource` claim and carries no `aud`, so a leaked state can't pass as an access token at a server whose JWT check ignores `typ`. `verifyLinkState` requires `resource` to be a single string equal to `audience` (`invalid_audience` otherwise) and rejects a state with any `aud` claim as `invalid_link_state`. A missing `typ` is rejected, and access tokens and link states are not interchangeable: `verify` keeps its `aud` checks. Missing or malformed `sub`, `jti` or `exp` give the reason `invalid_link_state`. It does not enforce single use of `jti`: asterism does that when the browser returns.

### What the module must enforce itself

- **Required linking is not enforced by this flow.** A `required` link policy is enforced only by the user's path through asterism. The `linked` outcome on `/oauth/link/return` is not authenticated: anyone who holds a state can send that outcome. The module must itself refuse service to any user it has not linked, rather than assuming everyone who reaches it went through the flow.
- **The module's link pages may redirect anywhere**, including to a third-party sign-in. asterism reaches the link URL through a rendered page, not as part of its consent form submission, so the redirect chain is not constrained by the form's navigation rules.

## Revocation

Access tokens are self-contained JWTs that the proxy issues with a 15-minute lifetime (5 minutes with a short-lived scope such as `admin`). Revoking a grant at the proxy stops refresh, but an outstanding access token stays valid until it expires. That is the deliberate trade-off for not needing an introspection call on every request.

## License

MIT
