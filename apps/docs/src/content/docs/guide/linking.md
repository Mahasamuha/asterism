---
title: Linking accounts
description: The module side of asterism's account-linking hook (start, finish, PKCE confirmation) and what a module must enforce itself.
---

A module often needs the asterism user tied to an account in its own backend before it can do anything useful. The link hook lets it do that during the Connect flow. The module owns linking: its own page, its own backend credentials, its own retries. asterism owns the redirect around it. The full protocol, operator approval and policy are in [docs/link-hook.md](https://github.com/Mahasamuha/asterism/blob/main/docs/link-hook.md); this page covers what a module author does with this library.

## Publish a link URL

Pass `linkUrl` to the metadata helpers; they emit it as `link_url`:

```ts
import { protectedResourceMetadataHandler, protectedResourceMetadataPath } from "@mahasamuha/asterism-verify";

app.get(
  protectedResourceMetadataPath(config.audience),
  protectedResourceMetadataHandler(config, { scopesSupported: ["read"], linkUrl: "https://module.example/asterism/link" }),
);
```

The helpers check the URL against the same rules asterism applies and throw when the handler is created, so a bad URL fails at startup rather than when the operator approves it. `buildProtectedResourceMetadata` takes the same option.

Publishing is a request: it takes effect only after an operator approves it. The URL must be `https:` on the default port, or `http:` on a loopback host for local development, and not on asterism's own origin.

## Why the state is not enough

After the user consents, asterism sends the browser to `GET <link_url>?state=<JWT>`. The `state` is a bearer token: whoever holds the URL can complete the flow. If an attacker forwards their URL to a victim and the module acts on `state` alone, the victim signs in to their backend account and the module stores that link against the attacker's asterism user.

So the module must first prove that the browser in front of it is the one asterism authenticated as the user. That proof is a PKCE (RFC 7636) confirmation:

1. asterism redirects the browser to `GET <link_url>?state=<JWT>`. The module verifies the state, generates a PKCE verifier, stores it (and the state) in a cookie, and redirects the browser to `<issuer>/oauth/link/confirm?state=...&code_challenge=...&code_challenge_method=S256`.
2. asterism checks that the browser is the user's and redirects back to `<link_url>?code=<one-time code>`.
3. The module reads and clears its cookie, then POSTs `code` and `code_verifier` to `<issuer>/oauth/link/redeem`. A 200 returns `{ sub, resource, jti, claims }`, where `claims` holds the identity claims the user consented to release to this resource (the same ones the first access token will carry; `{}` when none); the module checks that `resource` is its own identifier and that `sub` and `jti` match the state.
4. Only then does the module run its backend sign-in and store the link for `sub`. Afterwards it redirects to `<issuer>/oauth/link/return?state=<original JWT>&outcome=linked|cancelled|error[&error_description=...]`.

`verifier.link` does steps 1 to 3 and builds the step 4 URL. [`createLinkHandlers`](/asterism/api/functions/createlinkhandlers/) wraps it for Express.

## With Express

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

- `start(req, res)` handles `?state=`: verifies it, appends the cookie, sets `Cache-Control: no-store` and redirects (302) to asterism's confirm endpoint.
- `finish(req, res)` handles `?code=`: always appends the cookie-clearing header, even if it then throws, and resolves with `{ sub, jti, state, claims, returnUrl }`. Run your backend sign-in only after it resolves.
- `returnUrl(outcome, errorDescription?)` builds the return URL. `outcome` is `"linked"`, `"cancelled"` or `"error"`; `errorDescription` is used only with `"error"`. Use `returnUrl("cancelled")` if the user backs out in your UI. asterism writes `error_description` to its logs and never shows it to the user.
- If the user is already linked, still run the confirmation, then return `linked` straight away.

`start` and `finish` throw `TokenValidationError` on any failure. See [Errors](/asterism/guide/errors/#link-reasons). Render your own error page and do not link.

## Without Express

Call the helper directly:

- `verifier.link.start(state)` returns `{ redirectTo, cookie }`. Send a 302 to `redirectTo` and the `cookie` as a `Set-Cookie` header.
- `verifier.link.finish(code, cookieHeader)` returns `{ sub, jti, state, claims, returnUrl, clearCookie }`. `cookieHeader` is the request's `Cookie` header. Send `clearCookie` as a `Set-Cookie` header.
- `verifier.link.clearCookie` is the same deleting value, for clearing the cookie even when `finish` fails.

See [`LinkHelper`](/asterism/api/interfaces/linkhelper/).

## The cookie

The cookie is named `__Host-asterism-link` with `Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`, and holds the verifier and the state. It is not signed, on purpose: the verifier is itself the secret, and the `__Host-` prefix stops sibling subdomains from planting one. Your link URL must therefore be served over https on a host that can set a `__Host-` cookie (no `Domain`, path `/`).

## Local development

`insecureCookies: true` in the verifier config drops the `__Host-` prefix and `Secure`, so the flow works on `http://localhost`. **Use it for local development only.** Without those attributes the cookie can be planted over plain http and from sibling subdomains, which removes the protection described above. The issuer itself must still be https, or an http loopback host.

## Modules that do not use the helper

asterism cannot enforce any of this; the module is responsible for all of it:

- Verify the state with `verifier.verifyLinkState(state)`: signature, `typ` `link-state+jwt`, `iss`, `resource` equal to your identifier and no `aud`, `sub`, `jti` and an unexpired `exp`.
- Generate a PKCE S256 verifier per attempt (32 random bytes, base64url) and keep it in a `__Host-` `Secure` `HttpOnly` cookie. Never take the verifier from the URL or any other attacker-controllable input.
- Redeem the code at `/oauth/link/redeem` with that verifier before doing anything else, and treat anything other than a 200 with string `sub`, `resource` and `jti` as failure. `claims`, if present, must be an object (an older issuer omits it; the helper treats that as `{}`).
- Check that `resource` is your own identifier and that `sub` and `jti` equal the state's.
- Clear the cookie when the code comes back, whether or not redemption succeeds.
- Never store a link, or sign in to the backend on the user's behalf, before redemption has succeeded.

`verifyLinkState` uses the same keys and issuer as `verify`, and your configured `audience`. A link state names its resource in a private `resource` claim and carries no `aud`, so a leaked state cannot pass as an access token at a server whose JWT check ignores `typ`. It requires `resource` to be a single string equal to `audience` (`invalid_audience` otherwise) and rejects a state with any `aud` claim as `invalid_link_state`. A missing `typ` is rejected, and access tokens and link states are not interchangeable: `verify` rejects a link state as `invalid_token_type`. Missing or malformed `sub`, `jti` or `exp` give `invalid_link_state`. It returns `{ sub, jti, expiresAt }` and does not enforce single use of `jti`: asterism does that when the browser returns.

## What the module must enforce itself

- **Required linking is not enforced by this flow.** A `required` link policy shapes only the user's path through asterism. The `linked` outcome on `/oauth/link/return` is not authenticated: anyone who holds a state can send that outcome. The module must itself refuse service to any user it has not linked, rather than assuming everyone who reaches it went through the flow. Handle an unlinked `sub` on every call; users can unlink later and backend credentials can be revoked.
- **Your link pages may redirect anywhere**, including to a third-party sign-in. asterism reaches the link URL through a rendered page, not as part of its consent form submission, so the redirect chain is not constrained by the form's navigation rules.
- **The user must come back in the same browser** that started the flow. The state is single use and expires; return to asterism once, with a final outcome.
