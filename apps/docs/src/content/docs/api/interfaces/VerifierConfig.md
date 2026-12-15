---
editUrl: false
next: false
prev: false
title: "VerifierConfig"
---

Defined in: [packages/asterism-verify/src/verify.ts:6](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L6)

Configuration for `createVerifier` and the Express helpers.

## Properties

### allowedActors?

> `optional` **allowedActors?**: readonly `string`[]

Defined in: [packages/asterism-verify/src/verify.ts:22](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L22)

Actor client ids (the `act.sub` of RFC 8693 delegated tokens) this server accepts tokens
from. A delegated token still names the user's original client in `client_id`, so a server
that has not opted in cannot tell a call through an actor from the client's own: by default
(absent or empty) any token with an `act` claim is rejected, as `actor_not_allowed`. Entries
must be non-empty strings.

***

### audience

> **audience**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:10](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L10)

This server's resource identifier, exactly one. Tokens must carry exactly this string as `aud`.

***

### insecureCookies?

> `optional` **insecureCookies?**: `boolean`

Defined in: [packages/asterism-verify/src/verify.ts:28](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L28)

LOCAL HTTP DEVELOPMENT ONLY. Drops the `__Host-` prefix and the `Secure` attribute from the
account-linking cookie so it works on `http://localhost`. Without `Secure` and the prefix,
the cookie can be planted or read over plain http and sibling subdomains can overwrite it,
which defeats the forwarded-URL protection of `verifier.link`. Never set it in production.
Default false.

***

### issuer

> **issuer**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:8](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L8)

The asterism proxy's issuer URL (its `ISSUER_URL`). Tokens must carry exactly this `iss`.

***

### jwksUri?

> `optional` **jwksUri?**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:13](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L13)

Where to fetch the signing keys. Defaults to discovery from `issuer` (RFC 8414). Must be
https; http is accepted only for loopback hosts.

***

### maxStaleMs?

> `optional` **maxStaleMs?**: `number`

Defined in: [packages/asterism-verify/src/verify.ts:16](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L16)

Longest, in ms, cached signing keys are still used after the last successful JWKS fetch
when refreshes fail. Default 24 hours. Past it, verify throws `jwks_unavailable`.
