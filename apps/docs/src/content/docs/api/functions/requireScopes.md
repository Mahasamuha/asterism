---
editUrl: false
next: false
prev: false
title: "requireScopes"
---

> **requireScopes**(`config`, ...`scopes`): `RequestHandler`

Defined in: [packages/asterism-verify/src/express.ts:159](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L159)

Middleware that requires every one of `scopes` on `req.principal`; mount it after
createBearerAuthMiddleware. Missing scopes get a 403 via sendInsufficientScope. With no
principal it fails closed with the same 401 challenge as the bearer middleware. Throws at
creation time on an invalid scope string.

## Parameters

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

### scopes

...`string`[]

## Returns

`RequestHandler`
