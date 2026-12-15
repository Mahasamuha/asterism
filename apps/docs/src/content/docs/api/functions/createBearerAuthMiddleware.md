---
editUrl: false
next: false
prev: false
title: "createBearerAuthMiddleware"
---

> **createBearerAuthMiddleware**(`config`): `RequestHandler`

Defined in: [packages/asterism-verify/src/express.ts:100](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L100)

Bearer-token verification middleware. On success, attaches `principal` to
the request and calls next(); on failure, responds 401 with a
WWW-Authenticate challenge whose `resource_metadata` points at the RFC 9728
§3.1 metadata URL. If the signing keys can't be fetched (`jwks_unavailable`)
it responds 503 with `Retry-After: 30` and no challenge instead. Browser-based clients can only read that header if the
app's CORS config lists WWW-Authenticate in Access-Control-Expose-Headers;
that is the resource-server app's responsibility, not this middleware's.

## Parameters

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

## Returns

`RequestHandler`
