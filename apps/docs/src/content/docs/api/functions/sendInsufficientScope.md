---
editUrl: false
next: false
prev: false
title: "sendInsufficientScope"
---

> **sendInsufficientScope**(`res`, `config`, `requiredScopes`, `description?`): `void`

Defined in: [packages/asterism-verify/src/express.ts:144](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L144)

Responds 403 `insufficient_scope` (RFC 6750 §3.1) with a challenge that names the
`requiredScopes` and carries the RFC 9728 `resource_metadata` URL, so a client can step up.
Throws on a scope that is not an RFC 6749 scope-token (printable ASCII, no space, `"` or ``).

## Parameters

### res

`Response`

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

### requiredScopes

`string`[]

### description?

`string` = `"The access token does not have the required scope"`

## Returns

`void`
