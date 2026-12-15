---
editUrl: false
next: false
prev: false
title: "Verifier"
---

Defined in: [packages/asterism-verify/src/verify.ts:120](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L120)

A verifier bound to one issuer and audience; create it with `createVerifier`.

## Properties

### link

> **link**: [`LinkHelper`](/asterism-proxy/api/interfaces/linkhelper/)

Defined in: [packages/asterism-verify/src/verify.ts:131](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L131)

Account-linking helper (T23): `start` at the link URL, `finish` when asterism sends the
browser back with a code. See `LinkHelper`.

## Methods

### verify()

> **verify**(`token`): `Promise`\<[`Principal`](/asterism-proxy/api/interfaces/principal/)\>

Defined in: [packages/asterism-verify/src/verify.ts:123](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L123)

Verifies an access token (signature, `iss`, `aud`, `exp`, `nbf`, `typ`, required claims) and
returns the caller. Throws `TokenValidationError`.

#### Parameters

##### token

`string`

#### Returns

`Promise`\<[`Principal`](/asterism-proxy/api/interfaces/principal/)\>

***

### verifyLinkState()

> **verifyLinkState**(`state`): `Promise`\<[`LinkState`](/asterism-proxy/api/interfaces/linkstate/)\>

Defined in: [packages/asterism-verify/src/verify.ts:128](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L128)

Verifies the `state` JWT asterism puts on a resource server's link URL (T23): signature
against the issuer's JWKS, `typ` `link-state+jwt`, `iss`, `resource` = this server (and no
`aud` claim), `sub`, `jti`
and a future `exp`. Throws `TokenValidationError`. Does not enforce single use of `jti`.

#### Parameters

##### state

`string`

#### Returns

`Promise`\<[`LinkState`](/asterism-proxy/api/interfaces/linkstate/)\>
