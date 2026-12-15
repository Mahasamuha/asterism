---
editUrl: false
next: false
prev: false
title: "LinkFinish"
---

Defined in: [packages/asterism-verify/src/link.ts:29](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L29)

The result of `LinkHelper.finish`.

## Extends

- [`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/)

## Properties

### clearCookie

> **clearCookie**: `string`

Defined in: [packages/asterism-verify/src/link.ts:31](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L31)

A `Set-Cookie` header value that deletes the link cookie. Send it with the response.

***

### jti

> **jti**: `string`

Defined in: [packages/asterism-verify/src/link.ts:22](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L22)

The link state's nonce.

#### Inherited from

[`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/).[`jti`](/asterism-proxy/api/interfaces/linkconfirmation/#jti)

***

### sub

> **sub**: `string`

Defined in: [packages/asterism-verify/src/link.ts:20](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L20)

The asterism user id to link.

#### Inherited from

[`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/).[`sub`](/asterism-proxy/api/interfaces/linkconfirmation/#sub)

## Methods

### returnUrl()

> **returnUrl**(`outcome`, `errorDescription?`): `string`

Defined in: [packages/asterism-verify/src/link.ts:25](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L25)

The URL to send the browser to when the module is done. `errorDescription` is only used
with outcome `error`.

#### Parameters

##### outcome

[`LinkOutcome`](/asterism-proxy/api/type-aliases/linkoutcome/)

##### errorDescription?

`string`

#### Returns

`string`

#### Inherited from

[`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/).[`returnUrl`](/asterism-proxy/api/interfaces/linkconfirmation/#returnurl)
