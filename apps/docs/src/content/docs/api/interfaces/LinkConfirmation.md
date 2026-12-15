---
editUrl: false
next: false
prev: false
title: "LinkConfirmation"
---

Defined in: [packages/asterism-verify/src/link.ts:18](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L18)

A confirmed link attempt: asterism proved the browser belongs to `sub`. Only now may the
module run its backend sign-in and store the link.

## Extended by

- [`LinkFinish`](/asterism-proxy/api/interfaces/linkfinish/)

## Properties

### jti

> **jti**: `string`

Defined in: [packages/asterism-verify/src/link.ts:22](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L22)

The link state's nonce.

***

### sub

> **sub**: `string`

Defined in: [packages/asterism-verify/src/link.ts:20](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L20)

The asterism user id to link.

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
