---
editUrl: false
next: false
prev: false
title: "TokenValidationError"
---

Defined in: [packages/asterism-verify/src/verify.ts:98](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L98)

Thrown when a token, link state or link confirmation fails verification. `reason` says why.

## Extends

- `Error`

## Constructors

### Constructor

> **new TokenValidationError**(`reason`, `message`): `TokenValidationError`

Defined in: [packages/asterism-verify/src/verify.ts:102](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L102)

Creates an error with the given `reason` and a human-readable `message`.

#### Parameters

##### reason

[`TokenValidationReason`](/asterism-proxy/api/type-aliases/tokenvalidationreason/)

##### message

`string`

#### Returns

`TokenValidationError`

#### Overrides

`Error.constructor`

## Properties

### reason

> `readonly` **reason**: [`TokenValidationReason`](/asterism-proxy/api/type-aliases/tokenvalidationreason/)

Defined in: [packages/asterism-verify/src/verify.ts:100](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L100)

The machine-readable failure reason.
