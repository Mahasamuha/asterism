---
editUrl: false
next: false
prev: false
title: "LinkState"
---

Defined in: [packages/asterism-verify/src/verify.ts:110](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L110)

The checked content of a link-state JWT (see `Verifier.verifyLinkState`).

## Properties

### expiresAt

> **expiresAt**: `Date`

Defined in: [packages/asterism-verify/src/verify.ts:116](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L116)

When the state expires (`exp`).

***

### jti

> **jti**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:114](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L114)

The state's nonce. Not tracked here: asterism enforces single use when the browser returns.

***

### sub

> **sub**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:112](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L112)

The asterism user id the link is for.
