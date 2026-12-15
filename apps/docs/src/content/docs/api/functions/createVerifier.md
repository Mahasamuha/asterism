---
editUrl: false
next: false
prev: false
title: "createVerifier"
---

> **createVerifier**(`config`): [`Verifier`](/asterism-proxy/api/interfaces/verifier/)

Defined in: [packages/asterism-verify/src/verify.ts:155](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L155)

Creates a verifier. JWKS are fetched lazily on first use and cached in memory. Throws if
`allowedActors` has an entry that is not a non-empty string.

## Parameters

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

## Returns

[`Verifier`](/asterism-proxy/api/interfaces/verifier/)
