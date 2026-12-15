---
editUrl: false
next: false
prev: false
title: "TokenValidationReason"
---

> **TokenValidationReason** = `"malformed"` \| `"unknown_kid"` \| `"jwks_unavailable"` \| `"invalid_signature"` \| `"invalid_token_type"` \| `"invalid_issuer"` \| `"array_audience"` \| `"invalid_audience"` \| `"expired"` \| `"not_yet_valid"` \| `"missing_claims"` \| `"actor_not_allowed"` \| `"invalid_link_state"` \| `"link_confirmation_failed"`

Defined in: [packages/asterism-verify/src/verify.ts:81](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L81)

Why a token was rejected; the `reason` of a `TokenValidationError`.
