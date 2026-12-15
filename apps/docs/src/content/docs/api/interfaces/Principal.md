---
editUrl: false
next: false
prev: false
title: "Principal"
---

Defined in: [packages/asterism-verify/src/verify.ts:34](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L34)

The authenticated caller of a request, taken from a verified access token.

## Properties

### actor?

> `optional` **actor?**: `object`

Defined in: [packages/asterism-verify/src/verify.ts:47](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L47)

Set when the token was issued by RFC 8693 token exchange: the client acting on the user's
behalf (the `act` claim's `sub`). `subject` is still the user and `clientId` the user's
original client. Undefined for ordinary tokens; delegated tokens are rejected unless the
actor is in `VerifierConfig.allowedActors`.

#### sub

> **sub**: `string`

The actor's client id (the `act` claim's `sub`).

***

### claims

> **claims**: `Record`\<`string`, `unknown`\>

Defined in: [packages/asterism-verify/src/verify.ts:55](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L55)

Every payload claim except the registered/protocol ones (`iss`, `sub`, `aud`, `exp`, `nbf`,
`iat`, `jti`, `client_id`, `scope`, `act`), e.g. `email` or `groups`. Values are passed through
unvalidated: checking their shape is the resource server's job. Always present; a plain
object that is fresh per call, and never carries `__proto__`, `constructor` or `prototype`.

***

### clientId

> **clientId**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:38](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L38)

The OAuth client the token was issued to (`client_id`).

***

### expiresAt

> **expiresAt**: `Date`

Defined in: [packages/asterism-verify/src/verify.ts:42](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L42)

When the token expires (`exp`).

***

### scopes

> **scopes**: `string`[]

Defined in: [packages/asterism-verify/src/verify.ts:40](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L40)

The scopes granted, from the space-separated `scope` claim.

***

### subject

> **subject**: `string`

Defined in: [packages/asterism-verify/src/verify.ts:36](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/verify.ts#L36)

The asterism user id (the token's `sub`).
