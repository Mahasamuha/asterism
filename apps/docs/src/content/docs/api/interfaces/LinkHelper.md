---
editUrl: false
next: false
prev: false
title: "LinkHelper"
---

Defined in: [packages/asterism-verify/src/link.ts:46](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L46)

Module side of the account-linking protocol (T23). Two calls:

1. `start(state)` at `GET <link_url>?state=...`: verifies the state, creates a PKCE verifier,
   and returns the redirect to asterism's confirm endpoint plus the cookie to set.
2. `finish(code, cookieHeader)` at `GET <link_url>?code=...`: redeems the one-time code with
   the verifier from the cookie and checks that asterism confirmed the same user, resource
   and link attempt.

Both throw `TokenValidationError` on any failure. The module must then render its own error
page and must NOT link anything.

## Properties

### clearCookie

> `readonly` **clearCookie**: `string`

Defined in: [packages/asterism-verify/src/link.ts:54](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L54)

The same deleting `Set-Cookie` value `finish` returns, for callers that want to clear the
cookie before (or even when) `finish` fails.

## Methods

### finish()

> **finish**(`code`, `cookieHeader`): `Promise`\<[`LinkFinish`](/asterism-proxy/api/interfaces/linkfinish/)\>

Defined in: [packages/asterism-verify/src/link.ts:51](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L51)

Redeems `code` with the verifier from the cookie (`cookieHeader` is the request's `Cookie` header)
and checks the confirmation matches the state.

#### Parameters

##### code

`string`

##### cookieHeader

`string` \| `undefined`

#### Returns

`Promise`\<[`LinkFinish`](/asterism-proxy/api/interfaces/linkfinish/)\>

***

### start()

> **start**(`state`): `Promise`\<[`LinkStart`](/asterism-proxy/api/interfaces/linkstart/)\>

Defined in: [packages/asterism-verify/src/link.ts:48](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/link.ts#L48)

Verifies the `state` and returns the redirect to asterism's confirm endpoint and the cookie to set.

#### Parameters

##### state

`string`

#### Returns

`Promise`\<[`LinkStart`](/asterism-proxy/api/interfaces/linkstart/)\>
