---
editUrl: false
next: false
prev: false
title: "ResourceScope"
---

Defined in: [packages/asterism-verify/src/express.ts:12](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L12)

One scope a resource server offers, advertised in the `asterism_scopes` extension member.

## Properties

### description

> **description**: `string`

Defined in: [packages/asterism-verify/src/express.ts:16](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L16)

Shown to the user on the consent screen. Non-empty, at most 300 characters.

***

### freshSignIn?

> `optional` **freshSignIn?**: `boolean`

Defined in: [packages/asterism-verify/src/express.ts:26](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L26)

Asking for this scope makes asterism re-authenticate the user (not a silent SSO sign-in)
before consent. Implies `stepUp`, so it is kept out of `scopes_supported` too.

***

### name

> **name**: `string`

Defined in: [packages/asterism-verify/src/express.ts:14](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L14)

The scope string, an RFC 6749 scope token. Unique; `offline_access` and `openid` are reserved.

***

### shortLived?

> `optional` **shortLived?**: `boolean`

Defined in: [packages/asterism-verify/src/express.ts:23](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L23)

Tokens carrying this scope get a 5-minute lifetime and are not kept for refresh.

***

### stepUp?

> `optional` **stepUp?**: `boolean`

Defined in: [packages/asterism-verify/src/express.ts:21](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L21)

Step-up: never refreshed, so getting it again means a new authorization and a consent
screen. Kept out of `scopes_supported`, because Claude.ai requests every scope listed
there; that is what makes "only on a step-up" true in practice, since asterism cannot tell
whether a request followed a 403 challenge. Implies `shortLived`.
