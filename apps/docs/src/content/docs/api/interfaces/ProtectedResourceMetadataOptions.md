---
editUrl: false
next: false
prev: false
title: "ProtectedResourceMetadataOptions"
---

Defined in: [packages/asterism-verify/src/express.ts:30](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L30)

Optional members of the protected resource metadata document.

## Properties

### offlineAccess?

> `optional` **offlineAccess?**: `boolean`

Defined in: [packages/asterism-verify/src/express.ts:43](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L43)

Adds `offline_access` to `scopes_supported`, so clients that request exactly what is listed
there (Claude.ai) ask for it and asterism issues them refresh tokens. It is the proxy's own
scope, not this server's, so it never appears in `asterism_scopes`.

***

### resourceName?

> `optional` **resourceName?**: `string`

Defined in: [packages/asterism-verify/src/express.ts:32](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L32)

Emitted as `resource_name`. Non-empty, at most 200 characters.

***

### scopes?

> `optional` **scopes?**: [`ResourceScope`](/asterism-proxy/api/interfaces/resourcescope/)[]

Defined in: [packages/asterism-verify/src/express.ts:35](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L35)

Emitted as `asterism_scopes`; `scopes_supported` is derived from it (the names that are neither
`stepUp` nor `freshSignIn`, in order). At most 50 scopes, names unique. Cannot be combined with `scopesSupported`.

***

### scopesSupported?

> `optional` **scopesSupported?**: `string`[]

Defined in: [packages/asterism-verify/src/express.ts:39](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L39)

Emitted as `scopes_supported` for servers that don't use `scopes`. List only the scopes
clients should request by default: Claude.ai requests exactly these, so leave step-up-only
scopes (e.g. `admin`) out.
