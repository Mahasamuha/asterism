---
editUrl: false
next: false
prev: false
title: "buildProtectedResourceMetadata"
---

> **buildProtectedResourceMetadata**(`config`, `options?`): `Record`\<`string`, `unknown`\>

Defined in: [packages/asterism-verify/src/express.ts:183](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L183)

The RFC 9728 metadata document as a plain JSON object, for servers that don't use Express.
`scopes` adds the `asterism_scopes` extension member and derives `scopes_supported` from it
(step-up and fresh-sign-in scopes stay out, `stepUp`/`shortLived`/`freshSignIn` are omitted
when false). Throws on invalid
options, on both `scopes` and `scopesSupported`, and on an invalid scope string.

## Parameters

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

### options?

[`ProtectedResourceMetadataOptions`](/asterism-proxy/api/interfaces/protectedresourcemetadataoptions/) = `{}`

## Returns

`Record`\<`string`, `unknown`\>
