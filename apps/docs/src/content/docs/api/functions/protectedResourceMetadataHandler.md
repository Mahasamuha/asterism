---
editUrl: false
next: false
prev: false
title: "protectedResourceMetadataHandler"
---

> **protectedResourceMetadataHandler**(`config`, `options?`): `RequestHandler`

Defined in: [packages/asterism-verify/src/express.ts:244](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L244)

RFC 9728 OAuth 2.0 Protected Resource Metadata for this server. Mount at
GET protectedResourceMetadataPath(config.audience) so that `resource` equals
the audience exactly (§3.3), e.g.
`app.get(protectedResourceMetadataPath(aud), protectedResourceMetadataHandler(cfg))`.
The handler itself is path-agnostic, so existing callers keep working. The optional second
argument is described by buildProtectedResourceMetadata, which it serves; options are
validated once, at creation time.

## Parameters

### config

[`VerifierConfig`](/asterism-proxy/api/interfaces/verifierconfig/)

### options?

[`ProtectedResourceMetadataOptions`](/asterism-proxy/api/interfaces/protectedresourcemetadataoptions/) = `{}`

## Returns

`RequestHandler`
