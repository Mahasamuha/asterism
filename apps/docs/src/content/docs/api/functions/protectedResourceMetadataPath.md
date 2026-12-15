---
editUrl: false
next: false
prev: false
title: "protectedResourceMetadataPath"
---

> **protectedResourceMetadataPath**(`audience`): `string`

Defined in: [packages/asterism-verify/src/express.ts:58](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L58)

RFC 9728 §3.1 path of the metadata document for `audience`: the well-known
segment is inserted between host and path, with no trailing slash. For
`https://host/mcp` that is `/.well-known/oauth-protected-resource/mcp`; for a
root audience it is just `/.well-known/oauth-protected-resource`.

## Parameters

### audience

`string`

## Returns

`string`
