---
title: asterism-verify
description: Verifying asterism access tokens in an MCP resource server.
---

`@mahasamuha/asterism-verify` is the resource-server side of [asterism-proxy](https://github.com/Mahasamuha/asterism-proxy), an OAuth 2.1 authorization server for MCP (Model Context Protocol) servers. If you write an MCP server (or a module that backs one) that sits behind asterism, this library checks the access tokens asterism issued and, optionally, wires up the HTTP plumbing around them.

## What it does

- Verifies a JWT access token: signature against the proxy's JWKS (JSON Web Key Set), exact `iss`, a single-string `aud` equal to your server's identifier, `exp`, `nbf` and the token `typ`. See [Verifying tokens](/asterism-proxy/guide/verifying/).
- Returns a `Principal`: the user (`subject`), the client, the scopes, the expiry, any extra identity claims and, for delegated tokens, the acting client.
- Optional Express helpers: bearer-auth middleware that emits RFC 9728 `WWW-Authenticate` challenges, scope checks, and the protected resource metadata document. See [Express helpers](/asterism-proxy/guide/express/).
- Describes your scopes to asterism and supports step-up. See [Scopes and step-up](/asterism-proxy/guide/scopes/).
- Accepts delegated (token-exchange) tokens when you opt in. See [Delegated tokens](/asterism-proxy/guide/delegated-tokens/).
- Runs the module side of account linking. See [Linking accounts](/asterism-proxy/guide/linking/).

## What it does not do

- No database. Keys are cached in memory, per process.
- Only two kinds of network call: fetching the proxy's JWKS (and its discovery document, unless you pass `jwksUri`), and, only if you use `link.finish`, the server-to-server `POST <issuer>/oauth/link/redeem`.
- No token introspection or revocation lookup. Access tokens are self-contained, so a revoked grant stays usable until its token expires. See [Revocation and token lifetime](/asterism-proxy/guide/verifying/#revocation-and-token-lifetime).
- It does not authorize anything beyond scopes. What a scope or a claim allows is up to your server.

## Install

```sh
npm install @mahasamuha/asterism-verify
```

Node 22 or later, ESM only. `express` is an optional peer dependency, needed only for the Express helpers.

## A minimal verify

```ts
import { createVerifier, TokenValidationError } from "@mahasamuha/asterism-verify";

const verifier = createVerifier({
  issuer: "https://auth.example.com", // the proxy's ISSUER_URL
  audience: "https://files.example.com/mcp", // this server's registered resource identifier
});

try {
  const principal = await verifier.verify(token);
  // principal: { subject, clientId, scopes, expiresAt, claims, actor? }
} catch (err) {
  if (err instanceof TokenValidationError) console.warn(err.reason);
  throw err;
}
```

## Where to next

- [Verifying tokens](/asterism-proxy/guide/verifying/): configuration, identity claims, revocation.
- [Express helpers](/asterism-proxy/guide/express/): middleware and metadata handlers.
- [Scopes and step-up](/asterism-proxy/guide/scopes/)
- [Delegated tokens](/asterism-proxy/guide/delegated-tokens/)
- [Linking accounts](/asterism-proxy/guide/linking/)
- [Errors](/asterism-proxy/guide/errors/): every failure reason and what to return.
- [API reference](/asterism-proxy/api/functions/createverifier/): generated from the source's JSDoc, starting with `createVerifier`.
