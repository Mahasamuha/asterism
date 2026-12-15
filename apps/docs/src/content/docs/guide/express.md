---
title: Express helpers
description: Bearer-auth middleware, requireScopes and the RFC 9728 protected resource metadata handlers.
---

The Express helpers are optional; `express` is an optional peer dependency. Without Express, call `verifier.verify` yourself and use [`buildProtectedResourceMetadata`](/asterism-proxy/api/functions/buildprotectedresourcemetadata/) for the metadata document.

```ts
import express from "express";
import {
  createBearerAuthMiddleware,
  protectedResourceMetadataHandler,
  protectedResourceMetadataPath,
} from "@mahasamuha/asterism-verify";

const config = { issuer: "https://auth.example.com", audience: "https://files.example.com/mcp" };
const app = express();

// RFC 9728 section 3.1: served at /.well-known/oauth-protected-resource/mcp for this audience.
app.get(protectedResourceMetadataPath(config.audience), protectedResourceMetadataHandler(config));

// 401s carry WWW-Authenticate with resource_metadata pointing at the document above.
app.use("/mcp", createBearerAuthMiddleware(config));
```

asterism will not register a server whose metadata declares no scopes, so a real server also passes scopes; see [Scopes and step-up](/asterism-proxy/guide/scopes/).

## Bearer middleware

[`createBearerAuthMiddleware(config)`](/asterism-proxy/api/functions/createbearerauthmiddleware/) reads `Authorization: Bearer <token>` (the scheme is case-insensitive), verifies it, and on success sets `req.principal` and calls `next()`. Type the request as [`AuthenticatedRequest`](/asterism-proxy/api/interfaces/authenticatedrequest/) to read it.

| Situation | Response |
| --- | --- |
| No bearer token | 401, `WWW-Authenticate: Bearer realm="<aud>", resource_metadata="<url>"`, JSON `{ error: "unauthorized", ... }` |
| Any invalid token | 401, the same challenge plus `error="invalid_token"`, JSON `{ error: "invalid_token", ... }` |
| Signing keys cannot be fetched (`jwks_unavailable`) | 503, `Retry-After: 30`, JSON `{ error: "temporarily_unavailable", ... }`, no challenge |

The 503 has no challenge because the token was not shown to be bad, and re-authenticating would not help. The 401 body does not say why a token was rejected; use `verifier.verify` directly if you need the reason.

The `resource_metadata` URL in a challenge is built from the audience by [`protectedResourceMetadataUrl`](/asterism-proxy/api/functions/protectedresourcemetadataurl/). Browser-based MCP clients can only read `WWW-Authenticate` if your CORS config lists it in `Access-Control-Expose-Headers`; that is your app's job, not the middleware's.

## requireScopes

```ts
import { requireScopes } from "@mahasamuha/asterism-verify";

app.use("/mcp", createBearerAuthMiddleware(config));
app.post("/mcp/admin", requireScopes(config, "admin"), handler);
```

[`requireScopes(config, ...scopes)`](/asterism-proxy/api/functions/requirescopes/) requires every listed scope on `req.principal`. It must run after the bearer middleware; with no principal it fails closed with the same 401 challenge. A missing scope answers 403 `insufficient_scope`; see [Scopes and step-up](/asterism-proxy/guide/scopes/#step-up-and-insufficient_scope). Scope strings are validated when the middleware is created, and an invalid one throws.

## Protected resource metadata

RFC 9728 describes a JSON document at a well-known URL that tells clients which authorization server protects a resource.

- [`protectedResourceMetadataPath(audience)`](/asterism-proxy/api/functions/protectedresourcemetadatapath/) is where to serve it: the well-known segment goes between host and path, with no trailing slash. For `https://host/mcp` that is `/.well-known/oauth-protected-resource/mcp`; for a root audience it is `/.well-known/oauth-protected-resource`.
- [`protectedResourceMetadataHandler(config, options?)`](/asterism-proxy/api/functions/protectedresourcemetadatahandler/) is the Express handler. Options are validated once, when the handler is created.
- [`buildProtectedResourceMetadata(config, options?)`](/asterism-proxy/api/functions/buildprotectedresourcemetadata/) returns the same document as a plain object, for servers that do not use Express. It throws on the same validation errors.

The document always has `resource` (the audience), `authorization_servers` (the issuer) and `bearer_methods_supported: ["header"]`. `scopes_supported`, `resource_name` and `asterism_scopes` appear when you pass the matching options (see [Scopes and step-up](/asterism-proxy/guide/scopes/)), and `link_url` when you pass `linkUrl` (see [Linking accounts](/asterism-proxy/guide/linking/#publish-a-link-url)).
