---
title: Scopes and step-up
description: Advertise your scopes to asterism, mark step-up and fresh-sign-in scopes, and challenge with insufficient_scope.
---

## Advertising scopes

asterism refuses to register a resource server whose metadata declares no scopes ("Metadata declares no scopes"), so pass at least one scope of your own. `offline_access` does not count: it is only a hint to clients.

The simple form lists scope names:

```ts
app.get(
  protectedResourceMetadataPath(config.audience),
  protectedResourceMetadataHandler(config, { scopesSupported: ["read", "write"] }),
);
```

This adds `scopes_supported` to the document; without it the member is omitted. Claude.ai requests exactly the scopes listed there, so leave step-up-only scopes such as `admin` out.

## Describing scopes to asterism

To give asterism a resource name and per-scope descriptions for the consent screen, pass `resourceName` and `scopes` instead:

```ts
app.get(
  protectedResourceMetadataPath(config.audience),
  protectedResourceMetadataHandler(config, {
    resourceName: "Constellation",
    offlineAccess: true,
    scopes: [
      { name: "relay", description: "Use your Constellation shares" },
      { name: "admin", description: "Administer the relay", stepUp: true },
      { name: "wipe", description: "Delete every share", freshSignIn: true },
    ],
  }),
);
```

This emits `resource_name` and an `asterism_scopes` member, an extension to RFC 9728 (which has no per-scope descriptions and no way to mark a scope step-up only):

```json
{
  "resource": "https://relay.example/mcp",
  "resource_name": "Constellation",
  "authorization_servers": ["https://asterism.example"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["relay", "offline_access"],
  "asterism_scopes": [
    { "name": "relay", "description": "Use your Constellation shares" },
    { "name": "admin", "description": "Administer the relay", "step_up": true },
    { "name": "wipe", "description": "Delete every share", "fresh_sign_in": true }
  ]
}
```

Each [`ResourceScope`](/asterism-proxy/api/interfaces/resourcescope/) is at one of three levels, and the levels nest:

| Level | In `scopes_supported` | Kept for refresh | Fresh sign-in |
| --- | --- | --- | --- |
| normal | yes | yes | no |
| `stepUp` (implies `shortLived`) | no | no | no |
| `freshSignIn` (implies `stepUp`) | no | no | yes |

`shortLived` on its own gives a scope a 5-minute access token that is not kept on the grant, while it stays in `scopes_supported`.

- `scopes_supported` is derived: exactly the scopes that are neither `stepUp` nor `freshSignIn`, in order, then `offline_access` when `offlineAccess` is set.
- `stepUp`, `shortLived` and `freshSignIn` are omitted from the output when false. asterism applies the implications, so `freshSignIn: true` alone is enough.
- `offlineAccess: true` adds `offline_access` to `scopes_supported`. The proxy issues refresh tokens only to clients that ask for it, and Claude.ai asks for exactly what is listed, so set it unless every connection should end when its access token expires. It is the proxy's scope, not yours: it never appears in `asterism_scopes`, and declaring `offline_access` or `openid` in `scopes` throws.
- `scopes` and `scopesSupported` are alternatives; passing both throws.

### Validation

Options are validated when the handler is created, with the same rules the proxy applies when it fetches your metadata, so a document the proxy would refuse fails at startup instead:

- Scope names are RFC 6749 scope tokens (printable ASCII; no whitespace, `"` or backslash; not empty), unique, at most 50 per list. `scopesSupported` may not list `openid`.
- Each description is a non-empty string of at most 300 characters.
- `resourceName` is non-empty and at most 200 characters.
- `resourceName` and descriptions may not contain control or format characters (bidi overrides, zero-width characters) or line and paragraph separators. Ordinary non-ASCII text such as `Café` is fine.

## Step-up and `insufficient_scope`

What asterism enforces: a `stepUp` scope is never stored on the grant and never refreshed, so getting it again means a new authorization and a consent screen. A `freshSignIn` scope additionally makes asterism re-authenticate the user (not a silent SSO sign-in) before consent.

asterism cannot tell whether a request followed a 403 challenge, so "only on a step-up" is the client's behavior. It is kept honest by keeping the scope out of `scopes_supported`, which is what Claude.ai requests from. A client gets a step-up scope by following an `insufficient_scope` challenge.

```ts
import { requireScopes, sendInsufficientScope } from "@mahasamuha/asterism-verify";

app.use("/mcp", createBearerAuthMiddleware(config));
app.post("/mcp/admin", requireScopes(config, "admin"), handler);

// or by hand, inside a handler:
sendInsufficientScope(res, config, ["admin"], "Admin scope required");
```

A missing scope answers 403 with:

```
WWW-Authenticate: Bearer realm="<aud>", resource_metadata="<url>", error="insufficient_scope", scope="admin"
```

(RFC 6750 section 3.1) and a JSON `{ error, error_description }` body. [`sendInsufficientScope`](/asterism-proxy/api/functions/sendinsufficientscope/) throws on a scope string that is not an RFC 6749 scope token.
