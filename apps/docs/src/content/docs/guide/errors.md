---
title: Errors
description: TokenValidationError and every TokenValidationReason, with what each means and what to return to the client.
---

Everything this library rejects throws [`TokenValidationError`](/asterism-proxy/api/classes/tokenvalidationerror/), with a machine-readable `reason` of type [`TokenValidationReason`](/asterism-proxy/api/type-aliases/tokenvalidationreason/).

```ts
try {
  await verifier.verify(token);
} catch (err) {
  if (!(err instanceof TokenValidationError)) throw err;
  console.warn(err.reason, err.message);
}
```

Log the `reason`, but do not echo the details to the client: tell it only that the token is invalid.

Configuration mistakes are different: `createVerifier`, `requireScopes`, `sendInsufficientScope` and the metadata helpers throw a plain `Error` for invalid options (see the guide pages). Those are bugs in your setup, not failed requests.

## What to return

- For every reason except `jwks_unavailable`: **401** with `WWW-Authenticate: Bearer ..., error="invalid_token"`. The token is bad, and the client should get a new one. The [Express middleware](/asterism-proxy/guide/express/#bearer-middleware) does this for you.
- For `jwks_unavailable`: **503** with `Retry-After`, and no challenge. The token was not shown to be bad, and re-authenticating will not help. The middleware sends `Retry-After: 30`.
- For a missing scope, which is not a validation error: 403 `insufficient_scope`. See [Scopes and step-up](/asterism-proxy/guide/scopes/#step-up-and-insufficient_scope).

## Reasons from `verify`

| Reason | Meaning |
| --- | --- |
| `malformed` | Not a well-formed JWT, or the header has no `kid`. |
| `jwks_unavailable` | The signing keys could not be fetched: a cold cache and an unreachable or invalid issuer, or cached keys older than `maxStaleMs` that could not be refreshed. |
| `unknown_kid` | The issuer's key set has no key for the token's `kid`. |
| `invalid_signature` | The signature check failed (or any other failure from signature verification, including an algorithm that does not match the key), or the published key could not be imported. |
| `invalid_token_type` | The header `typ` is present and is not `at+jwt` or `application/at+jwt`. This is also how a link state or another JWT from the same issuer is rejected. |
| `invalid_issuer` | `iss` is not exactly the configured issuer. |
| `array_audience` | `aud` is an array. Rejected even if it contains your identifier. |
| `invalid_audience` | `aud` is not exactly your configured `audience` (including a missing `aud`). |
| `expired` | `exp` is in the past. |
| `not_yet_valid` | `nbf` is in the future, or `iat` is more than 60 seconds in the future. |
| `missing_claims` | A required claim is missing or has the wrong type: `sub` (non-empty string), `client_id` (string), `exp` (number), or `iat` that is not a number. Also used for any other claim check the JWT library fails. |
| `actor_not_allowed` | The token has an `act` claim and the actor is not in `allowedActors`, `allowedActors` is empty, or `act` is malformed. See [Delegated tokens](/asterism-proxy/guide/delegated-tokens/). |

## Link reasons

`verifyLinkState` can throw any of the key and signature reasons above (with `invalid_token_type` for a state whose `typ` is missing or not `link-state+jwt`, and `invalid_audience` for a `resource` that is not yours), plus:

| Reason | Meaning |
| --- | --- |
| `invalid_link_state` | The state carries an `aud` claim, or lacks a non-empty `sub`, a non-empty `jti` or a numeric `exp`. |
| `link_confirmation_failed` | Thrown by `link.finish` (and `createLinkHandlers().finish`): the code is missing, the cookie is missing or malformed, the issuer is not https (or http loopback), the issuer is unreachable, the issuer refused the code or answered with something other than a well-formed 200, or `resource`, `sub` or `jti` does not match. |

For a link request, render your own error page (a 400 is reasonable), do not link anything, and tell the user to start again from their MCP client. These reasons never come from `verify`.
