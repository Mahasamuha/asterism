---
title: Delegated tokens
description: Accept RFC 8693 token-exchange tokens with allowedActors, and read the acting client from principal.actor.
---

A proxying MCP server (an actor, for example a module in front of another service) cannot forward the user's token to an upstream: the token is addressed to the actor, not to the upstream. asterism implements RFC 8693 token exchange so the actor can obtain a token for the upstream instead. If your server is that upstream, this page is for you. The actor's side, and the operator setup, are in [docs/token-exchange.md](https://github.com/Mahasamuha/asterism-proxy/blob/main/docs/token-exchange.md).

An exchanged token has the same `sub` as the user's token and the user's original `client_id`, plus an `act` claim naming the actor: `act: { "sub": "<actor client id>" }`. It lives at most 5 minutes and has no refresh token.

## Opt in with `allowedActors`

Because `client_id` still names the user's original client, a server that ignored `act` could not tell a call made through an actor from the client's own. Delegated tokens are therefore **rejected unless you opt in**:

```ts
const config = {
  issuer: "https://auth.example.com",
  audience: "https://upstream.example.com/mcp",
  allowedActors: ["https://module.example.test/client.json"],
};
```

`allowedActors` lists the actor client ids you accept. A token with `act` is rejected with reason `actor_not_allowed` when:

- `allowedActors` is absent or empty,
- `act.sub` is not listed, or
- `act` is malformed (not an object, or no non-empty string `sub`).

The Express middleware answers it like any invalid token: 401 with `error="invalid_token"`. `createVerifier` throws if an `allowedActors` entry is not a non-empty string.

## Reading the actor

An accepted token yields `principal.actor = { sub }`:

- `principal.subject` is still the user.
- `principal.clientId` is still the user's original client.
- `principal.actor` is undefined for ordinary tokens.
- Only `act.sub` is read. Nested `act` chains are ignored, and `act` never appears in `principal.claims`.

```ts
const principal = await verifier.verify(token);
if (principal.actor) {
  audit(`${principal.subject} via ${principal.actor.sub}`);
}
```

## The actor contract, from the module's side

If your module is the actor, asterism's contract for you (from the token-exchange doc) is:

- Cache exchanged tokens per (user, target) until shortly before `expires_in`. Exchanging on every upstream call hits the token endpoint's rate limit.
- A subject token with under 30 seconds left is refused with `invalid_grant` / `subject token near expiry`. Answer your own client with 401 and `WWW-Authenticate: Bearer error="invalid_token"` (not a tool error), so it refreshes and retries.
- `invalid_grant` / `consent required` means the user has no delegation for that target. Tell the user to reconnect the client to the actor.
- `invalid_target` means no policy for this actor and target, or the target is not registered; the two are indistinguishable. It is an operator problem, not a user one.

This library verifies tokens; it does not perform the exchange call.
