# Account linking (link hook)

A resource server (a module) often needs the asterism user tied to an account
in its own backend before it can do anything useful. The link hook lets it do
that during the Connect flow, so the user is not left with a client that
connects and then fails on the first tool call. The module owns linking: its
own page, its own backend credentials, its own retries. Asterism owns the
redirect around it: it sends the browser to the module, takes it back, and
finishes or denies the authorization based on the answer.

## The flow

Browser (authorize) flow:

1. The user approves on the consent page (`/oauth/consent`).
2. If the resource server has an approved link URL, asterism does not issue the
   authorization code yet. It marks the request approved and answers with a small
   asterism page that sends the browser on to `<link_url>?state=<JWT>` (a meta
   refresh, with a "Continue" link as fallback). It is not a 302; see "Content
   Security Policy".
3. The module proves the browser is the user's (the confirmation step, below),
   links the account on its own pages, then redirects the browser to
   `<issuer>/oauth/link/return?state=<same JWT>&outcome=...`.
4. On `outcome=linked`, asterism re-validates the server, records the grant and
   redirects to the client's `redirect_uri` with the code, as it would after a
   plain consent.
5. On anything else, the user sees an interstitial (below).

Device flow:

1. The user enters the user code and approves on the consent page, in the
   browser where they typed it.
2. The browser goes to the link URL, through the confirmation step and back
   exactly as above.
3. On `linked`, the grant is recorded and the device code is approved; the
   device's next poll at `/oauth/token` succeeds. Nothing is redirected to the
   client. On cancel, the device code is denied and the poll gets `access_denied`.

The grant is created only after the link step finishes, never before. Consent
is shown on every connect, so the link step runs on every connect too. Return
`linked` at once if the user is already linked.

## Module author contract

### Publish `link_url`

Add `link_url` to the RFC 9728 protected-resource metadata:

```json
{
  "resource": "https://module.example/mcp",
  "authorization_servers": ["https://auth.example"],
  "link_url": "https://module.example/link"
}
```

With asterism-verify, pass `linkUrl` to `buildProtectedResourceMetadata` or
`protectedResourceMetadataHandler`; it emits `link_url` and checks the rules
below when the document is built, so a bad URL fails at startup rather than at
approval.

Constraints (the same validator runs on metadata and on a value an admin
types):

- A non-empty string of at most 2048 characters, no control or format characters.
- An absolute URL that is either `https:` on the default port (443), or `http:`
  on any port with a loopback host (`localhost`, `127.0.0.1`, `[::1]`), the same
  rule as resource identifiers. The loopback form is for local development with
  asterism-verify's `insecureCookies`. No credentials, no fragment.
- Not on asterism's own origin. Asterism never sends a user to itself as a link
  page, so such a URL is rejected.
- An existing query string is kept; asterism adds `state` to it.

An invalid `link_url` makes the whole metadata document invalid, not just that
member. An unreachable or invalid document leaves the last approved snapshot in
use (see [deployment.md](deployment.md#resource-servers)).

Publishing is a request, not a switch. It only takes effect after an operator
approves it (see "Operators" below).

### What arrives

`GET <link_url>?state=<JWT>`. The state is an ES256 JWT signed with the same
keys as access tokens.

- Header: `typ: link-state+jwt`.
- Claims: `iss` (the asterism issuer), `sub` (the asterism user id), `resource`
  (the resource identifier, a single string), `jti` (a one-time nonce), `iat`,
  `exp`. There is deliberately no `aud`: a leaked state must not pass as an
  access token at a module whose JWT check ignores `typ`, and a generic audience
  check fails on it. A state that carries `aud` is rejected.
- Lifetime: 10 minutes from when the user is sent, shortened if the request has
  less life left (see "Timeouts").

Verify it with `@mahasamuha/asterism-verify` 0.4.0 or later (0.5.0 or later for `claims` and `state` on the link confirmation):

```ts
const { sub, jti, expiresAt } = await verifier.verifyLinkState(state);
```

It checks the signature, `typ`, `iss`, `resource` and `exp`, and rejects a state
that carries `aud`. Failures throw
`TokenValidationError`. It does not enforce single use of `jti`; asterism does
that when the browser returns.

### Why the state is not enough

The state is a bearer token: whoever holds the URL holds the flow. An attacker
can start a Connect flow as themselves, stop at the link URL, and forward it to
a victim. If the module acted on the state alone, the victim would sign in to
their backend account and the module would store that link against the
attacker's asterism user, giving the attacker the victim's backend account. So
the module must first prove that the browser in front of it is the one asterism
authenticated as `sub`. That proof is a PKCE confirmation (RFC 7636) between the
module and asterism.

### The steps

1. Asterism redirects the browser to `GET <link_url>?state=<JWT>`. The module
   verifies the state, generates a PKCE verifier, keeps the verifier (and the
   state) in a cookie, and redirects the browser to:

   ```
   <issuer>/oauth/link/confirm?state=<JWT>&code_challenge=<S256 challenge>&code_challenge_method=S256
   ```

2. Asterism checks that the state is valid and that this browser holds the
   flow's cookie and is signed in as `sub` (the same checks as the return).
   It issues a one-time code and redirects the browser to
   `<link_url>?code=<code>` (the link URL's own query is kept, `state` is
   dropped). A bad `code_challenge` or `code_challenge_method` (only `S256`),
   an invalid or expired state, or a different browser gets an error page, not
   a redirect. A newer confirm for the same flow replaces an older code.
3. The module reads the verifier from its cookie, clears the cookie, and
   redeems the code from its backend (no browser involved):

   ```
   POST <issuer>/oauth/link/redeem
   Content-Type: application/x-www-form-urlencoded   (or JSON)

   code=<code>&code_verifier=<verifier>
   ```

   Success is `200 {"sub": "...", "resource": "...", "jti": "...", "claims": {...}}`
   (`claims` is described below). Every failure
   is `400 {"error": "invalid_grant"}` with no detail: unknown, expired or
   already-used code, a wrong verifier, a malformed request, or a flow that is
   no longer waiting on the link step. There is no client authentication; the
   verifier is the proof. The code lasts 2 minutes and is single use. It is
   burned on any redeem attempt that carries the code, including one with a
   missing or malformed `code_verifier`, so a wrong verifier does not get a
   second guess.
   The endpoint is rate limited like the other OAuth endpoints.
4. The module checks that `resource` is its own resource identifier and that `sub`
   and `jti` equal the state's. Only then does it sign the user in to its
   backend and store the link for `sub`. It may use `claims` (for example
   `email`) to find or create the matching backend account.
5. The module redirects the browser to the return URL (below).

`claims` holds the identity claims the user consented to release to this
resource: the claims shown on this consent page that the operator's
`--release-claims` for the resource still lists, with the values the first
access token would carry (same source and same rules). It is `{}` when there
are none, or when the user has no upstream claims (a local account). The
claim names come from the operator's configuration, not from the module. They
are released to the module at the link step, before the grant exists, so the
module keeps them even if the user then cancels or the flow fails. They are
only the claims the user approved on that consent for that resource. The
module has no token yet at this point, which is why redeem returns them.

Retries inside the module (a wrong backend password) happen after step 4, on
the module's side. If the module needs to confirm again, it restarts from step
1 with a new verifier.

### Use the helper

`@mahasamuha/asterism-verify` does steps 1 to 3 and builds the return URL.
`createLinkHandlers` wraps it for Express (`finish` also returns `claims`):

```ts
const link = createLinkHandlers(verifier);

app.get("/asterism/link", async (req, res) => {
  try {
    if (typeof req.query.state === "string") return await link.start(req, res);
    const { sub, returnUrl } = await link.finish(req, res); // redeemed and checked
    await signInToBackendAndStoreLink(sub); // nothing is linked before this
    res.redirect(returnUrl("linked"));
  } catch (err) {
    if (!(err instanceof TokenValidationError)) throw err;
    res.status(400).send("This link request could not be confirmed. Start again from your MCP client.");
  }
});
```

The package README ("Account linking (T23)") has the complete example (error
handling around the backend call, `returnUrl("cancelled")`), the non-Express
API, and the cookie details. This is the recommended path.

### If you do not use the helper

Asterism cannot enforce any of this. The module is responsible for all of it:

- Verify the state (signature, `typ`, `iss`, `exp`). Compare its `resource`
  with your own identifier. Reject a state that carries `aud`.
- Generate a PKCE S256 verifier per attempt (32 random bytes, base64url) and
  keep it in a cookie with the `__Host-` prefix, `Secure`, `HttpOnly`,
  `SameSite=Lax`, path `/`, no `Domain`. Never take the verifier from a URL or
  any other input the attacker can set.
- Redeem the code at `/oauth/link/redeem` with that verifier before anything
  else, and treat anything but a 200 with string `sub`, `resource` and `jti` as failure. `claims`, if present, must be an object (an older issuer omits it; the helper treats that as `{}`).
- Check `resource` is your own identifier and `sub` and `jti` equal the state's.
  Use `claims` only from this redeem response.
- Clear the cookie when the code comes back, whether or not redemption works.
- Never store a link, or sign in to your backend for the user, before
  redemption has succeeded.

Why asterism cannot check this for you: it does not reject an unconfirmed
`outcome=linked` on return, deliberately. The redeem endpoint has no client
authentication, so a "was this state confirmed" check would be bypassable by
anyone who confirms the state themselves.

No same-browser scheme survives an attacker who can write cookies for the
victim's browser, who can plant a verifier they know and then redeem the code
themselves. This is why the `__Host-` prefix matters: on a parent domain shared
with other sites (`a.example.com` and `b.example.com`), a plain cookie can be
set by a sibling host, and a `__Host-` cookie cannot. Serve the link URL over
https on a host that can set one.

### Do the linking

- If the user is already linked, you still run the confirmation, then return
  `linked` with no page.
- Otherwise show your own linking page. You own retries (a wrong backend
  password, for example): loop on your side and come back to asterism only with
  a final outcome. Asterism's retry button re-runs the whole link step,
  confirmation included.
- The user must come back in the same browser that started the flow. If the
  module opens another browser or device, the confirmation or the return is
  refused.

### Return

Redirect the browser to:

```
<issuer>/oauth/link/return?state=<the same JWT>&outcome=linked|cancelled|error
```

Optionally add `error_description=<text>`. It is written to asterism's logs
(control characters removed, clamped to 200 characters) and never shown to the
user. A missing or unknown `outcome` is treated as `error`.

The state is single use. The first return claims it; a second return with the
same state (a reload, a double submit) gets an "expired or invalid" page. Send
the user back once. It also expires: a return after `exp` is refused the same
way, and the user has to start again from the application.

### The outcome is not authenticated

The return is a redirect through the user's browser, so the user can edit the
URL. Forging `outcome=linked` lets a user finish connecting without having
linked, and affects only that user. Therefore:

- `required` shapes the user's path through asterism only. It is not enforced
  cryptographically, and asterism cannot tell a real `linked` from a forged one.
  The module must itself refuse service to users it has not linked. Never rely
  on `required` for authorization.
- Handle an unlinked `sub` on every call, for example by answering with a URL
  elicitation that sends the user to your link page. Users can unlink later,
  and backend credentials can be revoked after the fact.

## What the user sees

On `linked`, nothing extra: the flow continues. On `cancelled`, `error` or
an unknown outcome, asterism shows "Linking your <server> account didn't finish"
with one of two reasons ("You cancelled linking" or "<server> couldn't complete
linking"). The buttons:

| Button | Shown | Effect |
|---|---|---|
| cancel | always | Denies the request. Browser flow: `access_denied` to the client's `redirect_uri`. Device flow: the device code is denied and the poll gets `access_denied`. |
| continue without linking | `optional` only | Finishes the approval as if the link had succeeded. A POST to it under `required` is refused (403). |
| retry linking | always | Sends the browser to the link URL again with a fresh state (through the same continue page as Approve, not a 302); the previous one is dead. |

Asterism never shows the module's `error_description`.

## Operators

### Approving a link URL

When a server is first approved, the `link_url` in the document you were shown
is stored as its link URL. Both the admin UI (a preview page, then Approve) and
`asterism-cli resource-server approve` show the server's name, scopes and
`link_url` first. The CLI asks "Approve this server?"; `--yes` skips the
question, and without a terminal it refuses unless you pass `--yes`. Approval is
pinned to what you were shown by a fingerprint of the metadata: if the server
changed its document in between, the approval is refused ("The server's
metadata changed since you reviewed it; review it again") and you preview
again.

If the link URL's origin differs from the resource identifier's, the preview,
the server's admin page and `resource-server show` carry a warning ("The link
URL is on <origin>, not on this server's own origin ..."). It does not block
anything. A link page on another origin can be legitimate, but users are sent
there after consent, so check that you trust it.

After that:

- A background refresh never changes the stored link URL. If the published
  `link_url` changes, it appears in the pending changes card on the server's
  admin page ("Link URL ... added | changed | removed") and in
  `resource-server show`, and nothing happens until you accept.
- Accepting pending changes copies the new published value into the stored link
  URL, when the accepted document's `link_url` differs from the previously
  approved one (a removed `link_url` clears it). When it does not differ, a link
  URL you entered by hand is left alone. Review that the address belongs to the
  server before accepting. The pending card carries the same origin warning.
- Accepting a pending document that drops `link_url` is refused while the policy
  is `required` ("The pending metadata drops link_url, but the link policy is
  required, which needs a URL ..."). Switch the policy to `optional`, or set a
  link URL by hand, then accept again.
- Only the stored value is ever used. A published value that was not accepted
  is displayed ("Published by the server") but never followed.

### Entering or clearing it by hand

The server's admin page has an "Account linking" card: link URL (https on the
default port, or http on a loopback host; at most 2048 characters; empty clears it, which turns the link step off)
and a policy. The change needs the CSRF token and a recent sign-in, like other
admin changes, and writes an audit entry. The CLI shows the link settings in
`resource-server show` but has no flag to set them.

### Policy

| Policy | Effect |
|---|---|
| `optional` (default) | The interstitial offers "continue without linking". |
| `required` | It does not. The user can retry or cancel. |

`required` is refused without a link URL ("A required link step needs a link
URL; set one, or choose optional"). Clearing the URL while the policy is
`required` is refused the same way; switch to `optional` in the same save.

Every change is audited as `resource-server.link`, with `linkUrl` and
`linkPolicy` before and after.

### Timeouts

- Link leg: 10 minutes from each redirect to the link URL. Each retry
  extends the request by another 10 minutes.
- Total cap: 60 minutes from when the authorization request was created. A
  retry past that is refused.
- Device flow: also never past the device code's own expiry. If the device code
  expired or was already used, the user sees an error page.
- Flow cookie: the browser-binding cookie that ties the flow to the user's
  browser normally lasts 10 minutes. The link step extends it to the flow's new
  expiry each time the user is sent to the link URL, so it lasts as long as the
  link flow, retries included, up to the 60-minute cap.
- Confirmation code: 2 minutes, single use.

### Metrics

`link_total{outcome}` counts:

| `outcome` | Meaning |
|---|---|
| `confirmed` | `/oauth/link/confirm` issued a code. |
| `redeemed` | `/oauth/link/redeem` accepted a code. |
| `redeem_failed` | `/oauth/link/redeem` refused a request (any reason). |
| `linked`, `cancelled`, `error` | What the module reported on return (a missing or unknown outcome counts as `error`). |
| `retried` | The user pressed retry. |
| `continued` | The user pressed "continue without linking". |
| `denied` | The user pressed cancel on the interstitial. |

`consent_total{outcome="approved_to_link"}` counts approvals that went on to
the link step. A rising `error` count points at the module; `redeem_failed` well above `redeemed` points at a module that does not follow the confirmation steps (or at someone probing the endpoint); a rising `denied`
count points at users giving up.

### Logs and request references

Every log line carries `requestId`. Within an authorization flow it also
carries `flowRef`, which is the same across the consent, link, confirm, redeem,
return and completion requests of that flow. Error pages, including the
interstitial, print "If you report this, include reference ..." with that
request's id. Each error page also logs one warn line, "Error page shown", with
`httpStatus` and the page heading, so every reference a user can be shown is
findable at the default log level. When a user reports a problem, grep the logs
for the reference; the lines with the same `flowRef` give the whole flow.

The link step logs these lines (not exhaustive; they sit alongside the
consent and completion lines):

- info: `Redirecting to resource server link URL`, `Link confirmed; code
  issued`, `Link code redeemed`, `Link step finished`, `Link cancelled by user;
  denying`, `Continuing without linking`
- warn: `Link step did not finish` (with `outcome` and the module's clamped
  `errorDescription`), `Link code redemption refused` (with a `reason`; the
  caller only ever sees `invalid_grant`), `Link return replayed`,
  `Link state names a flow that is expired or not usable`, `Link state does not
  match its flow (subject, resource or approval)`, `Continue without linking
  refused: linking is required`

`X-Request-Id` is generated by asterism for every request and returned on the
response. An inbound `X-Request-Id` is not echoed; its sanitised value
is logged once at info level as `clientRequestId` ("Request carried an
X-Request-Id"), so you can correlate it with a caller's trace.

### Content Security Policy

Approve (consent page) and retry (interstitial) answer with a 200 page
(`Cache-Control: no-store`) that continues to the link URL with a meta refresh,
plus a "Continue" link as fallback, not with a 302. Chromium checks `form-action`
on every redirect after a form POST, so a 302 chain would make the module's own
redirects part of the consent form submission. That would block a module that
redirects to a third origin (for example its backend's sign-in), and the consent
page itself if an admin changed the link URL while it was open. Because the
browser now leaves the form POST before reaching the link URL, module link pages
may redirect anywhere.

The consent page's and the interstitial's `form-action` name only the client's
`redirect_uri` (browser flows), and nothing extra for device flows. They do not
name the link URL's origin. If a button appears to do nothing, check the browser
console for a `form-action` violation.
