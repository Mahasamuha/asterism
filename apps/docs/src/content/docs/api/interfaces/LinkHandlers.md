---
editUrl: false
next: false
prev: false
title: "LinkHandlers"
---

Defined in: [packages/asterism-verify/src/express.ts:263](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L263)

Express handlers for account linking (T23), over `verifier.link`.

- `start(req, res)` for `GET <link_url>?state=...`: verifies the state, sets the link cookie and
  redirects the browser to asterism's confirm endpoint.
- `finish(req, res)` for `GET <link_url>?code=...`: redeems the code, clears the cookie and
  returns who was confirmed. Run your backend sign-in and store the link only after it
  resolves, then `res.redirect(returnUrl("linked"))`.

Both throw `TokenValidationError` on any failure (bad or missing `state`/`code`/cookie, the
issuer refusing the code, mismatched user or resource). Catch it, render your own error page,
and do NOT link. `finish` clears the cookie even when it throws. Express 5
forwards a rejected handler promise to your error middleware.

## Methods

### finish()

> **finish**(`req`, `res`): `Promise`\<[`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/)\>

Defined in: [packages/asterism-verify/src/express.ts:267](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L267)

Handles `GET <link_url>?code=...`: clears the cookie and resolves with the confirmed user.

#### Parameters

##### req

`Request`

##### res

`Response`

#### Returns

`Promise`\<[`LinkConfirmation`](/asterism-proxy/api/interfaces/linkconfirmation/)\>

***

### start()

> **start**(`req`, `res`): `Promise`\<`void`\>

Defined in: [packages/asterism-verify/src/express.ts:265](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L265)

Handles `GET <link_url>?state=...`: sets the link cookie and redirects (302) to asterism.

#### Parameters

##### req

`Request`

##### res

`Response`

#### Returns

`Promise`\<`void`\>
