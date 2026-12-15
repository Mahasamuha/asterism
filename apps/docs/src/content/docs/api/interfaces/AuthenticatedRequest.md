---
editUrl: false
next: false
prev: false
title: "AuthenticatedRequest"
---

Defined in: [packages/asterism-verify/src/express.ts:6](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L6)

An Express request after `createBearerAuthMiddleware` has run.

## Extends

- `Request`

## Properties

### principal?

> `optional` **principal?**: [`Principal`](/asterism-proxy/api/interfaces/principal/)

Defined in: [packages/asterism-verify/src/express.ts:8](https://github.com/Mahasamuha/asterism-proxy/blob/595c8105a33d5b4837365c9eb47a84ca6151497f/packages/asterism-verify/src/express.ts#L8)

The verified caller; set by the bearer middleware on success.
