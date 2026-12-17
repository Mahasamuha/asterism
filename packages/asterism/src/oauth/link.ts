import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { Router, type Request, type Response } from "express";
import { prisma } from "../db.js";
import { createLogger } from "../logger.js";
import { incrementCounter } from "../metrics.js";
import { bodyOf, stringField } from "../http-params.js";
import { findFlowRow } from "./flow-rows.js";
import { sha256Hex } from "../crypto/hash.js";
import { lookupResourceServer, type ResourceServer } from "../resource-registry.js";
import { issueBoundCsrfToken, verifyBoundCsrfToken } from "../identity/csrf.js";
import { allowFormSubmissionTo } from "../security-headers.js";
import { signLinkState, verifyOwnLinkState } from "../crypto/signing-keys.js";
import { stripUnsafeText } from "../clients/cimd.js";
import { bindFlow } from "../identity/flow-binding.js";
import { limitOauthEndpoint } from "../rate-limit.js";
import { REQUEST_USED_MESSAGE, clientFormTargets, isDeviceFlow, isUsableFlow, loadFlow, loadFlowByNonce, renderErrorPage, requireFlowBrowser, type FlowRequest } from "./flow-browser.js";
import { CODE_CHALLENGE_PATTERN, CODE_VERIFIER_PATTERN, s256Challenge } from "./pkce.js";
import { OAuthError } from "./oauth-error.js";
import { consentedClaimNames, loadReleasedClaims } from "../identity/released-claims.js";

const log = createLogger("link");

export const LINK_STATE_TTL_MS = 10 * 60 * 1000;
/** Retries extend the request each time; this caps its whole life from creation. */
export const LINK_TOTAL_TTL_MS = 60 * 60 * 1000;
/** How long the code from /oauth/link/confirm can be redeemed. */
export const LINK_CODE_TTL_MS = 2 * 60 * 1000;

const CSRF_COOKIE = "csrf_link";
const DESCRIPTION_MAX_LENGTH = 200;
const INVALID_STATE_MESSAGE = "This link step has expired or is invalid. Start again from the application.";
const NO_LINK_MESSAGE = "Account linking is no longer available for this application. Start again from the application.";
const INVALID_CONFIRM_MESSAGE = "This link confirmation request is invalid. Start again from the application.";
const NOT_WAITING_MESSAGE = "This request is not waiting on account linking. Start again from the application.";

export interface LinkHooks {
  /** Issue the code/grant (browser flow) or approve the device code, consuming the request. */
  complete(res: Response, authRequest: FlowRequest): Promise<void>;
  /** Deny: access_denied to the client, or device code denied; consuming the request. */
  deny(res: Response, authRequest: FlowRequest): Promise<void>;
}

type LinkOutcome = "linked" | "cancelled" | "error";

function linkCsrfPurpose(handle: string): string {
  return `link:${handle}`;
}

/** A resource server with a link step configured. */
export type LinkServer = ResourceServer & { linkUrl: string };

export function hasLinkUrl(resourceServer: ResourceServer): resourceServer is LinkServer {
  return !!resourceServer.linkUrl;
}

/** The resource's server if it still has a link URL; otherwise renders the
 * no-link error page and returns null. */
function linkServerOrError(res: Response, resource: string): LinkServer | null {
  const resourceServer = lookupResourceServer(resource);
  if (!resourceServer || !hasLinkUrl(resourceServer)) {
    renderErrorPage(res, NO_LINK_MESSAGE);
    return null;
  }
  return resourceServer;
}

/** Sends the user to the resource server's link URL with a fresh signed state.
 * Marks the flow approved, pins one outstanding nonce on it (replacing any
 * earlier one) and gives it LINK_STATE_TTL_MS to come back, never past
 * LINK_TOTAL_TTL_MS after the request was created nor past the device flow's
 * device_code expiry. Also extends the flow-binding cookie to the new expiry:
 * the return, retry and confirm steps need it, and it is otherwise set once
 * for 10 minutes while a link flow can live for 60.
 *
 * Answers with a 200 page whose meta refresh goes to the link URL, not a 302.
 * Chromium checks the consent page's form-action CSP against every hop of a
 * redirect chain that follows a form POST, so a 302 chain (link URL, then the
 * module's own redirects, possibly to its backend's identity provider) would be
 * blocked unless the page had named every origin in advance, including a link
 * URL changed since the page was rendered. A meta refresh is a plain navigation.
 * The page is no-store: the state in its URL is a bearer. */
export async function beginLink(req: Request, res: Response, authRequest: FlowRequest, resourceServer: LinkServer): Promise<void> {
  const now = new Date();
  const jti = randomUUID();
  let expiresAt = new Date(now.getTime() + LINK_STATE_TTL_MS);
  const lifetimeEnd = new Date(authRequest.createdAt.getTime() + LINK_TOTAL_TTL_MS);
  if (lifetimeEnd < expiresAt) expiresAt = lifetimeEnd;
  if (isDeviceFlow(authRequest)) {
    // The device flow's device_code outlives this request only up to its own expiry.
    const deviceExpiry = await deviceCodeExpiry(authRequest);
    if (!deviceExpiry) {
      renderErrorPage(res, REQUEST_USED_MESSAGE);
      return;
    }
    if (deviceExpiry < expiresAt) expiresAt = deviceExpiry;
  }
  if (expiresAt <= now) {
    renderErrorPage(res, REQUEST_USED_MESSAGE);
    return;
  }

  const updated = await prisma.authorizationRequest.updateMany({
    where: { handle: authRequest.handle, expiresAt: { gt: now } },
    data: { approvedAt: authRequest.approvedAt ?? now, linkNonce: jti, expiresAt },
  });
  if (updated.count === 0) {
    renderErrorPage(res, REQUEST_USED_MESSAGE);
    return;
  }

  bindFlow(req, res, authRequest.handle, expiresAt.getTime() - now.getTime());
  const state = await signLinkState({ sub: authRequest.subject, resource: authRequest.resource, jti, ttlMs: expiresAt.getTime() - now.getTime() });
  const target = new URL(resourceServer.linkUrl);
  target.searchParams.set("state", state);
  log.info({ resource: authRequest.resource }, "Redirecting to resource server link URL");
  res.set("Cache-Control", "no-store");
  res.status(200).render("link-redirect", { serverName: resourceServer.name, target: target.toString() });
}

/** The interstitial's forms POST here. Retry is answered by the redirect page
 * (a navigation, not covered by form-action); cancel and continue by a redirect
 * to the client's redirect_uri, which Chromium checks against this page's CSP.
 * So the page names only the redirect_uri (nothing for a device flow). */
function renderInterstitial(req: Request, res: Response, authRequest: FlowRequest, resourceServer: ResourceServer, outcome: LinkOutcome): void {
  const csrfToken = issueBoundCsrfToken(req, res, CSRF_COOKIE, linkCsrfPurpose(authRequest.handle), authRequest.subject);
  const formTargets = clientFormTargets(authRequest);
  if (formTargets.length > 0) allowFormSubmissionTo(res, ...formTargets);
  res.render("link-interstitial", {
    flow: authRequest.handle,
    csrfToken,
    serverName: resourceServer.name,
    outcome,
    canContinue: resourceServer.linkPolicy === "optional",
  });
}

/** Verifies the state and loads the flow it names, which must be usable, approved
 * and the state's own (sub and aud). Renders the error page and returns null
 * otherwise. Does not check the browser. */
async function loadLinkFlow(res: Response, stateParam: string): Promise<{ authRequest: FlowRequest; jti: string } | null> {
  let state;
  try {
    state = await verifyOwnLinkState(stateParam);
  } catch {
    renderErrorPage(res, INVALID_STATE_MESSAGE);
    return null;
  }
  const found = await loadFlowByNonce(state.jti);
  if (!found) {
    renderErrorPage(res, INVALID_STATE_MESSAGE);
    return null;
  }
  if (!isUsableFlow(found)) {
    log.warn("Link state names a flow that is expired or not usable");
    renderErrorPage(res, INVALID_STATE_MESSAGE);
    return null;
  }
  if (found.subject !== state.sub || found.resource !== state.resource || !found.approvedAt) {
    log.warn("Link state does not match its flow (subject, resource or approval)");
    renderErrorPage(res, INVALID_STATE_MESSAGE);
    return null;
  }
  return { authRequest: found, jti: state.jti };
}

function queryString(req: Request, name: string): string {
  const value = req.query[name];
  return typeof value === "string" ? value : "";
}

/** The shared front of the interstitial's POSTs; null once an error page has been rendered. */
async function loadInterstitialFlow(req: Request, res: Response): Promise<FlowRequest | null> {
  const authRequest = await loadFlow(stringField(bodyOf(req), "flow"));
  if (!authRequest) {
    renderErrorPage(res, "This authorization request is invalid or has expired.");
    return null;
  }
  if (!(await requireFlowBrowser(req, res, authRequest))) return null;
  if (!verifyBoundCsrfToken(req, CSRF_COOKIE, linkCsrfPurpose(authRequest.handle), authRequest.subject)) {
    renderErrorPage(res, "Invalid or missing CSRF token. Please reload and try again.", 403);
    return null;
  }
  // At the interstitial: approved, and the outstanding nonce already used up by the return.
  if (!authRequest.approvedAt || authRequest.linkNonce !== null) {
    renderErrorPage(res, NOT_WAITING_MESSAGE);
    return null;
  }
  return authRequest;
}

export function createLinkRouter(hooks: LinkHooks): Router {
  const router = Router();

  // The resource server's module sends the user's browser here before it links
  // anything, with a PKCE challenge of its own. The state alone is a bearer token
  // (a forwarded link_url could carry it to someone else's browser); this proves
  // the browser holding the flow's cookies and signed in as the flow's user is
  // the one the module is talking to. The code goes back to the module in the
  // browser; only its verifier holder can redeem it (POST /oauth/link/redeem).
  router.get("/oauth/link/confirm", async (req: Request, res: Response) => {
    const codeChallenge = queryString(req, "code_challenge");
    if (queryString(req, "code_challenge_method") !== "S256" || !CODE_CHALLENGE_PATTERN.test(codeChallenge)) {
      renderErrorPage(res, INVALID_CONFIRM_MESSAGE);
      return;
    }
    const loaded = await loadLinkFlow(res, queryString(req, "state"));
    if (!loaded) return;
    const { authRequest, jti } = loaded;
    if (!(await requireFlowBrowser(req, res, authRequest))) return;

    const resourceServer = linkServerOrError(res, authRequest.resource);
    if (!resourceServer) return;

    const code = randomBytes(32).toString("hex");
    // A newer confirm replaces an older code: only the latest one redeems.
    const stored = await prisma.authorizationRequest.updateMany({
      where: { handle: authRequest.handle, linkNonce: jti, expiresAt: { gt: new Date() } },
      data: { linkCodeHash: sha256Hex(code), linkCodeChallenge: codeChallenge, linkCodeExpiresAt: new Date(Date.now() + LINK_CODE_TTL_MS) },
    });
    if (stored.count === 0) {
      renderErrorPage(res, INVALID_STATE_MESSAGE);
      return;
    }
    incrementCounter("link_total", { outcome: "confirmed" });
    log.info({ resource: authRequest.resource }, "Link confirmed; code issued");
    const target = new URL(resourceServer.linkUrl);
    target.searchParams.delete("state");
    target.searchParams.set("code", code);
    res.redirect(target.toString());
  });

  // Server to server, from the resource server's backend: no browser checks, no
  // CSRF, no client authentication. The PKCE verifier is the proof. Every failure
  // is the same invalid_grant, and any attempt with a known live code burns it
  // before the verifier is even checked, so a missing, malformed or wrong
  // verifier spends it.
  router.post("/oauth/link/redeem", limitOauthEndpoint, async (req: Request, res: Response) => {
    res.set("Cache-Control", "no-store");
    const fail = (reason: string): never => {
      incrementCounter("link_total", { outcome: "redeem_failed" });
      log.warn({ reason }, "Link code redemption refused");
      throw new OAuthError("invalid_grant");
    };
    const body = bodyOf(req);
    const code = stringField(body, "code");
    if (!code) return fail("missing code");

    const codeHash = sha256Hex(code);
    const row = await findFlowRow({ linkCodeHash: codeHash });
    if (!row) return fail("unknown code");
    const now = new Date();
    const burned = await prisma.authorizationRequest.updateMany({
      where: { linkCodeHash: codeHash, linkCodeExpiresAt: { gt: now } },
      data: { linkCodeHash: null, linkCodeChallenge: null, linkCodeExpiresAt: null },
    });
    if (burned.count !== 1) return fail("expired or already redeemed code");

    const verifier = stringField(body, "code_verifier");
    if (!verifier || !CODE_VERIFIER_PATTERN.test(verifier)) return fail("missing or malformed code_verifier");
    const expected = Buffer.from(row.linkCodeChallenge ?? "");
    const actual = Buffer.from(s256Challenge(verifier));
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return fail("code_verifier mismatch");
    if (!isUsableFlow(row) || !row.approvedAt || !row.linkNonce) return fail("flow no longer waiting on the link step");

    // The claims the first access token will carry: shown on this consent and
    // still released by the operator (what finishApproval records on the grant).
    // Names only in the log; values never.
    const names = consentedClaimNames(row.shownClaims, lookupResourceServer(row.resource)?.releaseClaims ?? []);
    const claims = await loadReleasedClaims(row.subject, names);
    incrementCounter("link_total", { outcome: "redeemed" });
    log.info({ resource: row.resource }, "Link code redeemed");
    res.status(200).json({ sub: row.subject, resource: row.resource, jti: row.linkNonce, claims });
  });

  router.get("/oauth/link/return", async (req: Request, res: Response) => {
    const loaded = await loadLinkFlow(res, queryString(req, "state"));
    if (!loaded) return;
    const { authRequest, jti } = loaded;
    if (!(await requireFlowBrowser(req, res, authRequest))) return;

    // Atomic claim: of two returns carrying the same state only one sees count 1.
    const claimed = await prisma.authorizationRequest.updateMany({ where: { handle: authRequest.handle, linkNonce: jti }, data: { linkNonce: null } });
    if (claimed.count === 0) {
      log.warn("Link return replayed");
      renderErrorPage(res, INVALID_STATE_MESSAGE);
      return;
    }

    const rawOutcome = queryString(req, "outcome");
    const outcome: LinkOutcome = rawOutcome === "linked" ? "linked" : rawOutcome === "cancelled" ? "cancelled" : "error";
    const rawDescription = queryString(req, "error_description");
    const description = rawDescription ? stripUnsafeText(rawDescription, DESCRIPTION_MAX_LENGTH) : undefined;
    const fields = { resource: authRequest.resource, outcome, ...(description ? { errorDescription: description } : {}) };
    incrementCounter("link_total", { outcome });

    if (outcome === "linked") {
      log.info(fields, "Link step finished");
      await hooks.complete(res, authRequest);
      return;
    }
    log.warn(fields, "Link step did not finish");

    const resourceServer = linkServerOrError(res, authRequest.resource);
    if (!resourceServer) return;
    renderInterstitial(req, res, authRequest, resourceServer, outcome);
  });

  router.post("/oauth/link/retry", async (req: Request, res: Response) => {
    const authRequest = await loadInterstitialFlow(req, res);
    if (!authRequest) return;
    const resourceServer = linkServerOrError(res, authRequest.resource);
    if (!resourceServer) return;
    incrementCounter("link_total", { outcome: "retried" });
    await beginLink(req, res, authRequest, resourceServer);
  });

  router.post("/oauth/link/cancel", async (req: Request, res: Response) => {
    const authRequest = await loadInterstitialFlow(req, res);
    if (!authRequest) return;
    incrementCounter("link_total", { outcome: "denied" });
    log.info({ resource: authRequest.resource }, "Link cancelled by user; denying");
    await hooks.deny(res, authRequest);
  });

  router.post("/oauth/link/continue", async (req: Request, res: Response) => {
    const authRequest = await loadInterstitialFlow(req, res);
    if (!authRequest) return;
    const resourceServer = lookupResourceServer(authRequest.resource);
    if (!resourceServer) {
      renderErrorPage(res, NO_LINK_MESSAGE);
      return;
    }
    if (resourceServer.linkPolicy !== "optional") {
      log.warn({ resource: authRequest.resource }, "Continue without linking refused: linking is required");
      renderErrorPage(res, "Linking your account is required to continue. Retry linking, or cancel.", 403);
      return;
    }
    incrementCounter("link_total", { outcome: "continued" });
    log.info({ resource: authRequest.resource }, "Continuing without linking");
    await hooks.complete(res, authRequest);
  });

  return router;
}

/** The pending device_code's expiry for a device-flow request (its user code is
 * kept in `state`), or null if none is pending. */
async function deviceCodeExpiry(authRequest: FlowRequest): Promise<Date | null> {
  if (!authRequest.state) return null;
  const row = await prisma.deviceCode.findFirst({
    where: { userCode: authRequest.state, status: "pending", clientId: authRequest.clientId, expiresAt: { gt: new Date() } },
    select: { expiresAt: true },
  });
  return row?.expiresAt ?? null;
}
