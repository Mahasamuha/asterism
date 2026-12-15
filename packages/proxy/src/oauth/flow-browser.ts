import type { Request, Response } from "express";
import { renderMessage } from "../pages.js";
import { isFlowBound } from "../identity/flow-binding.js";
import { getSessionUserId } from "../identity/session.js";
import { isSelfLogin } from "../identity/self-login.js";
import { findFlowRow } from "./flow-rows.js";
import type { AuthorizationRequest } from "../generated/prisma/client.js";

/** An AuthorizationRequest the user has authenticated for (T6/T7 wrote `subject`). */
export type FlowRequest = AuthorizationRequest & { subject: string };

export const WRONG_BROWSER_MESSAGE = "This authorization request must be completed in the browser that started it. Please start again from the application.";
export const REQUEST_USED_MESSAGE = "This authorization request has already been used or has expired.";

export function renderErrorPage(res: Response, message: string, status = 400): void {
  renderMessage(res, status, { status: "error", heading: "Authorization failed", text: message });
}

/** Device flow (T17) reuses the login+consent chain. Recognized by the flowType
 * column device.ts stamps on the AuthorizationRequest, never by redirectUri. */
export function isDeviceFlow(authRequest: Pick<AuthorizationRequest, "flowType">): boolean {
  return authRequest.flowType === "device";
}

/** The origins the consent and interstitial forms must be allowed to submit to
 * (form-action): the client's redirect_uri for a browser flow, whose POSTs end
 * in a redirect to it; none for a device flow, whose POSTs render a page. */
export function clientFormTargets(authRequest: Pick<AuthorizationRequest, "flowType" | "redirectUri">): string[] {
  return isDeviceFlow(authRequest) ? [] : [authRequest.redirectUri];
}

/** True if `authRequest` may be used by a signed-in flow step: unexpired, has a
 * subject, and is not a self-login row (those carry no client, resource or PKCE
 * challenge and must never reach consent or mint a code). */
export function isUsableFlow(authRequest: AuthorizationRequest): authRequest is FlowRequest {
  return authRequest.expiresAt >= new Date() && !!authRequest.subject && !isSelfLogin(authRequest);
}

/** A flow is only usable once T6/T7 has written `subject` onto it, and only from
 * the browser that started it (flow-binding cookie) and that is signed in as
 * `subject` (session cookie), see requireFlowBrowser. `subject` alone is not
 * enough: the handle travels in URLs, so it is a bearer unless tied to a browser. */
export async function loadFlow(handle: string | undefined): Promise<FlowRequest | null> {
  if (!handle) return null;
  const authRequest = await findFlowRow({ handle });
  if (!authRequest) return null;
  return isUsableFlow(authRequest) ? authRequest : null;
}

/** The flow whose outstanding link state carries `nonce` (its jti), whatever its
 * state: the caller decides what an unusable or mismatched row means. */
export async function loadFlowByNonce(nonce: string): Promise<AuthorizationRequest | null> {
  return findFlowRow({ linkNonce: nonce });
}

/** The browser-side checks for flow GETs and POSTs. Renders the error page and
 * returns false if either fails. */
export async function requireFlowBrowser(req: Request, res: Response, authRequest: FlowRequest): Promise<boolean> {
  if (!isFlowBound(req, authRequest.handle)) {
    renderErrorPage(res, WRONG_BROWSER_MESSAGE);
    return false;
  }
  const sessionUserId = await getSessionUserId(req);
  if (sessionUserId !== authRequest.subject) {
    renderErrorPage(res, WRONG_BROWSER_MESSAGE);
    return false;
  }
  return true;
}
