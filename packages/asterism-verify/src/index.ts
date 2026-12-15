export { createVerifier, TokenValidationError } from "./verify.js";
export type { VerifierConfig, LinkState, Principal, TokenValidationReason, Verifier } from "./verify.js";
export {
  buildProtectedResourceMetadata,
  createBearerAuthMiddleware,
  createLinkHandlers,
  protectedResourceMetadataHandler,
  protectedResourceMetadataPath,
  protectedResourceMetadataUrl,
  requireScopes,
  sendInsufficientScope,
} from "./express.js";
export type { LinkHandlers, AuthenticatedRequest, ProtectedResourceMetadataOptions, ResourceScope } from "./express.js";
export type { LinkConfirmation, LinkFinish, LinkHelper, LinkOutcome, LinkStart } from "./link.js";
