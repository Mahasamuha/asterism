// Type-level tests for the public API. Not run by vitest: `pnpm typecheck`
// (tsc -p tsconfig.test.json) compiles it, so a breaking change to an exported
// type fails the build of this file.
import type { RequestHandler, Request, Response } from "express";
import { expectTypeOf } from "vitest";
import {
  buildProtectedResourceMetadata,
  createBearerAuthMiddleware,
  createLinkHandlers,
  createVerifier,
  protectedResourceMetadataHandler,
  protectedResourceMetadataPath,
  protectedResourceMetadataUrl,
  requireScopes,
  sendInsufficientScope,
  TokenValidationError,
  type AuthenticatedRequest,
  type LinkConfirmation,
  type LinkFinish,
  type LinkHandlers,
  type LinkHelper,
  type LinkOutcome,
  type LinkStart,
  type LinkState,
  type Principal,
  type ProtectedResourceMetadataOptions,
  type ResourceScope,
  type TokenValidationReason,
  type Verifier,
  type VerifierConfig,
} from "./index.js";

expectTypeOf<VerifierConfig>().toEqualTypeOf<{ issuer: string; audience: string; jwksUri?: string; maxStaleMs?: number; allowedActors?: readonly string[]; insecureCookies?: boolean }>();
expectTypeOf<Principal>().toEqualTypeOf<{ subject: string; clientId: string; scopes: string[]; expiresAt: Date; actor?: { sub: string }; claims: Record<string, unknown> }>();
expectTypeOf<Principal["actor"]>().toEqualTypeOf<{ sub: string } | undefined>();

// Adding a reason is allowed; removing or renaming one is a breaking change.
expectTypeOf<
  "malformed" | "unknown_kid" | "jwks_unavailable" | "invalid_signature" | "invalid_token_type" | "invalid_issuer" | "array_audience" | "invalid_audience" | "expired" | "not_yet_valid" | "missing_claims" | "actor_not_allowed" | "invalid_link_state" | "link_confirmation_failed"
>().toExtend<TokenValidationReason>();

expectTypeOf(createVerifier).parameters.toEqualTypeOf<[VerifierConfig]>();
expectTypeOf(createVerifier).returns.toEqualTypeOf<Verifier>();
expectTypeOf<Verifier["verify"]>().toEqualTypeOf<(token: string) => Promise<Principal>>();

expectTypeOf<LinkState>().toEqualTypeOf<{ sub: string; jti: string; expiresAt: Date }>();
expectTypeOf<Verifier["verifyLinkState"]>().toEqualTypeOf<(state: string) => Promise<LinkState>>();

expectTypeOf(TokenValidationError).constructorParameters.toEqualTypeOf<[TokenValidationReason, string]>();
expectTypeOf<TokenValidationError>().toExtend<Error>();
expectTypeOf<TokenValidationError["reason"]>().toEqualTypeOf<TokenValidationReason>();

expectTypeOf(createBearerAuthMiddleware).parameters.toEqualTypeOf<[VerifierConfig]>();
expectTypeOf(createBearerAuthMiddleware).returns.toEqualTypeOf<RequestHandler>();
expectTypeOf(protectedResourceMetadataHandler).parameters.toEqualTypeOf<[VerifierConfig, ProtectedResourceMetadataOptions?]>();
expectTypeOf<ProtectedResourceMetadataOptions>().toEqualTypeOf<{ resourceName?: string; scopes?: ResourceScope[]; scopesSupported?: string[]; offlineAccess?: boolean; linkUrl?: string }>();
expectTypeOf<ResourceScope>().toEqualTypeOf<{ name: string; description: string; stepUp?: boolean; shortLived?: boolean; freshSignIn?: boolean }>();
expectTypeOf(buildProtectedResourceMetadata).parameters.toEqualTypeOf<[VerifierConfig, ProtectedResourceMetadataOptions?]>();
expectTypeOf(buildProtectedResourceMetadata).returns.toEqualTypeOf<Record<string, unknown>>();
expectTypeOf(requireScopes).parameters.toEqualTypeOf<[VerifierConfig, ...string[]]>();
expectTypeOf(requireScopes).returns.toEqualTypeOf<RequestHandler>();
expectTypeOf(sendInsufficientScope).parameters.toEqualTypeOf<[Response, VerifierConfig, string[], string?]>();
expectTypeOf(sendInsufficientScope).returns.toEqualTypeOf<void>();
expectTypeOf(protectedResourceMetadataHandler).returns.toEqualTypeOf<RequestHandler>();
expectTypeOf(protectedResourceMetadataPath).toEqualTypeOf<(audience: string) => string>();
expectTypeOf(protectedResourceMetadataUrl).toEqualTypeOf<(audience: string) => string>();

expectTypeOf<AuthenticatedRequest>().toExtend<Request>();
expectTypeOf<AuthenticatedRequest["principal"]>().toEqualTypeOf<Principal | undefined>();

expectTypeOf<Verifier["link"]>().toEqualTypeOf<LinkHelper>();
expectTypeOf<LinkOutcome>().toEqualTypeOf<"linked" | "cancelled" | "error">();
expectTypeOf<LinkStart>().toEqualTypeOf<{ redirectTo: string; cookie: string }>();
expectTypeOf<LinkHelper["start"]>().toEqualTypeOf<(state: string) => Promise<LinkStart>>();
expectTypeOf<LinkHelper["finish"]>().toEqualTypeOf<(code: string, cookieHeader: string | undefined) => Promise<LinkFinish>>();
expectTypeOf<LinkHelper["clearCookie"]>().toEqualTypeOf<string>();
expectTypeOf<LinkConfirmation>().toEqualTypeOf<{ sub: string; jti: string; state: string; claims: Readonly<Record<string, unknown>>; returnUrl(outcome: LinkOutcome, errorDescription?: string): string }>();
expectTypeOf<LinkConfirmation["claims"]>().toEqualTypeOf<Readonly<Record<string, unknown>>>();
expectTypeOf<LinkFinish>().toExtend<LinkConfirmation>();
expectTypeOf<LinkFinish["clearCookie"]>().toEqualTypeOf<string>();
expectTypeOf(createLinkHandlers).parameters.toEqualTypeOf<[Verifier]>();
expectTypeOf(createLinkHandlers).returns.toEqualTypeOf<LinkHandlers>();
expectTypeOf<LinkHandlers["start"]>().toEqualTypeOf<(req: Request, res: Response) => Promise<void>>();
expectTypeOf<LinkHandlers["finish"]>().toEqualTypeOf<(req: Request, res: Response) => Promise<LinkConfirmation>>();
