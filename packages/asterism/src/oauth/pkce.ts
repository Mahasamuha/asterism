import { createHash } from "node:crypto";

// RFC 7636 §4.2 code_challenge: 43-128 base64url characters.
export const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;

// RFC 7636 §4.1 code_verifier: 43-128 unreserved characters.
export const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

/** The S256 code_challenge for `verifier` (RFC 7636 §4.2). */
export function s256Challenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}
