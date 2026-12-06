/**
 * SEP profile registry + verification dispatch (ALGORITHM_AGILITY_SPEC.md).
 *
 * The construction (canon / leaf / Merkle / signed checkpoint / 6-step verify) is profile-INVARIANT;
 * only the signature primitive and the public-key well-formedness change. This module is the single
 * dispatch seam the verifier consults, so verify.ts never branches on a literal algorithm string:
 *
 *   v1  Ed25519-SHA256-JCS            -> ./crypto  (Ed25519, RFC 8032, node:crypto, small-order-rejected)
 *   v2  ML-DSA-65+Ed25519-SHA256-JCS  -> ./hybrid  (composite, AND-verify, no partial acceptance)
 *
 * Adding a profile is an additive registry edit; existing profiles are never altered (frozen).
 */
import { verifyHex, wellFormedKey } from './crypto.js';
import { verifyHybrid, ALG_HYBRID } from './hybrid.js';
import { SEP_ALGORITHM } from './receipt.js';

export { ALG_HYBRID };
/** v1 classical profile identifier (same literal as SEP_ALGORITHM). */
export const ALG_ED25519 = SEP_ALGORITHM; // 'Ed25519-SHA256-JCS'

/** Registered profiles -> profile_version. The authoritative registry the dispatch consults. */
export const REGISTERED_PROFILES: Readonly<Record<string, string>> = {
  [ALG_ED25519]: '1',
  [ALG_HYBRID]: '2',
};

/** The profiles the agile engine implements (both). A v1-only verifier passes a restricted set. */
export const ALL_PROFILES: readonly string[] = [ALG_ED25519, ALG_HYBRID];

/** Composite public key = len32(1952)||mldsa||len32(32)||ed = 1992 bytes -> 3984 lower-hex chars:
 *  the prefix 000007a0, 3904 hex of ML-DSA-65 key, the prefix 00000020, 64 hex of Ed25519 key. */
const COMPOSITE_PUBKEY_RE = /^000007a0[0-9a-f]{64}([0-9a-f]{3840})00000020([0-9a-f]{64})$/;
/** An ML-DSA-65 public key is rho (32 bytes) then t1 (1920 bytes). With t1 all zero, z = 0 and
 *  h = 0 make w1 = 0, so a signature on any message is computable from the key alone (FIPS 204,
 *  Algorithm 8). That one encoding is refused (rule section 5). It is not a strength test: other t1
 *  values (all 0xff, or any t1 whose every polynomial is small after scaling by 2^13) admit the same
 *  signature, and no inspection finds a key whose secret is known to others. */
const DEGENERATE_T1_RE = /^0+$/;

/** True iff `algorithm` is a profile the registry knows about (regardless of which verifier implements it). */
export function isRegisteredProfile(algorithm: unknown): boolean {
  return typeof algorithm === 'string' && Object.prototype.hasOwnProperty.call(REGISTERED_PROFILES, algorithm);
}

/**
 * Profile-parameterized public-key well-formedness (the H1 floor, per profile):
 *  - v1: 64 lower-hex, canonical-y, small-order rejected (node:crypto wellFormedKey).
 *  - v2: the composite key of VERIFICATION_RULE.md section 2 in 3984 lower-hex, whose ML-DSA-65
 *    component's t1 is not all zero and whose Ed25519 component meets the v1 condition (section 5).
 */
export function validPublicKeyForProfile(algorithm: string, pub: unknown): boolean {
  if (algorithm === ALG_ED25519) return wellFormedKey(pub);
  if (algorithm === ALG_HYBRID) {
    const m = typeof pub === 'string' ? COMPOSITE_PUBKEY_RE.exec(pub) : null;
    return m !== null && !DEGENERATE_T1_RE.test(m[1]) && wellFormedKey(m[2]);
  }
  return false;
}

/**
 * Verify a lower-hex signature over a canonical message under the named profile's primitive.
 * Never throws; an unknown profile fails closed (false). v2 is composite AND-verify (no partial accept),
 * under a key that is well-formed for v2 (as aga-verify, the JS reference and go-reference check it
 * inside their composite signature check), so the refused key fails here too and not only in the
 * structural step.
 */
export function verifyForProfile(algorithm: string, pub: string, message: string, sig: unknown): boolean {
  if (algorithm === ALG_ED25519) return typeof sig === 'string' && verifyHex(pub, message, sig);
  if (algorithm === ALG_HYBRID) return validPublicKeyForProfile(ALG_HYBRID, pub) && verifyHybrid(pub, message, sig);
  return false;
}
