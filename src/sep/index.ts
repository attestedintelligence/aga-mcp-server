/**
 * src/sep — the single canonical source of truth for AGA SEP evidence construction
 * and verification. Consumed by the MCP server tools and the governance proxy.
 * Conforms to aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md; verdicts match
 * aga-receipt-spec/verify/verify-sep.mjs. See SPEC_PRECEDENCE.md for precedence rules.
 */
export { canonicalize, assertSignedReceiptFieldsAreStrings, MAX_CANON_DEPTH } from './canonical.js';
export { sha256Hex, isHex, wellFormedKey, verifyHex, signerFromSeed, generateSigner, seedFromHex, newId, type SepSigner } from './crypto.js';
export { nodeHash, merkleRoot, merkleProof, type MerkleProof } from './merkle.js';
export { SEP_ALGORITHM, SEP_RECEIPT_VERSION, SEP_RECEIPT_FIELDS, buildReceipt, leafHash, argumentsHash, safeArgumentsHash, UNCANONICALIZABLE_ARGS_HASH, type SepReceipt, type ReceiptInput, type Decision } from './receipt.js';
export { buildCheckpoint, type SignedCheckpoint } from './checkpoint.js';
export { SepGateway, type SepBundle, type SepGatewayOptions, type RecordInput } from './bundle.js';
export {
  verifySepBundle, verifySepBundleText, parseAllowList, isWellFormedSuiteId, isWellFormedFormatVersion,
  ALLOW_LISTS, FORMAT_VERSIONS, SUITE_CLASS, SEP_PROOF_FIELDS,
  type SepVerificationResult, type VerifyStep, type VerifyOptions, type SuiteClass,
} from './verify.js';
export { parseUnambiguousJson, type StrictJsonLimits } from './strict-json.js';
export { derivePolicyReference } from './policy-ref.js';
export { resolveGatewaySigner, describeGatewayKey, type ResolvedGatewayKey, type GatewayKeySource } from './gateway-key.js';
export {
  verifyHybrid, verifyHybridBytes, signHybrid, signHybridBytes,
  hybridSignerFromSeeds, generateHybridSigner, generateHybridKeypair, hybridKeypairFromSeeds,
  encodeComposite, decodeComposite, type HybridSecretKey,
} from './hybrid.js';
export {
  ALG_ED25519, ALG_HYBRID, REGISTERED_PROFILES, ALL_PROFILES,
  isRegisteredProfile, validPublicKeyForProfile, verifyForProfile,
} from './profiles.js';
