/**
 * VERIFICATION_RULE.md in the library: the order of steps 1 to 4, format versions, the allow-list,
 * one suite per bundle, proof shapes, pins and repeated member names. Every rejecting case is paired
 * with a control that verifies, so a check cannot pass by rejecting everything.
 * The cross-verifier vectors for the same cases are in fixtures/negative/.
 */
import { createHash } from 'node:crypto';
import { describe, it, expect } from 'vitest';
import { SepGateway } from '../../src/sep/bundle.js';
import { signerFromSeed, type SepSigner } from '../../src/sep/crypto.js';
import { hybridSignerFromSeeds, encodeComposite, verifyHybrid } from '../../src/sep/hybrid.js';
import { ALG_ED25519, ALG_HYBRID, validPublicKeyForProfile, verifyForProfile } from '../../src/sep/profiles.js';
import { verifySepBundle, verifySepBundleText, parseAllowList, ALLOW_LISTS } from '../../src/sep/verify.js';
import { parseUnambiguousJson } from '../../src/sep/strict-json.js';
import { parseUnambiguousJson as proxyParse } from '../../src/proxy/strict-json.js';

const ED = signerFromSeed(new Uint8Array(32).fill(7));
const HY = hybridSignerFromSeeds(new Uint8Array(32).fill(11), new Uint8Array(32).fill(13));

function build(signer: SepSigner, n = 2): any {
  let s = 0, i = 0;
  const gw = new SepGateway({
    gatewayId: 'gw-rule', signer,
    clock: () => new Date(Date.UTC(2026, 11, 4, 0, 0, s++)).toISOString(), idGen: () => `id-${i++}`,
  });
  for (let k = 0; k < n; k++) gw.record({ tool_name: 'read_file', decision: 'PERMITTED', reason: 'allowed', request_id: `r${k}` });
  return gw.exportBundle();
}
const stepOk = (r: { steps: { name: string; ok: boolean }[] }, name: string) => r.steps.find((s) => s.name === name)?.ok;

describe('controls', () => {
  it('both suites verify, with the separately reported fields', () => {
    const v1 = verifySepBundle(build(ED), ED.publicKeyHex);
    expect(v1).toMatchObject({ verdict: 'VERIFIED', suiteClass: 'classical', keyTrust: 'pinned', timeEvidence: 'signer-clock', continuity: 'not-applicable' });
    expect(v1.reason).toBeUndefined();
    const v2 = verifySepBundle(build(HY), HY.publicKeyHex);
    expect(v2).toMatchObject({ verdict: 'VERIFIED', suiteClass: 'hybrid', keyTrust: 'pinned' });
    expect(verifySepBundle(build(ED)).keyTrust).toBe('none');
  });
  it('issuerVerified is true only on a VERIFIED verdict, even when the envelope key equals the pin', () => {
    expect(verifySepBundle(build(ED), ED.publicKeyHex).issuerVerified).toBe(true);
    const b = build(ED);
    const s: string = b.receipts[0].signature;
    b.receipts[0].signature = s.slice(0, -1) + (s.endsWith('0') ? '1' : '0');
    const r = verifySepBundle(b, ED.publicKeyHex);
    expect(r).toMatchObject({ verdict: 'FAILED', issuerVerified: false, keyTrust: 'none' });
  });
});

describe('format versions (rule section 3)', () => {
  it('"1.0" and "2.0" both name the present format', () => {
    for (const v of ['1.0', '2.0']) {
      const b = build(ED); b.schema_version = v;
      expect(verifySepBundle(b).verdict).toBe('VERIFIED');
    }
  });
  it('absent or malformed is FAILED (step 1)', () => {
    for (const v of [undefined, 'two', '1.0.0', '1', '.1', ' 1.0', 2, null, '1'.repeat(15) + '.1']) {
      const b = build(ED);
      if (v === undefined) delete b.schema_version; else b.schema_version = v;
      expect(verifySepBundle(b)).toMatchObject({ verdict: 'FAILED', reason: 'malformed' });
    }
  });
  it('well-formed but unimplemented is UNSUPPORTED_PROFILE (step 2), even at 16 characters', () => {
    for (const v of ['9.0', '1.1', '1'.repeat(14) + '.1']) {
      const b = build(ED); b.schema_version = v;
      expect(verifySepBundle(b).verdict).toBe('UNSUPPORTED_PROFILE');
    }
  });
});

describe('the allow-list (rule section 4, step 3)', () => {
  it('an implemented suite outside it is FAILED with reason policy', () => {
    const r = verifySepBundle(build(ED), undefined, { allow: ALLOW_LISTS['hybrid-only'] });
    expect(r).toMatchObject({ verdict: 'FAILED', reason: 'policy' });
    expect(verifySepBundle(build(HY), undefined, { allow: ALLOW_LISTS['hybrid-only'] }).verdict).toBe('VERIFIED');
  });
  it('does not turn an unimplemented suite into a policy failure, nor admit it', () => {
    const b = build(ED); b.algorithm = 'X-Unregistered-SHA256-JCS';
    expect(verifySepBundle(b, undefined, { allow: ['X-Unregistered-SHA256-JCS'] }).verdict).toBe('UNSUPPORTED_PROFILE');
    expect(verifySepBundle(build(HY), undefined, { supportedProfiles: [ALG_ED25519], allow: [ALG_ED25519] }).verdict)
      .toBe('UNSUPPORTED_PROFILE');
  });
  it('a suite list that is not an array of strings is a usage error, never a substring match', () => {
    expect(verifySepBundle(build(ED), ED.publicKeyHex, { allow: [ALG_ED25519] }).verdict).toBe('VERIFIED');
    // The S2 identifier contains the S1 identifier, so a string would admit S1 through `includes`.
    expect(() => verifySepBundle(build(ED), ED.publicKeyHex, { allow: ALG_HYBRID as any })).toThrow(TypeError);
    expect(() => verifySepBundle(build(ED), ED.publicKeyHex, { supportedProfiles: ALG_HYBRID as any })).toThrow(TypeError);
    expect(() => verifySepBundle(build(ED), ED.publicKeyHex, { allow: [42] as any })).toThrow(TypeError);
  });
  it('parses the shorthands and explicit lists, and refuses malformed ones', () => {
    expect(parseAllowList('legacy-ok')).toEqual([ALG_ED25519, ALG_HYBRID]);
    expect(parseAllowList('hybrid-only')).toEqual([ALG_HYBRID]);
    // The shorthand before version 2 of the rule is refused, though it has the form of a suite identifier.
    expect(parseAllowList('post-quantum')).toBeNull();
    expect(parseAllowList('post-quantum-x')).toEqual(['post-quantum-x']);
    expect(parseAllowList(`${ALG_ED25519},${ALG_HYBRID}`)).toEqual([ALG_ED25519, ALG_HYBRID]);
    for (const bad of ['', 'legacy ok', `${ALG_ED25519},`, ',x']) expect(parseAllowList(bad)).toBeNull();
  });
});

describe('one suite per bundle (step 4)', () => {
  it('a receipt naming another suite is FAILED at one_suite', () => {
    const b = build(ED); b.receipts[0].algorithm = ALG_HYBRID;
    const r = verifySepBundle(b);
    expect(r.verdict).toBe('FAILED');
    expect(stepOk(r, 'one_suite')).toBe(false);
    expect(stepOk(verifySepBundle(build(ED)), 'one_suite')).toBe(true);
  });
});

describe('proof shapes (step 4)', () => {
  it('a one-receipt proof without directions is FAILED; with empty directions it verifies', () => {
    const ok = build(ED, 1);
    expect(ok.merkle_proofs[0].directions).toEqual([]);
    expect(verifySepBundle(ok).verdict).toBe('VERIFIED');
    const b = build(ED, 1); delete b.merkle_proofs[0].directions;
    const r = verifySepBundle(b);
    expect(r.verdict).toBe('FAILED');
    expect(stepOk(r, 'proof_shape')).toBe(false);
  });
  it('an extra proof member is FAILED', () => {
    const b = build(ED); b.merkle_proofs[1].note = 'extra';
    expect(stepOk(verifySepBundle(b), 'proof_shape')).toBe(false);
  });
});

describe('pins (rule section 5)', () => {
  it('a pin that is not a well-formed key of the suite is FAILED before anything is verified', () => {
    for (const [signer, pin] of [[ED, 'not-a-key'], [ED, ED.publicKeyHex.toUpperCase()], [HY, ED.publicKeyHex.slice(0, 63)]] as const) {
      const r = verifySepBundle(build(signer), pin);
      expect(r).toMatchObject({ verdict: 'FAILED', reason: 'malformed', issuerVerified: false });
      expect(r.summary).toContain('invalid');
    }
  });

  it('a pin that is a well-formed key of the other suite is a policy failure, exit 4', () => {
    for (const [signer, pin] of [[HY, ED.publicKeyHex], [ED, HY.publicKeyHex]] as const) {
      const r = verifySepBundle(build(signer), pin);
      expect(r).toMatchObject({ verdict: 'FAILED', reason: 'policy', issuerVerified: false });
      expect(r.summary).toContain('not of the bundle');
    }
  });
  it('a well-formed pin of another key is FAILED at gateway_key_match', () => {
    const other = signerFromSeed(new Uint8Array(32).fill(8)).publicKeyHex;
    const r = verifySepBundle(build(ED), other);
    expect(r).toMatchObject({ verdict: 'FAILED', reason: 'verification', keyTrust: 'none' });
    expect(stepOk(r, 'gateway_key_match')).toBe(false);
  });
});

describe('repeated member names (reading the text, before step 1)', () => {
  it('are FAILED on the text, whichever value a parser keeps', () => {
    const text = JSON.stringify(build(ED));
    expect(verifySepBundleText(text).verdict).toBe('VERIFIED');
    const twice = text.replace('"decision":"PERMITTED"', '"decision":"DENIED","decision":"PERMITTED"');
    expect(twice).not.toBe(text);
    expect(verifySepBundleText(twice)).toMatchObject({ verdict: 'FAILED', reason: 'malformed' });
    // An already-parsed object cannot show the repeat: JSON.parse kept the signed (last) value.
    expect(verifySepBundle(JSON.parse(twice)).verdict).toBe('VERIFIED');
  });
  it('compare names after escape decoding', () => {
    const text = JSON.stringify(build(ED));
    const escaped = text.replace('"algorithm":"Ed25519-SHA256-JCS",', '"\\u0061lgorithm":"X","algorithm":"Ed25519-SHA256-JCS",');
    expect(escaped).not.toBe(text);
    expect(verifySepBundleText(escaped).verdict).toBe('FAILED');
  });
});

describe('the unambiguous parser', () => {
  it('keeps the proxy limits by default and lifts the node limit for bundles', () => {
    const many = `[${'0,'.repeat(100000)}0]`;
    expect(() => parseUnambiguousJson(many)).toThrow();
    expect(() => proxyParse(many)).toThrow();
    expect(parseUnambiguousJson(many, { maxNodes: Infinity })).toHaveLength(100001);
    const deep = '['.repeat(1026) + ']'.repeat(1026);
    expect(() => parseUnambiguousJson(deep, { maxNodes: Infinity })).toThrow();
    expect(proxyParse('{"a":1,"b":[true,null,-2.5e3]}')).toEqual({ a: 1, b: [true, null, -2500] });
    expect(() => proxyParse('{"a":1,"a":1}')).toThrow();
  });
  it('refuses an unpaired surrogate escape in a value or a name, and keeps a pair', () => {
    for (const bad of ['"\\ud800"', '"\\udfff"', '"a\\ud83d"', '"\\ude00b"', '{"\\ud800":1}', '["x","\\udbff\\u0041"]']) {
      expect(() => parseUnambiguousJson(bad, { maxNodes: Infinity }), bad).toThrow();
    }
    expect(parseUnambiguousJson('"\\ud83d\\ude00"')).toBe('\u{1F600}');
    expect(parseUnambiguousJson('{"\\ud83d\\ude00":"\\ufffd"}')).toEqual({ '\u{1F600}': '\u{FFFD}' });
    // A lone surrogate in a signed value is refused before step 1, whatever the signature covers.
    const text = JSON.stringify(build(ED)).replace('"reason":"', '"reason":"\\ud800');
    expect(verifySepBundleText(text)).toMatchObject({ verdict: 'FAILED', reason: 'malformed' });
  });
});

describe('degenerate ML-DSA-65 keys (rule section 5)', () => {
  // The composite key's hex: 8 length characters, then the ML-DSA-65 key (64 of rho, 3840 of t1),
  // then 8 length characters and the Ed25519 key.
  const withT1 = (t1: string) => HY.publicKeyHex.slice(0, 72) + t1 + HY.publicKeyHex.slice(3912);
  it('a key whose t1 is all zero is not well-formed; one non-zero t1 byte is', () => {
    expect(validPublicKeyForProfile(ALG_HYBRID, HY.publicKeyHex)).toBe(true);
    expect(validPublicKeyForProfile(ALG_HYBRID, withT1('0'.repeat(3840)))).toBe(false);
    expect(validPublicKeyForProfile(ALG_HYBRID, withT1('0'.repeat(3838) + '01'))).toBe(true);
  });

  it('the signature check refuses that key too; the composite primitive alone accepts the forgery', () => {
    // FIPS 204 Algorithm 8 with z = 0 and h = 0, built as fixtures/negative/generate.mjs builds it.
    const shake = (d: Uint8Array, n: number) => createHash('shake256', { outputLength: n }).update(d).digest();
    const msg = '{"decision":"PERMITTED"}';
    const ml = Buffer.concat([Buffer.alloc(32, 0x0b), Buffer.alloc(1920)]);
    const mu = shake(Buffer.concat([shake(ml, 64), Buffer.from([0, 0]), Buffer.from(msg, 'utf8')]), 64);
    const z = Buffer.concat(Array.from({ length: 640 }, () => Buffer.from([0x00, 0x00, 0x08, 0x00, 0x80])));
    const forged = Buffer.concat([shake(Buffer.concat([mu, Buffer.alloc(768)]), 48), z, Buffer.alloc(61)]);
    const ed = signerFromSeed(new Uint8Array(32).fill(0x0d));
    const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
    const pub = hex(encodeComposite(ml, Buffer.from(ed.publicKeyHex, 'hex')));
    const sig = hex(encodeComposite(forged, Buffer.from(ed.sign(msg), 'hex')));
    // Control: the primitive, which does not look at the key's form, accepts it.
    expect(verifyHybrid(pub, msg, sig)).toBe(true);
    expect(verifyForProfile(ALG_HYBRID, pub, msg, sig)).toBe(false);
    // Control: a real key and its signature pass the same check.
    expect(verifyForProfile(ALG_HYBRID, HY.publicKeyHex, msg, HY.sign(msg))).toBe(true);
  });
});
