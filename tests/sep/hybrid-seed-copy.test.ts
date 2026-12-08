/**
 * hybridSignerFromSeeds copies the Ed25519 seed (the Ed25519 secret key). A caller that zeroes or
 * reuses its buffer afterwards must not change the key the signer signs with.
 */
import { describe, it, expect } from 'vitest';
import { hybridSignerFromSeeds, verifyHybrid } from '../../src/sep/hybrid.js';

describe('hybridSignerFromSeeds: the Ed25519 seed is copied', () => {
  it('a signature made after the caller zeroes its seed still verifies under the published key', () => {
    const mldsaSeed = new Uint8Array(32).fill(21);
    const edSeed = new Uint8Array(32).fill(22);
    const signer = hybridSignerFromSeeds(mldsaSeed, edSeed);
    const before = signer.sign('m');
    // Control: the signature verifies under the signer's own key.
    expect(verifyHybrid(signer.publicKeyHex, 'm', before)).toBe(true);
    edSeed.fill(0);
    const after = signer.sign('m');
    expect(verifyHybrid(signer.publicKeyHex, 'm', after)).toBe(true);
    // Signing is deterministic: the same key gives the same signature.
    expect(after).toBe(before);
  });
});
