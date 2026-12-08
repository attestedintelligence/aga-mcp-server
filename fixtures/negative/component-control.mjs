/**
 * Positive control for the S2 component vectors (VERIFICATION_RULE.md section 2: a signature is valid
 * only if both components verify). The gate runs those vectors in every verifier; this shows that they
 * would turn red a verifier that checked only one component. Two copies of the JavaScript reference
 * are made: one that does not check the ML-DSA-65 component, one that does not check the Ed25519
 * component. On each vector, the reference itself must return FAILED (exit 1), the copy that skips the
 * wrong component must return VERIFIED (exit 0), and the other copy FAILED (exit 1); both copies must
 * still verify the valid S2 bundle.
 *
 *   node fixtures/negative/component-control.mjs --vectors <dir>
 *
 * The reference verifies S2 through node:crypto, which has ML-DSA from Node.js 24.6.0. On an older
 * Node.js this says so and exits 0; on 24.6.0 or later a probe that finds no ML-DSA exits 1.
 */
import { spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REFERENCE = resolve(HERE, '..', '..', 'aga-receipt-spec', 'verify', 'verify-sep.mjs');
const vi = process.argv.indexOf('--vectors');
const VECTORS = vi === -1 ? undefined : process.argv[vi + 1];
if (!VECTORS || process.argv.length !== 4) { console.error('usage: component-control.mjs --vectors <dir>'); process.exit(2); }

const MLDSA65_SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const hasMlDsa = (() => {
  try {
    return createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, Buffer.alloc(1952, 1)]), format: 'der', type: 'spki' })
      .asymmetricKeyType === 'ml-dsa-65';
  } catch { return false; }
})();
const [major, minor] = process.versions.node.split('.').map((n) => parseInt(n, 10));
if (!hasMlDsa) {
  if (major > 24 || (major === 24 && minor >= 6)) { console.error(`component control: the ML-DSA probe found nothing on Node.js ${process.version}`); process.exit(1); }
  console.log(`component control: Node.js ${process.version} has no ML-DSA in node:crypto; not run here`);
  process.exit(0);
}

const source = readFileSync(REFERENCE, 'utf8');
const mutate = (from, to) => {
  const at = source.indexOf(from);
  if (at === -1 || source.indexOf(from, at + 1) !== -1) {
    console.error(`component control: verify-sep.mjs no longer holds exactly one: ${from}`); process.exit(1);
  }
  return source.slice(0, at) + to + source.slice(at + from.length);
};
const work = mkdtempSync(join(tmpdir(), 'aga-component-control-'));
const copy = (name, text) => {
  // The file keeps the name verify-sep.mjs, which its command-line entry point looks for.
  mkdirSync(join(work, name));
  const file = join(work, name, 'verify-sep.mjs');
  writeFileSync(file, text, 'utf8');
  return file;
};
const SKIPS_MLDSA = copy('skips-mldsa', mutate(
  'if (!cryptoVerify(null, u8(msg), mlDsaKey, sig[0])) return false;',
  '/* control copy: the ML-DSA-65 component is not checked */'));
const SKIPS_ED = copy('skips-ed25519', mutate(
  "return sigOk(key[1].toString('hex'), msg, sig[1].toString('hex'));",
  'return true; /* control copy: the Ed25519 component is not checked */'));

const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8'));
const exit = (verifier, id) => {
  const r = spawnSync(process.execPath, [verifier, join(VECTORS, `${id}.json`), '--pubkey', pins[id]], { encoding: 'utf8', timeout: 120000 });
  return r.status ?? `signal ${r.signal}`;
};

let bad = 0;
const check = (what, got, want) => {
  const ok = got === want;
  if (!ok) bad++;
  console.log(`${ok ? 'holds' : 'DOES NOT HOLD'}: ${what}: exit ${got} (must be ${want})`);
};
for (const copyFile of [SKIPS_MLDSA, SKIPS_ED]) {
  check(`${copyFile === SKIPS_MLDSA ? 'the copy skipping ML-DSA-65' : 'the copy skipping Ed25519'} on s2-valid-pinned`, exit(copyFile, 's2-valid-pinned'), 0);
}
for (const [id, blind] of [
  ['s2-receipt-mldsa-flipped', SKIPS_MLDSA], ['s2-checkpoint-mldsa-flipped', SKIPS_MLDSA],
  ['s2-receipt-ed25519-flipped', SKIPS_ED], ['s2-checkpoint-ed25519-flipped', SKIPS_ED],
]) {
  const other = blind === SKIPS_MLDSA ? SKIPS_ED : SKIPS_MLDSA;
  check(`${id}: the reference`, exit(REFERENCE, id), 1);
  check(`${id}: the copy that skips the wrong component`, exit(blind, id), 0);
  check(`${id}: the copy that skips the other component`, exit(other, id), 1);
}
if (bad > 0) { console.error(`component control: ${bad} check(s) do not hold`); process.exit(1); }
console.log('component control: each S2 component vector fails the reference and passes a verifier that skips its component');
