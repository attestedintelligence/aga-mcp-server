/**
 * Known-answer tests (T1-C) for the JavaScript verifiers' libraries: ML-DSA-65 and Ed25519 in
 * node:crypto (the JS reference and aga-verify verify with it; the runtime verifies Ed25519 with
 * it) and ML-DSA-65 in @noble/post-quantum (the runtime signs and verifies with it). The Go side is
 * fixtures/kat/go. These test the libraries on third-party vectors; the composite
 * ML-DSA-65+Ed25519 framing has no third-party vectors, and nothing here tests it.
 *
 *   node fixtures/kat/kat.mjs --dir <dir fetch.mjs filled> [--plant flip]
 *
 * Groups, all ML-DSA-65 with the external interface and pure (no pre-hash) unless named:
 *   sigVer: every case, valid ones must verify and invalid ones must be refused (rejections are
 *     asserted), in both libraries. node:crypto runs a case with a context only if a probe shows
 *     it honours the context option; otherwise those cases are skipped and counted.
 *   keyGen and deterministic sigGen: only in @noble/post-quantum, whose API takes a seed and a
 *     fixed randomiser (extraEntropy false or given). node:crypto takes neither. The valid cases
 *     must match byte for byte; an invalid sign input is observed (refused or signed), not asserted.
 *   Ed25519 sigVer: node:crypto; "acceptable" cases are observed, valid and invalid asserted.
 *
 * Every vector file is checked against SOURCES.json's SHA-256 before it is read. Each group prints
 * its executed (asserted), observed and skipped counts, and must meet FLOORS.json; a group with no
 * floor fails too. --plant flip adds, to each sigVer group over Wycheproof, one case whose answer is
 * known to be wrong (a valid signature with one bit flipped, expected to verify): the run must then
 * fail, naming that case and no other. Exit 0 all held; 1 a mismatch or a floor not met; 2 usage
 * or an unreadable vector.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
let dir = null;
let plant = null;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--dir' && dir === null && argv[i + 1] && !argv[i + 1].startsWith('--')) dir = resolve(argv[++i]);
  else if (argv[i] === '--plant' && plant === null && argv[i + 1] === 'flip') plant = argv[++i];
  else { console.error(`unknown or repeated argument: ${argv[i]}`); process.exit(2); }
}
if (!dir) { console.error('usage: kat.mjs --dir <dir> [--plant flip]'); process.exit(2); }

const { files } = JSON.parse(readFileSync(join(HERE, 'SOURCES.json'), 'utf8'));
const { floors } = JSON.parse(readFileSync(join(HERE, 'FLOORS.json'), 'utf8'));
function load(id) {
  const f = files.find((x) => x.id === id);
  const b = readFileSync(join(dir, f.name));
  const got = createHash('sha256').update(b).digest('hex');
  if (b.length !== f.bytes || got !== f.sha256) { console.error(`${id}: sha256 ${got} is not the recorded ${f.sha256}`); process.exit(2); }
  return JSON.parse(b.toString('utf8'));
}
const hex = (s) => {
  if (typeof s !== 'string' || !/^([0-9a-fA-F]{2})*$/.test(s)) { console.error(`not hex: ${String(s).slice(0, 40)}`); process.exit(2); }
  return Buffer.from(s, 'hex');
};
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

// Results, per implementation and group.
const T = new Map();
const tally = (impl, group) => {
  const k = `${impl} ${group}`;
  if (!T.has(k)) T.set(k, { impl, group, executed: 0, observed: new Map(), skipped: new Map(), mismatches: [] });
  return T.get(k);
};
const check = (impl, group, id, ok) => { const t = tally(impl, group); t.executed++; if (!ok) t.mismatches.push(id); };
const observe = (impl, group, what) => { const t = tally(impl, group); t.observed.set(what, (t.observed.get(what) ?? 0) + 1); };
const skip = (impl, group, reason) => { const t = tally(impl, group); t.skipped.set(reason, (t.skipped.get(reason) ?? 0) + 1); };
const refused = (f) => { try { f(); return false; } catch { return true; } };

// node:crypto: ML-DSA-65 from Node.js 24.6.0, and whether it honours a context.
const MLDSA65_SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
let nodeMlDsa = false;
try { createPublicKey({ key: Buffer.concat([MLDSA65_SPKI, Buffer.alloc(1952, 1)]), format: 'der', type: 'spki' }); nodeMlDsa = true; } catch { /* none */ }
let nodeContext = false;
if (nodeMlDsa) {
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
    const m = Buffer.from('context probe');
    const s = cryptoSign(null, m, { key: privateKey, context: Buffer.from('a') });
    nodeContext = cryptoVerify(null, m, { key: publicKey, context: Buffer.from('a') }, s)
      && !cryptoVerify(null, m, { key: publicKey, context: Buffer.from('b') }, s) && !cryptoVerify(null, m, publicKey, s);
  } catch { nodeContext = false; }
}
let nodeTrailing = 'not measured';
if (nodeMlDsa) {
  const der = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'der', type: 'spki' });
  try { nodeTrailing = createPublicKey({ key: Buffer.concat([der, Buffer.from([0])]), format: 'der', type: 'spki' }).export({ format: 'der', type: 'spki' }).equals(der) ? 'imported, the extra byte dropped' : 'imported as a different key'; } catch { nodeTrailing = 'refused'; }
}
console.log(`Node.js ${process.version}: ML-DSA in node:crypto ${nodeMlDsa ? 'yes' : 'no'}; context option honoured ${nodeContext ? 'yes' : 'no'}; an ML-DSA-65 SPKI with one trailing byte: ${nodeTrailing}`);

const SIGVER = {
  'node-crypto': (pk, msg, ctx, sig) => {
    if (!nodeMlDsa) return 'skip:no ML-DSA in this node:crypto';
    if (ctx.length > 0 && !nodeContext) return 'skip:node:crypto does not honour a context here';
    // The verifiers that use node:crypto hand it exactly 1952 bytes (splitComposite in
    // aga-receipt-spec/verify/verify-sep.mjs and independent-verifier/verify.ts), so this adapter does
    // too. node:crypto itself imports a DER key with bytes after the structure and drops them; that is
    // printed on every run, in the Node.js line above ("an ML-DSA-65 SPKI with one trailing byte").
    if (pk.length !== 1952) return false;
    let key;
    try { key = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI, pk]), format: 'der', type: 'spki' }); } catch { return false; }
    try { return cryptoVerify(null, msg, ctx.length > 0 ? { key, context: ctx } : key, sig); } catch { return false; }
  },
  'noble-post-quantum': (pk, msg, ctx, sig) => {
    try { return ml_dsa65.verify(sig, msg, pk, ctx.length > 0 ? { context: ctx } : undefined); } catch { return false; }
  },
};
const sigVer = (impl, group, id, pk, msg, ctx, sig, expected) => {
  const r = SIGVER[impl](pk, msg, ctx, sig);
  if (typeof r === 'string') skip(impl, group, r.slice(5));
  else check(impl, group, id, r === expected);
};

// ML-DSA-65 sigVer: Wycheproof, every case.
{
  const v = load('wycheproof-mldsa65-verify');
  for (const impl of Object.keys(SIGVER)) {
    let planted = false;
    for (const g of v.testGroups) {
      const pk = hex(g.publicKey);
      for (const t of g.tests) {
        const ctx = hex(t.ctx ?? '');
        sigVer(impl, 'mldsa65.sigVer.wycheproof', `tcId ${t.tcId}`, pk, hex(t.msg), ctx, hex(t.sig), t.result === 'valid');
        if (plant && !planted && t.result === 'valid' && ctx.length === 0) {
          const bad = hex(t.sig); bad[0] ^= 1;
          sigVer(impl, 'mldsa65.sigVer.wycheproof', 'planted', pk, hex(t.msg), ctx, bad, true);
          planted = true;
        }
      }
    }
  }
}
// ML-DSA-65 sigVer: ACVP, the external pure group.
{
  const v = load('acvp-mldsa-sigver');
  for (const g of v.testGroups.filter((x) => x.parameterSet === 'ML-DSA-65' && x.signatureInterface === 'external' && x.preHash === 'pure' && !x.externalMu)) {
    for (const t of g.tests) {
      for (const impl of Object.keys(SIGVER)) {
        sigVer(impl, 'mldsa65.sigVer.acvp', `tgId ${g.tgId} tcId ${t.tcId}`, hex(t.pk), hex(t.message), hex(t.context ?? ''), hex(t.signature), t.testPassed === true);
      }
    }
  }
}
// ML-DSA-65 keyGen: ACVP, @noble/post-quantum.
{
  const v = load('acvp-mldsa-keygen');
  for (const g of v.testGroups.filter((x) => x.parameterSet === 'ML-DSA-65')) {
    for (const t of g.tests) {
      let ok = false;
      try { const k = ml_dsa65.keygen(hex(t.seed)); ok = same(k.publicKey, hex(t.pk)) && same(k.secretKey, hex(t.sk)); } catch { ok = false; }
      check('noble-post-quantum', 'mldsa65.keyGen.acvp', `tgId ${g.tgId} tcId ${t.tcId}`, ok);
    }
  }
}
// ML-DSA-65 deterministic sigGen: ACVP, the external pure deterministic group, @noble/post-quantum.
{
  const v = load('acvp-mldsa-siggen');
  for (const g of v.testGroups.filter((x) => x.parameterSet === 'ML-DSA-65' && x.deterministic === true && x.signatureInterface === 'external' && x.preHash === 'pure' && !x.externalMu)) {
    for (const t of g.tests) {
      let ok = false;
      try { ok = same(ml_dsa65.sign(hex(t.message), hex(t.sk), { extraEntropy: false, context: hex(t.context ?? '') }), hex(t.signature)); } catch { ok = false; }
      check('noble-post-quantum', 'mldsa65.sigGen.acvp', `tgId ${g.tgId} tcId ${t.tcId}`, ok);
    }
  }
}
// ML-DSA-65 keyGen and sigGen: Wycheproof, from a seed and from an expanded key, @noble/post-quantum.
const nobleSign = (sk, t) => {
  if (t.msg === undefined) return ml_dsa65.internal.sign(hex(t.mu), sk, { externalMu: true, extraEntropy: t.rnd === undefined ? false : hex(t.rnd) });
  const opts = { extraEntropy: t.rnd === undefined ? false : hex(t.rnd) };
  if (t.ctx !== undefined) opts.context = hex(t.ctx);
  return ml_dsa65.sign(hex(t.msg), sk, opts);
};
for (const [id, group, seeded] of [['wycheproof-mldsa65-sign-seed', 'mldsa65.sigGen.wycheproof-seed', true], ['wycheproof-mldsa65-sign-noseed', 'mldsa65.sigGen.wycheproof-noseed', false]]) {
  const v = load(id);
  for (const g of v.testGroups) {
    let sk = null;
    if (seeded) {
      const seed = hex(g.privateSeed);
      let k = null;
      try { k = ml_dsa65.keygen(seed); } catch { k = null; }
      if (seed.length === 32) check('noble-post-quantum', 'mldsa65.keyGen.wycheproof-seed', `seed ${g.privateSeed.slice(0, 16)}`, k !== null && same(k.publicKey, hex(g.publicKey)));
      else observe('noble-post-quantum', 'mldsa65.keyGen.wycheproof-seed', `seed of ${seed.length} bytes ${k === null ? 'refused' : 'accepted'}`);
      sk = k && k.secretKey;
    } else sk = hex(g.privateKey);
    for (const t of g.tests) {
      let sig = null;
      try { if (sk) sig = nobleSign(sk, t); } catch { sig = null; }
      if (t.result === 'valid') check('noble-post-quantum', group, `tcId ${t.tcId}`, sig !== null && same(sig, hex(t.sig)));
      else observe('noble-post-quantum', group, `invalid input (${t.flags.join(', ')}) ${sig === null ? 'refused' : 'signed'}`);
    }
  }
}
// Ed25519 sigVer: Wycheproof, node:crypto.
{
  const v = load('wycheproof-ed25519');
  // As the verifiers import it (wellFormedKey in aga-receipt-spec/verify/verify-sep.mjs,
  // independent-verifier/verify.ts): exactly 32 bytes under the Ed25519 SPKI prefix.
  const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
  const edVerify = (pk, msg, sig) => {
    if (pk.length !== 32) return false;
    let key;
    try { key = createPublicKey({ key: Buffer.concat([ED25519_SPKI, pk]), format: 'der', type: 'spki' }); } catch { return false; }
    try { return cryptoVerify(null, msg, key, sig); } catch { return false; }
  };
  let planted = false;
  for (const g of v.testGroups) {
    const pk = hex(g.publicKey.pk);
    for (const t of g.tests) {
      const r = pk.length === 32 && edVerify(pk, hex(t.msg), hex(t.sig));
      if (t.result === 'acceptable') observe('node-crypto', 'ed25519.sigVer.wycheproof', `acceptable (${t.flags.join(', ')}) ${r ? 'accepted' : 'refused'}`);
      else check('node-crypto', 'ed25519.sigVer.wycheproof', `tcId ${t.tcId}`, r === (t.result === 'valid'));
      if (plant && !planted && t.result === 'valid') {
        const bad = hex(t.sig); bad[0] ^= 1;
        check('node-crypto', 'ed25519.sigVer.wycheproof', 'planted', edVerify(pk, hex(t.msg), bad) === true);
        planted = true;
      }
    }
  }
}

// Report and floors.
let failed = false;
const seen = new Set();
for (const t of T.values()) {
  seen.add(`${t.impl} ${t.group}`);
  const floor = floors[t.impl]?.[t.group];
  const skipped = [...t.skipped.values()].reduce((a, b) => a + b, 0);
  const observed = [...t.observed.values()].reduce((a, b) => a + b, 0);
  const below = floor === undefined || t.executed < floor;
  if (below || t.mismatches.length) failed = true;
  console.log(`KAT ${t.impl} ${t.group} executed=${t.executed} observed=${observed} skipped=${skipped} floor=${floor ?? 'none'} mismatches=${t.mismatches.length} ${below ? (floor === undefined ? 'NO FLOOR' : 'BELOW FLOOR') : 'floor met'}`);
  for (const [r, n] of t.skipped) console.log(`  skipped ${n}: ${r}`);
  for (const [r, n] of t.observed) console.log(`  observed ${n}: ${r}`);
  for (const id of t.mismatches) console.log(`MISMATCH ${t.impl} ${t.group} ${id}`);
}
for (const impl of ['node-crypto', 'noble-post-quantum']) {
  for (const group of Object.keys(floors[impl] ?? {})) {
    if (!seen.has(`${impl} ${group}`)) { failed = true; console.log(`KAT ${impl} ${group} executed=0 floor=${floors[impl][group]} BELOW FLOOR (the group did not run)`); }
  }
}
process.exit(failed ? 1 : 0);
