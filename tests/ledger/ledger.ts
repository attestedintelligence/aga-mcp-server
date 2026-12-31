/** A ledger in a temporary folder, and a second opinion on it that shares no code with the one under test. */
import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach } from 'vitest';
import type { Damage, Entry, SharedRecord } from '../../src/ledger/record.js';
import { canonicalize } from '../../src/sep/canonical.js';
import { buildCheckpoint, type SignedCheckpoint } from '../../src/sep/checkpoint.js';
import { generateSigner, signerFromSeed, type SepSigner } from '../../src/sep/crypto.js';
import { merkleProofs } from '../../src/sep/merkle.js';
import { leafHash, type SepReceipt } from '../../src/sep/receipt.js';
import { verifySepBundle } from '../../src/sep/verify.js';

// The real one, also in a file that puts disk.ts in the place of node:fs.
const fs = process.getBuiltinModule('node:fs');

const made: string[] = [];
afterEach(() => { for (const folder of made.splice(0)) fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); });

export const entry = (more: Partial<Entry> = {}): Entry => ({
  receipt_id: `rcpt-${randomUUID()}`, request_id: null, method: 'tools/call', tool_name: 'read_file', decision: 'PERMITTED',
  reason: 'allowed', policy_reference: '74ac281c870b8a6d61c8618f12e1fc923266a0a9261411c2cde8e0715303ac91', arguments_hash: '', ...more,
});

export class TestLedger {
  readonly folder: string;
  readonly seed: Uint8Array;
  readonly signer: SepSigner;
  constructor(seed: Uint8Array = generateSigner().seed) {
    // Its own parent, so that a flush of the parent can be told from others.
    const parent = fs.mkdtempSync(path.join(tmpdir(), 'aga-ledger-test-'));
    made.push(parent);
    this.folder = path.join(parent, 'shop');
    this.seed = seed;
    this.signer = signerFromSeed(seed);
    fs.mkdirSync(this.folder);
    fs.writeFileSync(this.file(1), '');
  }
  shared(onDamage: SharedRecord['onDamage'] = 'stop', limitMs = 10_000): SharedRecord {
    return { folder: this.folder, signer: this.signer, onDamage, limitMs };
  }
  file(n: number, kind = 'jsonl'): string { return path.join(this.folder, `${String(n).padStart(6, '0')}.${kind}`); }
  names(): string[] { return fs.readdirSync(this.folder).sort(); }
  has(n: number, kind = 'jsonl'): boolean { return fs.existsSync(this.file(n, kind)); }
  read(n: number, kind = 'jsonl'): string { return fs.readFileSync(this.file(n, kind), 'utf8'); }
  write(n: number, text: string | Buffer, kind = 'jsonl'): void { fs.writeFileSync(this.file(n, kind), text); }
  remove(n: number, kind = 'jsonl'): void { fs.rmSync(this.file(n, kind)); }
  lines(n: number): string[] { return this.read(n).split('\n').slice(0, -1); }
  receipts(n: number): SepReceipt[] { return this.lines(n).map((line) => JSON.parse(line) as SepReceipt); }
  seal(n: number): SignedCheckpoint { return JSON.parse(this.read(n, 'seal.json')) as SignedCheckpoint; }
  /** The mark without its time, which has to be one. */
  damage(n: number): Damage {
    const { fault, line, time } = JSON.parse(this.read(n, 'damaged')) as { fault: Damage['fault']; line: number | null; time: string };
    if (new Date(time).toISOString() !== time) throw new Error(`the mark has no time: ${time}`);
    return line === null ? { fault } : { fault, line };
  }
  /** Every file and its bytes, to see that nothing has changed. */
  snapshot(): Record<string, string> {
    return Object.fromEntries(this.names().map((name) => [name, fs.readFileSync(path.join(this.folder, name), 'latin1')]));
  }
  /** Record `n` as an exported bundle, judged by the library's verifier with the key pinned. */
  verdict(n: number): string {
    const receipts = this.receipts(n);
    const generated_at = new Date().toISOString();
    const gateway_id = `aga-ledger/1/${n}`;
    const merkle_proofs = merkleProofs(receipts.map(leafHash));
    return verifySepBundle({
      schema_version: '2.0', bundle_id: `bundle-${randomUUID()}`, algorithm: this.signer.algorithm, generated_at, gateway_id,
      public_key: this.signer.publicKeyHex, policy_reference: receipts[receipts.length - 1].policy_reference, receipts,
      merkle_root: merkle_proofs[0].merkle_root, merkle_proofs,
      checkpoint: buildCheckpoint(receipts, gateway_id, generated_at, this.signer), offline_capable: true,
    }, this.signer.publicKeyHex).verdict;
  }
}

/** The line of a receipt with some members changed and a new signature, which only a holder of the key can make. */
export function resigned(receipt: SepReceipt, changes: Partial<SepReceipt>, signer: SepSigner): string {
  const { signature: _, ...body } = { ...receipt, ...changes, public_key: signer.publicKeyHex };
  return canonicalize({ ...body, signature: signer.sign(canonicalize(body)) });
}

const sha256 = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex');
/** Enough of RFC 8785 for a flat object of texts, nulls and small whole numbers. */
const sorted = (one: Record<string, unknown>): string => JSON.stringify(Object.fromEntries(Object.entries(one).sort(([a], [b]) => (a < b ? -1 : 1))));
const MEMBERS = 'algorithm,arguments_hash,decision,gateway_id,method,policy_reference,previous_receipt_hash,public_key,reason,receipt_id,receipt_version,request_id,signature,timestamp,tool_name';

function rootOf(leaves: string[]): string {
  if (leaves.length === 1) return leaves[0];
  const above: string[] = [];
  for (let i = 0; i < leaves.length; i += 2) {
    above.push(i + 1 === leaves.length ? leaves[i] : sha256(Buffer.from(leaves[i] + leaves[i + 1], 'hex')));
  }
  return rootOf(above);
}

/** What a full check has to say about a record with a sound seal, found the long way: every line and every signature. */
export function slowCheck(ledger: TestLedger, n: number): Damage | null {
  const publicKey = ledger.signer.publicKeyHex;
  const key = createPublicKey({ key: Buffer.from(`302a300506032b6570032100${publicKey}`, 'hex'), format: 'der', type: 'spki' });
  const lines = ledger.lines(n);
  const ids = new Set<unknown>();
  let hash = '', time = '';
  for (const [i, line] of lines.entries()) {
    const is = (fault: Damage['fault']): Damage => ({ fault, line: i + 1 });
    let receipt: Record<string, unknown>;
    try { receipt = JSON.parse(line) as Record<string, unknown>; } catch { return is('not_canonical'); }
    if (sorted(receipt) !== line) return is('not_canonical');
    if (Object.keys(receipt).join() !== MEMBERS || !['PERMITTED', 'DENIED'].includes(String(receipt.decision))) return is('members');
    if (receipt.gateway_id !== `aga-ledger/1/${n}`) return is('gateway_id');
    const { signature, ...body } = receipt;
    const holds = verify(null, Buffer.from(sorted(body)), key, Buffer.from(String(signature), 'hex'));
    if (receipt.public_key !== publicKey || !holds) return is('signature');
    if (receipt.previous_receipt_hash !== hash) return is('link');
    const stamp = String(receipt.timestamp);
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(stamp) || Number.isNaN(Date.parse(stamp)) || stamp < time) return is('time');
    if (ids.has(receipt.receipt_id)) return is('repeated_id');
    ids.add(receipt.receipt_id);
    hash = sha256(line);
    time = stamp;
  }
  const seal = ledger.seal(n);
  if (seal.leaf_count > lines.length) return { fault: 'missing_lines', line: lines.length + 1 };
  const leaves = lines.slice(0, seal.leaf_count).map(sha256);
  return seal.head_leaf_hash === leaves.at(-1) && seal.merkle_root === rootOf(leaves) ? null : { fault: 'seal' };
}
