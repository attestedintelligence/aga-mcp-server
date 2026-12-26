/** Another process: it records one line, runs a whole check and prints what the check says. */
import { randomUUID } from 'node:crypto';
import { checkLedger, recorded, type SharedRecord } from '../../src/ledger/record.js';
import { signerFromSeed } from '../../src/sep/crypto.js';

const [folder, seed] = process.argv.slice(2);
const shared: SharedRecord = { folder, signer: signerFromSeed(Buffer.from(seed, 'hex')), onDamage: 'stop', limitMs: 2_000 };
await recorded(shared, {
  receipt_id: `rcpt-${randomUUID()}`, request_id: null, method: 'tools/call', tool_name: 'read_file', decision: 'PERMITTED',
  reason: 'allowed', policy_reference: '', arguments_hash: '',
}, () => undefined);
process.stdout.write(JSON.stringify(await checkLedger(shared)));
