/**
 * What a client gets from `aga-mcp-server` on the wire, whatever library serves it: JSON-RPC lines
 * written and read by hand, once for each protocol version that a client may ask for.
 */
import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { verifyEvidenceBundle } from '../../independent-verifier/verify.js';

const SERVER = fileURLToPath(new URL('../../src/index.ts', import.meta.url));

/** Every tool and its arguments; "?" marks an argument that may be left out. */
const TOOLS: Record<string, string[]> = {
  get_server_info: [],
  get_portal_state: [],
  init_chain: ['specification_hash?'],
  attest_subject: ['subject_content', 'subject_metadata', 'evidence_items?', 'behavioral_baseline?'],
  measure_integrity: ['subject_content', 'subject_metadata'],
  revoke_artifact: ['sealed_hash', 'reason'],
  verify_chain: [],
  generate_evidence_bundle: [],
  verify_bundle_offline: ['bundle', 'pinned_public_key?'],
  request_claim: ['claim_id', 'requester_id?', 'mode?'],
  list_claims: [],
  delegate_to_subagent: ['enforcement_triggers', 'measurement_types', 'requested_ttl_seconds', 'delegation_purpose'],
  measure_behavior: ['enforce?'],
  get_receipts: ['artifact_hash?'],
  get_chain_events: ['start_seq?', 'end_seq?'],
};

interface Answer { id: number; result?: any; error?: { code: number; message: string } }
interface Tool { name: string; inputSchema: { properties?: Record<string, unknown>; required?: string[] } }

function start() {
  const child = spawn(process.execPath, ['--import', 'tsx', SERVER], { stdio: ['pipe', 'pipe', 'ignore'] });
  const waiting = new Map<number, (answer: Answer) => void>();
  const unasked: string[] = [];
  createInterface({ input: child.stdout }).on('line', (line) => {
    const answer = JSON.parse(line) as Answer;
    const resolve = waiting.get(answer.id);
    if (resolve) resolve(answer);
    else unasked.push(line);
    waiting.delete(answer.id); // a second answer to one request counts as unasked
  });
  const write = (message: object) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  let id = 0;
  const ask = (method: string, params: object = {}) => new Promise<Answer>((resolve) => {
    id += 1;
    waiting.set(id, resolve);
    write({ id, method, params });
  });
  const hello = (protocolVersion: string) => ask('initialize', { protocolVersion, capabilities: {}, clientInfo: { name: 'wire', version: '1' } });
  const ended = new Promise<number | null>((resolve) => child.on('close', resolve));
  return { child, ask, hello, write, unasked, ended };
}

describe('aga-mcp-server on the wire', () => {
  it.each(['2024-10-07', '2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'])('protocol %s: its tools, a signed record, a refusal and the end', async (version) => {
    const { child, ask, hello, write, unasked, ended } = start();
    try {
      const { result } = await hello(version);
      expect(result).toMatchObject({ protocolVersion: version, serverInfo: { name: 'aga-mcp-server' } });
      expect(result.capabilities.tools).toBeDefined();
      write({ method: 'notifications/initialized' });

      const tools: Tool[] = (await ask('tools/list')).result.tools;
      expect(Object.fromEntries(tools.map(({ name, inputSchema: { properties = {}, required = [] } }) =>
        [name, Object.keys(properties).map((key) => (required.includes(key) ? key : `${key}?`))]))).toEqual(TOOLS);

      const call = async (name: string, args: object = {}) => JSON.parse((await ask('tools/call', { name, arguments: args })).result.content[0].text);
      const subject = { subject_content: 'content', subject_metadata: {} };
      expect((await call('attest_subject', subject)).success).toBe(true);
      await call('measure_integrity', subject);

      // Neither an unknown tool nor a wrong or missing argument reaches a handler, so none leaves a receipt.
      expect((await ask('tools/call', { name: 'no_such_tool', arguments: {} })).error?.code).toBe(-32602);
      for (const args of [{ subject_content: 1, subject_metadata: {} }, { subject_content: 'content' }]) {
        expect((await ask('tools/call', { name: 'measure_integrity', arguments: args })).result?.isError, JSON.stringify(args)).toBe(true);
      }
      const { gateway_public_key, sep_receipt_count } = await call('get_server_info');
      expect(sep_receipt_count).toBe(1);
      const bundle = await call('generate_evidence_bundle');
      expect(verifyEvidenceBundle(JSON.stringify(bundle), gateway_public_key)).toMatchObject({ verdict: 'VERIFIED', issuerVerified: true });

      child.stdin.write('not JSON\n');
      expect((await ask('ping')).result).toEqual({});

      child.stdin.end();
      expect(await ended).toBe(0);
      expect(unasked).toEqual([]);
    } finally {
      child.kill();
    }
  }, 30_000);

  it('answers every request of a client that writes them all and ends its input at once', async () => {
    const { child, ask, hello, write, unasked, ended } = start();
    try {
      const answers: Promise<Answer>[] = [hello('2025-11-25')];
      write({ method: 'notifications/initialized' });
      const subject = { subject_content: 'content', subject_metadata: {} };
      for (const name of ['attest_subject', 'measure_integrity', 'generate_evidence_bundle']) {
        answers.push(ask('tools/call', { name, arguments: name === 'generate_evidence_bundle' ? {} : subject }));
      }
      child.stdin.end();
      const got = await Promise.race([Promise.all(answers), ended.then((code) => `ended with ${code} before every answer`)]);
      expect(got).toHaveLength(4);
      // Only that each is answered: calls sent together run side by side, and a measurement that
      // comes before its attestation is denied.
      for (const answer of got as Answer[]) expect(answer.result, JSON.stringify(answer)).toBeDefined();
      expect(await ended).toBe(0);
      expect(unasked).toEqual([]);
    } finally {
      child.kill();
    }
  }, 30_000);

  it('answers a version it does not know with the newest one it speaks', async () => {
    const { child, hello } = start();
    try {
      expect((await hello('2099-01-01')).result.protocolVersion).toBe('2025-11-25');
    } finally {
      child.kill();
    }
  }, 30_000);
});
