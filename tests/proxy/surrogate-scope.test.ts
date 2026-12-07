/**
 * Where the unpaired-surrogate rule applies. The bundle verifier's reader (src/sep/strict-json.ts)
 * refuses an unpaired surrogate escape (VERIFICATION_RULE.md section 4), so one bundle text cannot
 * read two ways. The proxy's reader (src/proxy/strict-json.ts) keeps 3.6.7's behavior and accepts one:
 * an upstream reply that cuts a string inside an emoji holds one, and must be relayed, not fail every
 * call pending on the upstream. Tests run in both directions: each fails if the other reader is used.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as net from 'node:net';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { GovernanceProxy } from '../../src/proxy/server.js';
import { parseUnambiguousJson as proxyParse } from '../../src/proxy/strict-json.js';
import { parseUnambiguousJson as verifierParse } from '../../src/sep/strict-json.js';
import { verifySepBundle, verifySepBundleText } from '../../src/sep/index.js';

/** A reply as a Node.js upstream writes it after cutting 'ab😀' to three code units. */
const CUT = JSON.stringify('ab\u{1F600}'.slice(0, 3));
const REPLY = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":${CUT}}]}}`;

describe('the two readers', () => {
  it('the reply really holds an unpaired surrogate escape (control)', () => {
    expect(CUT).toBe('"ab\\ud83d"');
  });
  it('the verifier reader refuses it', () => {
    expect(() => verifierParse(REPLY)).toThrow();
  });
  it('the proxy reader accepts it, as 3.6.7 did', () => {
    const r = proxyParse(REPLY) as { result: { content: { text: string }[] } };
    expect(r.result.content[0]!.text).toBe('ab\ud83d');
  });
  it('both refuse a repeated member name and accept a surrogate pair', () => {
    for (const parse of [proxyParse, verifierParse]) {
      expect(() => parse('{"a":1,"a":2}')).toThrow();
      expect(parse('"\\ud83d\\ude00"')).toBe('\u{1F600}');
    }
  });
});

/** Send raw lines on ONE connection; collect `replies` replies. */
function exchange(port: number, lines: string[], replies: number): Promise<Record<string, unknown>[]> {
  return new Promise((resolve, reject) => {
    const got: Record<string, unknown>[] = [];
    let buffer = '';
    const socket = net.createConnection({ port }, () => { for (const l of lines) socket.write(l + '\n'); });
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let nl: number;
      while ((nl = buffer.indexOf('\n')) >= 0) {
        const t = buffer.slice(0, nl).trim(); buffer = buffer.slice(nl + 1);
        if (t) got.push(JSON.parse(t) as Record<string, unknown>);
      }
      if (got.length >= replies) { clearTimeout(timer); socket.destroy(); resolve(got); }
    });
    socket.on('error', () => { /* reported through the timer */ });
    const timer = setTimeout(() => { socket.destroy(); reject(new Error(`timeout: ${got.length} of ${replies} replies`)); }, 8000);
  });
}

const call = (id: number, args: string = '{}') => `{"jsonrpc":"2.0","id":${id},"method":"tools/call","params":{"name":"web_search","arguments":${args}}}`;
const textOf = (r: Record<string, unknown>) => ((r.result as { content: { text: string }[] }).content[0]!.text);
const freePort = () => 20500 + Math.floor(Math.random() * 400);

describe('a stdio upstream whose replies hold an unpaired surrogate', () => {
  // The upstream answers every request with the cut string; JSON.stringify writes the lone escape.
  const child = [
    "const rl = require('node:readline').createInterface({ input: process.stdin });",
    "rl.on('line', (l) => { const m = JSON.parse(l); if (m.id === undefined) return;",
    "  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ab\\u{1F600}'.slice(0, 3) }] } }) + '\\n'); });",
  ].join('\n');
  let proxy: GovernanceProxy; let port = 0;
  beforeAll(async () => {
    port = freePort();
    proxy = new GovernanceProxy({ port, upstream: { command: process.execPath, args: ['-e', child] }, ephemeral: true });
    await proxy.start();
  });
  afterAll(async () => { await proxy.stop(); });

  it('relays each reply as written, and the upstream survives for the next call', async () => {
    const replies = await exchange(port, [call(1)], 1);
    expect(textOf(replies[0]!)).toBe('ab\ud83d');
    const again = await exchange(port, [call(2)], 1);
    expect(again[0]!.id).toBe(2);
    expect(textOf(again[0]!)).toBe('ab\ud83d');
  });

  it('records each call as PERMITTED, and the bundle verifies', () => {
    expect(proxy.getReceipts().filter((x) => x.decision === 'PERMITTED').length).toBeGreaterThanOrEqual(2);
    expect(verifySepBundle(proxy.exportBundle(), proxy.getPublicKey()).verdict).toBe('VERIFIED');
  });
});

describe('an HTTP upstream whose reply holds an unpaired surrogate', () => {
  let proxy: GovernanceProxy; let port = 0; let upstream: http.Server;
  beforeAll(async () => {
    upstream = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const id = (JSON.parse(body) as { id: unknown }).id;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'ab\u{1F600}'.slice(0, 3) }] } }));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    port = freePort();
    proxy = new GovernanceProxy({ port, upstreamUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}/`, ephemeral: true });
    await proxy.start();
  });
  afterAll(async () => { await proxy.stop(); await new Promise<void>((r) => upstream.close(() => r())); });

  it('relays the reply as written', async () => {
    const replies = await exchange(port, [call(11)], 1);
    expect(replies[0]!.error).toBeUndefined();
    expect(textOf(replies[0]!)).toBe('ab\ud83d');
  });

  it('a tool call whose arguments hold one is DENIED with a receipt (uncanonicalizable arguments)', async () => {
    const before = proxy.getReceipts().length;
    const replies = await exchange(port, [call(12, '{"q":"x\\ud800"}')], 1);
    const error = replies[0]!.error as { code: number; data: { decision: string } };
    expect(error.code).toBe(-32600);
    expect(error.data.decision).toBe('DENIED');
    const added = proxy.getReceipts().slice(before);
    expect(added.some((x) => x.decision === 'DENIED' && x.tool_name === 'web_search' && x.request_id === '12')).toBe(true);
  });

  it('the bundle verifies, and the verifier reader refuses the same bundle with one lone escape added', () => {
    const bundle = proxy.exportBundle();
    expect(verifySepBundle(bundle, proxy.getPublicKey()).verdict).toBe('VERIFIED');
    const text = JSON.stringify(bundle);
    expect(verifySepBundleText(text).verdict).toBe('VERIFIED');
    const tampered = text.replace('"reason":"', '"reason":"\\ud800');
    expect(tampered).not.toBe(text);
    expect(verifySepBundleText(tampered)).toMatchObject({ verdict: 'FAILED', reason: 'malformed' });
  });
});

describe('a policy holding an unpaired surrogate', () => {
  it('is read by the proxy reader and then refused at start by the policy reference, as in 3.6.7', async () => {
    const text = '{"mode":"allowlist","constraints":{"x\\ud800":{"name":"x\\ud800","allowed":true}}}';
    expect(() => verifierParse(text)).toThrow();
    const policy = proxyParse(text) as never;
    const proxy = new GovernanceProxy({ port: freePort(), policy, ephemeral: true });
    await expect(proxy.start()).rejects.toThrow(/lone surrogate/);
    await proxy.stop().catch(() => {});
  });
});
