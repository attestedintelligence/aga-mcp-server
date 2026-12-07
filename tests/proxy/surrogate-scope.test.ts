/**
 * Where the unpaired-surrogate rule applies. The bundle verifier's reader (src/sep/strict-json.ts)
 * refuses an unpaired surrogate escape (VERIFICATION_RULE.md section 4), and canonicalize() refuses one
 * in anything signed, so one bundle text cannot read two ways. Elsewhere the proxy and the arguments
 * hash keep 3.6.7's behavior: the proxy's reader (src/proxy/strict-json.ts) accepts one, so an upstream
 * reply that cuts a string inside an emoji is relayed; and the arguments hash writes a member name
 * holding one, a number with no JSON form (JSON.parse reads 1e400 as an infinity), and every other input,
 * as 3.6.7 did: it is 3.6.7's canonicalization.
 * The mutations a sandbox run applies, and what catches each: the proxy reader made the verifier's
 * reader (the proxy-direction tests whose input holds a lone escape, and the import check); the verifier's rule
 * removed (the verifier-direction tests); the arguments hash made canonicalize (the member-name and
 * 1e400 tests, the JavaScript-value test, and the allowlist tests). Tests marked "(control)" check the input or the other branch
 * of the same case; they are not all invariant under every mutation. "A string value holding one is
 * still uncanonicalizable" holds under every mutation: 3.6.7 and 4.0.0 both refuse it. Every test in
 * this file makes its own calls and asserts only on its own receipts; the bundle test verifies every
 * receipt the proxy holds.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as http from 'node:http';
import { createHash } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { GovernanceProxy } from '../../src/proxy/server.js';
import { parseUnambiguousJson as proxyParse } from '../../src/proxy/strict-json.js';
import { parseUnambiguousJson as verifierParse } from '../../src/sep/strict-json.js';
import { canonicalize } from '../../src/sep/canonical.js';
import { argumentsHash, safeArgumentsHash, UNCANONICALIZABLE_ARGS_HASH } from '../../src/sep/receipt.js';
import { verifySepBundle, verifySepBundleText } from '../../src/sep/index.js';

/** A string as a Node.js upstream writes it after cutting 'ab😀' to three code units. */
const CUT_TEXT = 'ab\u{1F600}'.slice(0, 3);
const CUT = JSON.stringify(CUT_TEXT);
const REPLY = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":${CUT}}]}}`;
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

describe('the two readers', () => {
  it('the reply really holds an unpaired surrogate escape (control)', () => {
    expect(CUT).toBe('"ab\\ud83d"');
  });
  it('the verifier reader refuses it', () => {
    expect(() => verifierParse(REPLY)).toThrow();
  });
  it('the proxy reader accepts it, as 3.6.7 did', () => {
    const r = proxyParse(REPLY) as { result: { content: { text: string }[] } };
    expect(r.result.content[0]!.text).toBe(CUT_TEXT);
  });
  it('both refuse a repeated member name and accept a surrogate pair', () => {
    for (const parse of [proxyParse, verifierParse]) {
      expect(() => parse('{"a":1,"a":2}')).toThrow();
      expect(parse('"\\ud83d\\ude00"')).toBe('\u{1F600}');
    }
  });
  it('every proxy call site imports the proxy reader, not the verifier reader', () => {
    for (const f of ['index.ts', 'server.ts', 'stdio-bridge.ts']) {
      const src = fs.readFileSync(new URL(`../../src/proxy/${f}`, import.meta.url), 'utf8');
      expect(src, f).toMatch(/import \{ ?parseUnambiguousJson ?\} from '\.\/strict-json\.js';/);
      expect(src, f).not.toMatch(/sep\/strict-json/);
    }
    const reader = fs.readFileSync(new URL('../../src/proxy/strict-json.ts', import.meta.url), 'utf8');
    expect(reader).not.toMatch(/from '\.\.\/sep\//);
  });
});

describe('the arguments hash', () => {
  const NAME = { ['k' + '\ud800']: 1 };
  // 3.6.7's canonicalize from its src/sep/canonical.ts, with the function renamed and its two constants
  // (MAX_CANON_DEPTH, 100, and LONE_SURROGATE) inlined or renamed; the logic is unchanged.
  const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
  const canon367 = (obj: unknown): string => {
    const rec = (o: unknown, depth: number): string => {
      if (depth > 100) throw new Error('canonicalize: input nesting exceeds 100 levels');
      if (typeof o === 'string' && LONE.test(o)) throw new Error('canonicalize: lone surrogate');
      if (o === null || typeof o !== 'object') return JSON.stringify(o);
      if (Array.isArray(o)) return '[' + o.map((v) => rec(v, depth + 1)).join(',') + ']';
      const m = o as Record<string, unknown>;
      return '{' + Object.keys(m).sort().map((k) => JSON.stringify(k) + ':' + rec(m[k], depth + 1)).join(',') + '}';
    };
    return rec(obj, 0);
  };
  const hash367 = (a: unknown) => { try { return sha256(canon367(a)); } catch { return UNCANONICALIZABLE_ARGS_HASH; } };
  it('canonicalize, which signs, refuses a member name holding one', () => {
    expect(() => canonicalize(NAME)).toThrow(/member name/);
  });
  it('the arguments hash writes it as 3.6.7 did: JSON.stringify of the name', () => {
    expect(argumentsHash(NAME)).toBe(sha256(`{${JSON.stringify('k\ud800')}:1}`));
    expect(safeArgumentsHash(NAME)).toEqual({ hash: argumentsHash(NAME), ok: true });
  });
  it('a string value holding one is still uncanonicalizable, as in 3.6.7', () => {
    expect(safeArgumentsHash({ q: 'x\ud800' })).toEqual({ hash: UNCANONICALIZABLE_ARGS_HASH, ok: false });
  });
  it('every other argument hashes as canonicalize writes it (control)', () => {
    const args = { b: [1, 'é', { a: null }], a: '\u{1F600}' };
    expect(argumentsHash(args)).toBe(sha256(canonicalize(args)));
  });
  it('on parsed JSON, the arguments hash equals 3.6.7\'s, and refuses where 3.6.7 refused', () => {
    const deep = (n: number): string => '{"a":'.repeat(n) + '1' + '}'.repeat(n);
    const texts = [
      '{}', '{"q":"x"}', '{"k\\ud800":1}', '{"a":{"\\udc00":[1,{"\\ud83d":"v"}]}}', '{"q":"x\\ud800"}',
      '{"22":1,"3":2,"__proto__":{"b":true}}', '[1.5e300,-0,"\\u0000",null]', '{"\\ud83d\\ude00":"\\ud83d\\ude00"}',
      deep(100), deep(101), '{"n":1e400,"m":[-1e400,2]}',
    ];
    for (const t of texts) {
      const parsed = proxyParse(t);
      expect(safeArgumentsHash(parsed).hash, t.slice(0, 40)).toBe(hash367(parsed));
    }
    expect(hash367(JSON.parse(deep(101)))).toBe(UNCANONICALIZABLE_ARGS_HASH); // control: the depth limit bites
    expect(hash367(JSON.parse('{"k\\ud800":1}'))).not.toBe(UNCANONICALIZABLE_ARGS_HASH); // control: 3.6.7 hashed it
    expect(hash367(JSON.parse('{"n":1e400}'))).toBe(sha256('{"n":null}')); // control: 3.6.7 wrote Infinity as null
    expect(() => canonicalize(JSON.parse('{"n":1e400}'))).toThrow(/no JSON form/); // control: the signing form refuses it
  });
  it('on values JSON.parse never returns, the arguments hash equals 3.6.7\'s too, and refuses where 3.6.7 refused', () => {
    // What a JavaScript caller of argumentsHash, buildReceipt or SepGateway.record (export ./sep) may pass.
    const hole: unknown[] = [1];
    hole[2] = 2; // index 1 is a hole
    const values: Array<[string, unknown]> = [
      ['an undefined member', { a: 1, b: undefined }], ['undefined in an array', [1, undefined]], ['a hole', hole],
      ['a function member', { f: () => 1 }], ['a symbol member', { s: Symbol('x') }], ['a function in an array', [1, () => 1]],
      ['a bigint', { n: BigInt(1) }], ['NaN', { n: NaN }],
    ];
    for (const [label, v] of values) {
      expect(safeArgumentsHash(v).hash, label).toBe(hash367(v));
      expect(safeArgumentsHash(v).ok, label).toBe(hash367(v) !== UNCANONICALIZABLE_ARGS_HASH);
    }
    expect(hash367({ a: 1, b: undefined })).toBe(sha256('{"a":1,"b":undefined}')); // control: 3.6.7 wrote undefined text
    expect(hash367(hole)).toBe(sha256('[1,,2]')); // control: and nothing for a hole
    expect(hash367({ n: BigInt(1) })).toBe(UNCANONICALIZABLE_ARGS_HASH); // control: 3.6.7 threw on a bigint
    expect(() => canonicalize({ f: () => 1 })).toThrow(/no JSON form/); // control: the signing form refuses it
    expect(canonicalize({ a: 1, b: undefined })).toBe('{"a":1}'); // control: and omits an undefined member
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

const call = (id: number | string, args = '{}') => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"tools/call","params":{"name":"web_search","arguments":${args}}}`;
const textOf = (r: Record<string, unknown>) => ((r.result as { content: { text: string }[] }).content[0]!.text);
const byId = (rs: Record<string, unknown>[], id: unknown) => rs.find((r) => r.id === id)!;
/** Start on a free port (port 0) and return the port the proxy bound. */
async function started(proxy: GovernanceProxy): Promise<number> {
  await proxy.start();
  return proxy.getStatus().port as number;
}

describe('a stdio upstream whose replies hold an unpaired surrogate', () => {
  // The upstream answers every request with the cut string; JSON.stringify writes the lone escape.
  const child = [
    "const rl = require('node:readline').createInterface({ input: process.stdin });",
    "rl.on('line', (l) => { const m = JSON.parse(l); if (m.id === undefined) return;",
    "  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ab\\u{1F600}'.slice(0, 3) }] } }) + '\\n'); });",
  ].join('\n');
  let proxy: GovernanceProxy; let port = 0;
  beforeAll(async () => {
    proxy = new GovernanceProxy({ port: 0, upstream: { command: process.execPath, args: ['-e', child] }, ephemeral: true });
    port = await started(proxy);
  });
  afterAll(async () => { await proxy.stop(); });

  it('relays each reply as written, records each call, the upstream survives, and the bundle verifies', async () => {
    const before = proxy.getReceipts().length;
    const first = await exchange(port, [call(1)], 1);
    expect(textOf(byId(first, 1))).toBe(CUT_TEXT);
    const second = await exchange(port, [call(2)], 1);
    expect(textOf(byId(second, 2))).toBe(CUT_TEXT);
    const added = proxy.getReceipts().slice(before);
    expect(added.map((x) => [x.decision, x.request_id])).toEqual([['PERMITTED', '1'], ['PERMITTED', '2']]);
    expect(verifySepBundle(proxy.exportBundle(), proxy.getPublicKey()).verdict).toBe('VERIFIED');
  });
});

describe('an HTTP upstream, and requests that hold an unpaired surrogate', () => {
  let proxy: GovernanceProxy; let port = 0; let upstream: http.Server; let forwarded: string[] = [];
  beforeAll(async () => {
    upstream = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        forwarded.push(body);
        const id = (JSON.parse(body) as { id: unknown }).id;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: CUT_TEXT }] } }));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    proxy = new GovernanceProxy({ port: 0, upstreamUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}/`, ephemeral: true });
    port = await started(proxy);
  });
  afterAll(async () => { await proxy.stop(); await new Promise<void>((r) => upstream.close(() => r())); });

  it('relays a reply that holds one as written', async () => {
    const replies = await exchange(port, [call(11)], 1);
    expect(byId(replies, 11).error).toBeUndefined();
    expect(textOf(byId(replies, 11))).toBe(CUT_TEXT);
  });

  it('a tool call whose argument VALUE holds one is DENIED with a receipt and not forwarded (uncanonicalizable), as in 3.6.7', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, [call(12, '{"q":"x\\ud800"}')], 1);
    const error = byId(replies, 12).error as { code: number; data: { decision: string } };
    expect(error.code).toBe(-32600);
    expect(error.data.decision).toBe('DENIED');
    const added = proxy.getReceipts().slice(before);
    expect(added.map((x) => [x.decision, x.tool_name, x.request_id, x.arguments_hash])).toEqual([['DENIED', 'web_search', '12', UNCANONICALIZABLE_ARGS_HASH]]);
    expect(forwarded).toEqual([]);
  });

  it('a tool call whose argument NAME holds one is evaluated, recorded with its hash and forwarded, as in 3.6.7', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, [call(13, '{"k\\ud800":1}')], 1);
    expect(textOf(byId(replies, 13))).toBe(CUT_TEXT);
    const added = proxy.getReceipts().slice(before);
    expect(added.map((x) => [x.decision, x.request_id, x.arguments_hash])).toEqual([['PERMITTED', '13', sha256(`{${JSON.stringify('k\ud800')}:1}`)]]);
    expect(forwarded.length).toBe(1);
  });

  it('a tool call whose arguments hold a number out of range is evaluated, recorded with 3.6.7\'s hash and forwarded', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, [call(14, '{"n":1e400}')], 1);
    expect(textOf(byId(replies, 14))).toBe(CUT_TEXT);
    const added = proxy.getReceipts().slice(before);
    expect(added.map((x) => [x.decision, x.request_id, x.arguments_hash])).toEqual([['PERMITTED', '14', sha256('{"n":null}')]]);
    expect(forwarded.length).toBe(1);
  });

  it('a ping whose string id holds one is an Invalid Request with no receipt, not forwarded, and the connection stays open', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, ['{"jsonrpc":"2.0","id":"p\\ud800","method":"ping"}', call(15)], 2);
    expect((byId(replies, null).error as { code: number }).code).toBe(-32600);
    expect(textOf(byId(replies, 15))).toBe(CUT_TEXT);
    expect(proxy.getReceipts().slice(before).map((x) => x.request_id)).toEqual(['15']);
    expect(forwarded.map((b) => (JSON.parse(b) as { id: unknown }).id)).toEqual([15]);
  });

  it('the bundle verifies, and the verifier reader refuses the same bundle with one lone escape added', async () => {
    await exchange(port, [call(16)], 1);
    const bundle = proxy.exportBundle();
    expect(verifySepBundle(bundle, proxy.getPublicKey()).verdict).toBe('VERIFIED');
    const text = JSON.stringify(bundle);
    expect(verifySepBundleText(text).verdict).toBe('VERIFIED');
    const tampered = text.replace('"reason":"', '"reason":"\\ud800');
    expect(tampered).not.toBe(text);
    expect(verifySepBundleText(tampered)).toMatchObject({ verdict: 'FAILED', reason: 'malformed' });
  });
});

describe('a policy that reads the arguments, on arguments whose member name holds an unpaired surrogate', () => {
  // As in 3.6.7: the arguments are hashed, so the policy's denied patterns are checked against their values.
  let proxy: GovernanceProxy; let port = 0; let upstream: http.Server; let forwarded: string[] = [];
  beforeAll(async () => {
    upstream = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        forwarded.push(body);
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: (JSON.parse(body) as { id: unknown }).id, result: { content: [{ type: 'text', text: 'ok' }] } }));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const policy = { mode: 'allowlist', constraints: { web_search: { name: 'web_search', allowed: true, denied_patterns: ['evil'] } } } as never;
    proxy = new GovernanceProxy({ port: 0, policy, upstreamUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}/`, ephemeral: true });
    port = await started(proxy);
  });
  afterAll(async () => { await proxy.stop(); await new Promise<void>((r) => upstream.close(() => r())); });

  it('a denied value under such a name is DENIED by the pattern, with the hash, and not forwarded', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, [call(21, '{"k\\ud800":"evil"}')], 1);
    expect((byId(replies, 21).error as { code: number }).code).toBe(-32600);
    const added = proxy.getReceipts().slice(before);
    expect(added.map((x) => [x.decision, x.reason, x.arguments_hash])).toEqual([['DENIED', 'argument value matches denied pattern "evil"', sha256(`{${JSON.stringify('k\ud800')}:"evil"}`)]]);
    expect(forwarded).toEqual([]);
  });

  it('an allowed value under such a name is PERMITTED and forwarded (control)', async () => {
    const before = proxy.getReceipts().length; forwarded = [];
    const replies = await exchange(port, [call(22, '{"k\\ud800":"fine"}')], 1);
    expect(textOf(byId(replies, 22))).toBe('ok');
    expect(proxy.getReceipts().slice(before).map((x) => x.decision)).toEqual(['PERMITTED']);
    expect(forwarded.length).toBe(1);
  });
});

describe('a policy holding an unpaired surrogate', () => {
  it('is read by the proxy reader and then refused at start by the policy reference, as in 3.6.7', async () => {
    const text = '{"mode":"allowlist","constraints":{"x\\ud800":{"name":"x\\ud800","allowed":true}}}';
    expect(() => verifierParse(text)).toThrow();
    const policy = proxyParse(text) as never;
    const proxy = new GovernanceProxy({ port: 0, policy, ephemeral: true });
    await expect(proxy.start()).rejects.toThrow(/lone surrogate/);
    await proxy.stop().catch(() => {});
  });
});
