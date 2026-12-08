/**
 * Runtime leads PF-08 and PF-09 (repository read, 2026-12-04), each written as the failing test
 * that confirms it before its fix.
 *
 * PF-08: a lone UTF-16 surrogate in a tool name, a method or a string request id reached
 * sep.record(), whose canonicalization throws; handleMessage's rejection destroyed the socket,
 * so the decision left no receipt and the connection (with anything else in flight) was dropped.
 * THREAT_BOUNDARY.md item 7: invalid tool names have denied receipts and responses; invalid
 * syntax need not yield a receipt. So: a bad tool name is DENIED and recorded as UNKNOWN; a bad
 * method or id is an Invalid Request (-32600) with no receipt; the connection stays open.
 *
 * PF-09: a notifications/* method carrying an id counted as benign, so it was forwarded upstream
 * with no receipt. DEPLOYMENT.md: only initialization notifications are forwarded; unsupported
 * notifications are refused and recorded. With an id it is a request, so it also gets a reply.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as net from 'node:net';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { GovernanceProxy } from '../../src/proxy/server.js';
import { verifySepBundle } from '../../src/sep/index.js';

let proxy: GovernanceProxy;
let port = 0;
let upstream: http.Server;
let forwarded: string[] = [];

/** Send raw lines on ONE connection; collect one reply per line that expects one, in order. */
function exchange(lines: string[], replies: number): Promise<{ replies: Record<string, unknown>[]; open: boolean }> {
  return new Promise((resolve, reject) => {
    const got: Record<string, unknown>[] = [];
    let buffer = '';
    let closed = false;
    const socket = net.createConnection({ port }, () => { for (const l of lines) socket.write(l + '\n'); });
    const finish = () => { clearTimeout(timer); const open = !closed && !socket.destroyed; socket.destroy(); resolve({ replies: got, open }); };
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let nl: number;
      while ((nl = buffer.indexOf('\n')) >= 0) {
        const t = buffer.slice(0, nl).trim(); buffer = buffer.slice(nl + 1);
        if (t) got.push(JSON.parse(t) as Record<string, unknown>);
      }
      if (got.length >= replies) setTimeout(finish, 100);
    });
    socket.on('close', () => { closed = true; if (got.length < replies) { clearTimeout(timer); resolve({ replies: got, open: false }); } });
    socket.on('error', () => { /* reported through close */ });
    const timer = setTimeout(() => { socket.destroy(); reject(new Error(`timeout: ${got.length} of ${replies} replies`)); }, 5000);
  });
}

const ping = (id: number) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'web_search', arguments: { query: 'after' } } });
const receipts = () => proxy.getReceipts();

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      forwarded.push(body);
      let id: unknown = null;
      try { id = (JSON.parse(body) as { id?: unknown }).id ?? null; } catch { /* keep null */ }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: {} }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  const up = upstream.address() as AddressInfo;
  proxy = new GovernanceProxy({ port: 0, upstreamUrl: `http://127.0.0.1:${up.port}/`, ephemeral: true });
  await proxy.start();
  port = proxy.getStatus().port as number;
});
afterAll(async () => { await proxy.stop(); await new Promise<void>((r) => upstream.close(() => r())); });

describe('PF-08: a lone surrogate never drops the receipt or the connection', () => {
  it('a tool name with a lone surrogate is DENIED, recorded as UNKNOWN, and the connection survives', async () => {
    const before = receipts().length;
    const bad = '{"jsonrpc":"2.0","id":801,"method":"tools/call","params":{"name":"web_search\\ud800","arguments":{}}}';
    const r = await exchange([bad, ping(802)], 2);
    expect(r.replies.length).toBe(2);
    const first = r.replies.find((x) => x.id === 801)!;
    expect((first.error as { code: number }).code).toBe(-32600);
    expect((first.error as { data: { decision: string } }).data.decision).toBe('DENIED');
    expect(r.replies.some((x) => x.id === 802)).toBe(true);
    const added = receipts().slice(before);
    expect(added.some((x) => x.tool_name === 'UNKNOWN' && x.decision === 'DENIED' && x.request_id === '801')).toBe(true);
  });

  it('a method with a lone surrogate is an Invalid Request and the connection survives', async () => {
    const before = receipts().length; forwarded = [];
    const bad = '{"jsonrpc":"2.0","id":803,"method":"tools/list\\udc00"}';
    const r = await exchange([bad, ping(804)], 2);
    expect(r.replies.length).toBe(2);
    expect(((r.replies.find((x) => x.id === null || x.id === 803)!).error as { code: number }).code).toBe(-32600);
    expect(r.replies.some((x) => x.id === 804)).toBe(true);
    expect(receipts().slice(before).map((x) => x.request_id)).toEqual(['804']); // the refused request has none
    expect(forwarded.map((b) => (JSON.parse(b) as { id: unknown }).id)).toEqual([804]);
  });

  it('a string id with a lone surrogate is an Invalid Request and the connection survives', async () => {
    const before = receipts().length; forwarded = [];
    const bad = '{"jsonrpc":"2.0","id":"a\\ud800","method":"tools/call","params":{"name":"web_search","arguments":{}}}';
    const r = await exchange([bad, ping(806)], 2);
    expect(r.replies.length).toBe(2);
    expect((r.replies.find((x) => x.id === null)!.error as { code: number }).code).toBe(-32600);
    expect(r.replies.some((x) => x.id === 806)).toBe(true);
    expect(receipts().slice(before).map((x) => x.request_id)).toEqual(['806']);
    expect(forwarded.map((b) => (JSON.parse(b) as { id: unknown }).id)).toEqual([806]);
  });

  it('a well-formed surrogate pair is still an ordinary tool name (control)', async () => {
    const before = receipts().length;
    const ok = '{"jsonrpc":"2.0","id":807,"method":"tools/call","params":{"name":"web_search\\ud83d\\ude00","arguments":{}}}';
    const r = await exchange([ok], 1);
    expect(r.replies.length).toBe(1);
    expect(receipts().slice(before).some((x) => x.tool_name === 'web_search\u{1F600}')).toBe(true);
  });

  it('the bundle still verifies after all of the above', () => {
    const res = verifySepBundle(proxy.exportBundle(), proxy.getPublicKey());
    expect(res.verdict).toBe('VERIFIED');
  });
});

describe('PF-09: a notifications/* method carrying an id is refused and recorded, never forwarded', () => {
  it('is refused with -32600, recorded as DENIED, and not forwarded', async () => {
    forwarded = [];
    const before = receipts().length;
    const msg = JSON.stringify({ jsonrpc: '2.0', id: 901, method: 'notifications/arbitrary', params: {} });
    const r = await exchange([msg], 1);
    expect((r.replies[0]!.error as { code: number }).code).toBe(-32600);
    const added = receipts().slice(before);
    expect(added.some((x) => x.decision === 'DENIED' && x.method === 'notifications/arbitrary' && x.request_id === '901')).toBe(true);
    expect(forwarded.length).toBe(0);
  });

  it('an ordinary non-tools/call request is still forwarded with a passthrough receipt (control)', async () => {
    forwarded = [];
    const before = receipts().length;
    const r = await exchange([JSON.stringify({ jsonrpc: '2.0', id: 902, method: 'resources/read', params: { uri: 'file:///x' } })], 1);
    expect(r.replies[0]!.result).toBeDefined();
    expect(forwarded.length).toBe(1);
    expect(receipts().slice(before).some((x) => x.decision === 'PERMITTED' && x.method === 'resources/read')).toBe(true);
  });

  it('notifications/initialized without an id is still forwarded, with no reply (control)', async () => {
    forwarded = [];
    const r = await exchange([JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }), ping(903)], 1);
    expect(r.replies.some((x) => x.id === 903)).toBe(true);
    expect(forwarded.some((b) => b.includes('notifications/initialized'))).toBe(true);
  });
});
