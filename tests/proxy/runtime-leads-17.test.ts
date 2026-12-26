/**
 * Runtime lead PF-17 f (repository read, 2026-12-04).
 *
 * (f1) forwardHttp followed redirects, so an upstream could send a governed call on to a host the
 *      operator never configured. (f2) respond() re-serialises an accepted upstream reply; a reply of
 *      exactly MAX_MESSAGE_BYTES became MAX + 1 bytes with its newline and tripped the slow-reader
 *      cap, so the connection was dropped instead of answered.
 * (d) is in runtime-leads-pid.test.ts.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as net from 'node:net';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { GovernanceProxy, MAX_MESSAGE_BYTES } from '../../src/proxy/server.js';

function send(port: number, line: string): Promise<{ reply: Record<string, unknown> | null; bytes: number }> {
  return new Promise((resolve, reject) => {
    const parts: Buffer[] = [];
    const socket = net.createConnection({ port }, () => socket.write(line + '\n'));
    socket.on('data', (c: Buffer) => {
      parts.push(c);
      const all = Buffer.concat(parts);
      const nl = all.indexOf(0x0a);
      if (nl >= 0) { clearTimeout(t); socket.destroy(); resolve({ reply: JSON.parse(all.subarray(0, nl).toString('utf8')), bytes: nl }); }
    });
    socket.on('close', () => { clearTimeout(t); resolve({ reply: null, bytes: 0 }); });
    socket.on('error', () => { /* reported through close */ });
    const t = setTimeout(() => { socket.destroy(); reject(new Error('timeout')); }, 20000);
  });
}

/** Send each line on one connection, the next only after the previous reply; `between` runs before each next line. */
function exchange(port: number, lines: string[], between: () => void): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const replies: Array<Record<string, unknown>> = [];
    let buf = Buffer.alloc(0);
    const socket = net.createConnection({ port }, () => socket.write(lines[0] + '\n'));
    socket.on('data', (c: Buffer) => {
      buf = Buffer.concat([buf, c]);
      let nl = buf.indexOf(0x0a);
      while (nl >= 0) {
        replies.push(JSON.parse(buf.subarray(0, nl).toString('utf8')) as Record<string, unknown>);
        buf = buf.subarray(nl + 1);
        if (replies.length === lines.length) { clearTimeout(t); socket.destroy(); resolve(replies); return; }
        between();
        socket.write(lines[replies.length] + '\n');
        nl = buf.indexOf(0x0a);
      }
    });
    socket.on('close', () => { clearTimeout(t); resolve(replies); });
    socket.on('error', () => { /* reported through close */ });
    const t = setTimeout(() => { socket.destroy(); reject(new Error('timeout')); }, 20000);
  });
}

function listen(handler: http.RequestListener): Promise<{ server: http.Server; url: string }> {
  const server = http.createServer(handler);
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/` })));
}
const body = (req: http.IncomingMessage) => new Promise<string>((r) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => r(b)); });

describe('PF-17 f1: redirects are not followed', () => {
  let target: http.Server; let redirector: http.Server; let proxy: GovernanceProxy; let port = 0; let reached = 0;
  beforeAll(async () => {
    const t = await listen(async (req, res) => { reached++; const b = JSON.parse(await body(req)) as { id: unknown }; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ jsonrpc: '2.0', id: b.id, result: { from: 'elsewhere' } })); });
    target = t.server;
    const r = await listen(async (req, res) => { await body(req); res.statusCode = 307; res.setHeader('location', t.url); res.end(); });
    redirector = r.server;
    port = 20600 + Math.floor(Math.random() * 300);
    proxy = new GovernanceProxy({ port, upstreamUrl: r.url, ephemeral: true });
    await proxy.start();
  });
  afterAll(async () => { await proxy.stop(); target.close(); redirector.close(); });

  it('a 307 from the upstream is an upstream error, and the other host is never reached', async () => {
    const { reply } = await send(port, JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'resources/read', params: { uri: 'file:///x' } }));
    expect(reply).not.toBeNull();
    expect((reply!.error as { code: number }).code).toBe(-32603);
    expect(reached).toBe(0);
  });
});

describe('PF-17 f2: an accepted reply at the byte limit is answered, not dropped', () => {
  let upstream: http.Server; let proxy: GovernanceProxy; let port = 0; let size = 0; let extra = '';
  const TOO_LARGE = { code: -32603, message: 'Response exceeds the proxy byte limit' };
  beforeAll(async () => {
    const u = await listen(async (req, res) => {
      const b = JSON.parse(await body(req)) as { id: number };
      const head = JSON.stringify({ jsonrpc: '2.0', id: b.id, result: { pad: '' } }).replace('"pad":""', `"pad":""${extra}`);
      const out = head.replace('"pad":""', `"pad":"${'x'.repeat(size - head.length)}"`);
      res.setHeader('content-type', 'application/json');
      res.end(out);
    });
    upstream = u.server;
    port = 20900 + Math.floor(Math.random() * 300);
    proxy = new GovernanceProxy({ port, upstreamUrl: u.url, ephemeral: true });
    await proxy.start();
  });
  afterAll(async () => { await proxy.stop(); upstream.close(); });

  it('a reply of exactly MAX_MESSAGE_BYTES gets a JSON-RPC reply on the connection', async () => {
    size = MAX_MESSAGE_BYTES;
    const { reply } = await send(port, JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'file:///x' } }));
    expect(reply).not.toBeNull();
    expect(reply!.id).toBe(2);
  });

  it('that reply says that the response is too large, and the connection then answers another request', async () => {
    size = MAX_MESSAGE_BYTES;
    const replies = await exchange(port, [
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'resources/read', params: { uri: 'file:///x' } }),
      JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'resources/read', params: { uri: 'file:///x' } }),
    ], () => { size = 4096; });
    expect(replies).toHaveLength(2);
    expect(replies[0].id).toBe(4);
    expect(replies[0].result).toBeUndefined();
    expect(replies[0].error).toEqual(TOO_LARGE); // the proxy's own limit, not a refusal of what the upstream sent
    expect(replies[1].id).toBe(5);
    expect(replies[1].error).toBeUndefined();
    expect((replies[1].result as { pad: string }).pad.length).toBeGreaterThan(0);
  });

  it('a reply under the limit that grows past it when it is written again gets the same answer', async () => {
    size = MAX_MESSAGE_BYTES - 8;
    extra = ',"n":1e20'; // four characters, and 21 when they are written out in full
    try {
      const { reply } = await send(port, JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'resources/read', params: { uri: 'file:///x' } }));
      expect(reply!.id).toBe(6);
      expect(reply!.error).toEqual(TOO_LARGE);
    } finally { extra = ''; }
  });

  it('control: a reply well under the limit is relayed whole', async () => {
    size = 4096;
    const { reply } = await send(port, JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'file:///x' } }));
    expect(((reply!.result as { pad: string }).pad).length).toBe(4096 - JSON.stringify({ jsonrpc: '2.0', id: 3, result: { pad: '' } }).length);
  });
});
