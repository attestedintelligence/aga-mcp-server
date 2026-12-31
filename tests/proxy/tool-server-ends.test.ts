/** What aga-proxy does when its stdio tool server writes something that is no message, and when it ends. */
import * as net from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GovernanceProxy } from '../../src/proxy/server.js';
import { verifySepBundle } from '../../src/sep/index.js';

/** Answers every call, except that it answers one to `talk` with a line of plain text. */
const TOOLS = `
  const lines = require('node:readline').createInterface({ input: process.stdin });
  lines.on('line', (line) => {
    const { id, params } = JSON.parse(line);
    console.log(params.name === 'talk' ? 'starting up' : JSON.stringify({ jsonrpc: '2.0', id, result: { content: [] } }));
  });`;

function ask(port: number, name: string): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ port, host: '127.0.0.1' }, () => {
      socket.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: {} } })}\n`);
    });
    let text = '';
    socket.on('data', (chunk) => {
      text += chunk.toString();
      if (text.includes('\n')) { socket.destroy(); resolve(JSON.parse(text) as Record<string, unknown>); }
    });
    socket.on('error', reject);
  });
}

describe('a stdio tool server', () => {
  let said: string[] = [];
  const news = () => said.filter((text) => text.includes('The tool server has ended'));
  const start = async () => {
    const proxy = new GovernanceProxy({ port: 0, upstream: { command: process.execPath, args: ['-e', TOOLS] }, ephemeral: true });
    await proxy.start();
    return { proxy, port: proxy.getStatus().port as number };
  };
  beforeEach(() => {
    said = [];
    vi.spyOn(process.stderr, 'write').mockImplementation((text) => { said.push(String(text)); return true; });
  });
  afterEach(() => { vi.restoreAllMocks(); });

  it('is ended after a line that is no message; the proxy says so once, and its receipts can still be exported', async () => {
    const { proxy, port } = await start();
    try {
      expect(await ask(port, 'look')).toHaveProperty('result');
      expect(await ask(port, 'talk')).toHaveProperty('error');
      await vi.waitFor(() => expect(news()).toHaveLength(1), 5000);
      expect(news()[0]).toContain('is not started again: every later call to it fails. Export the receipts, then restart the proxy.');
      expect(await ask(port, 'look')).toHaveProperty('error');
      expect(proxy.getReceipts().map((receipt) => receipt.decision)).toEqual(['PERMITTED', 'PERMITTED', 'PERMITTED']);
      expect(verifySepBundle(proxy.exportBundle(), proxy.getPublicKey()).verdict).toBe('VERIFIED');
    } finally { await proxy.stop(); }
    expect(news()).toHaveLength(1);
  });

  it('that ends because the proxy stops is no news', async () => {
    const { proxy, port } = await start();
    expect(await ask(port, 'look')).toHaveProperty('result');
    await proxy.stop();
    expect(news()).toEqual([]);
  });
});
