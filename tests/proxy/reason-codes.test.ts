/**
 * The reason in a receipt of the proxy is one of a fixed set of codes. The sentence that says more, and that can quote a
 * path, a pattern or a method, goes to the client that made the call and into no receipt.
 */
import { afterEach, describe, expect, it } from 'vitest';
import * as net from 'node:net';
import { createRateLimitState, evaluate } from '../../src/proxy/evaluator.js';
import { GovernanceProxy } from '../../src/proxy/server.js';
import type { ReasonCode, ToolConstraint, ToolPolicy } from '../../src/proxy/types.js';

const policy = (mode: string, constraint: Partial<ToolConstraint> = {}): ToolPolicy =>
  ({ mode: mode as ToolPolicy['mode'], constraints: { tool: { name: 'tool', allowed: true, ...constraint } } });
const inPrefix = { path_prefix: '/secret-prefix' };
const noPattern = { denied_patterns: ['secret-pattern'] };

describe('the evaluator gives a code beside its sentence', () => {
  it.each<[ReasonCode, ToolPolicy, string, Record<string, unknown> | undefined, string]>([
    ['audit_only', policy('audit_only'), 'other', {}, 'audit_only: all calls permitted'],
    ['tool_allowed', policy('allowlist'), 'tool', {}, 'tool permitted by allowlist'],
    ['tool_not_denied', policy('denylist'), 'other', {}, 'tool not denied'],
    ['tool_denied', policy('denylist', { allowed: false }), 'tool', {}, 'tool denied by denylist'],
    ['tool_not_listed', policy('allowlist'), 'other', {}, 'tool not in allowlist'],
    ['tool_disallowed', policy('allowlist', { allowed: false }), 'tool', {}, 'tool explicitly disallowed'],
    ['call_invalid', policy('allowlist'), '', {}, 'invalid tool name or arguments'],
    ['policy_unknown', policy('other'), 'tool', {}, 'unknown policy mode: other'],
    ...['allowlist', 'denylist'].flatMap((mode): Array<[ReasonCode, ToolPolicy, string, Record<string, unknown> | undefined, string]> => [
      ['path_invalid', policy(mode, inPrefix), 'tool', undefined, 'required path arguments are missing'],
      ['path_invalid', policy(mode, inPrefix), 'tool', {}, 'required path argument "path" must be a non-empty string'],
      ['path_invalid', policy(mode, inPrefix), 'tool', { path: 42 }, 'required path argument "path" must be a non-empty string'],
      ['path_outside', policy(mode, inPrefix), 'tool', { path: '/secret-path' }, 'path "/secret-path" outside allowed prefix "/secret-prefix"'],
      ['pattern_denied', policy(mode, noPattern), 'tool', { a: 'a secret-pattern' }, 'argument value matches denied pattern "secret-pattern"'],
    ]),
  ])('%s, case %#', (code, rules, tool, args, reason) => {
    expect(evaluate(rules, tool, args, createRateLimitState())).toMatchObject({
      allowed: ['audit_only', 'tool_allowed', 'tool_not_denied'].includes(code), code, reason,
    });
  });

  it.each(['allowlist', 'denylist'])('rate_exceeded, with an %s', (mode) => {
    const state = createRateLimitState();
    const rules = policy(mode, { max_calls_per_minute: 1 });
    expect(evaluate(rules, 'tool', {}, state).allowed).toBe(true);
    expect(evaluate(rules, 'tool', {}, state)).toMatchObject({ allowed: false, code: 'rate_exceeded', reason: 'rate limit exceeded: 1/min' });
  });
});

describe('the proxy signs the code', () => {
  let proxy: GovernanceProxy | undefined;
  afterEach(async () => { await proxy?.stop(); proxy = undefined; });

  /** Sends one message a line and waits for the answers to those that carry an id. */
  async function send(rules: ToolPolicy, messages: Array<{ id?: number; method: string; params?: unknown }>): Promise<Map<number, { error?: { message: string; data?: { reason?: string } } }>> {
    proxy = new GovernanceProxy({ port: 0, policy: rules, denyMethods: ['admin/secret-method'], ephemeral: true });
    const started = new Promise<number>((resolve) => { proxy!.once('started', ({ port }: { port: number }) => resolve(port)); });
    await proxy.start();
    const socket = net.connect(await started, '127.0.0.1');
    const answers = new Map<number, { error?: { message: string; data?: { reason?: string } } }>();
    let text = '';
    await new Promise<void>((resolve, reject) => {
      socket.on('error', reject);
      socket.on('close', () => reject(new Error('the proxy closed the connection')));
      socket.on('data', (bytes) => {
        text += bytes.toString('utf8');
        for (let at = text.indexOf('\n'); at !== -1; at = text.indexOf('\n')) {
          const answer = JSON.parse(text.slice(0, at));
          text = text.slice(at + 1);
          answers.set(answer.id, answer);
        }
        if (answers.size === messages.filter((one) => one.id !== undefined).length) resolve();
      });
      socket.write(messages.map((one) => `${JSON.stringify({ jsonrpc: '2.0', ...one })}\n`).join(''));
    });
    socket.removeAllListeners('close');
    socket.destroy();
    return answers;
  }
  const call = (id: number, args: unknown, name: unknown = 'tool') => ({ id, method: 'tools/call', params: { name, arguments: args } });

  it('and tells the client the sentence, as before', async () => {
    const answers = await send(policy('allowlist', { ...inPrefix, ...noPattern }), [
      call(1, { path: '/secret-path' }), call(2, { path: '/secret-prefix/a', b: 'a secret-pattern' }), call(3, {}), call(4, {}, 'secret-tool'), call(5, { path: '/secret-prefix/a' }),
    ]);
    const sentences = [
      'path "/secret-path" outside allowed prefix "/secret-prefix"', 'argument value matches denied pattern "secret-pattern"',
      'required path argument "path" must be a non-empty string', 'tool not in allowlist',
    ];
    for (const [i, sentence] of sentences.entries()) {
      expect(answers.get(i + 1)).toEqual({
        jsonrpc: '2.0', id: i + 1,
        error: { code: -32600, message: `Tool denied: ${sentence}`, data: { receipt_id: expect.any(String), decision: 'DENIED', reason: sentence } },
      });
    }
    expect(answers.get(5)?.error).toBeUndefined();
    expect(proxy!.getReceipts().map((one) => [one.decision, one.reason])).toEqual([
      ['DENIED', 'path_outside'], ['DENIED', 'pattern_denied'], ['DENIED', 'path_invalid'], ['DENIED', 'tool_not_listed'], ['PERMITTED', 'tool_allowed'],
    ]);
  });

  it('for everything that never comes before the policy, too', async () => {
    let deep: unknown = 'secret';
    for (let i = 0; i < 300; i++) deep = [deep];
    const answers = await send(policy('audit_only'), [
      { method: 'notifications/secret-method' }, { id: 1, method: 'notifications/secret-method' }, { id: 2, method: 'admin/secret-method' },
      { id: 3, method: 'resources/secret-method' }, call(4, {}, 7), call(5, { deep }), call(6, { path: '/secret-path' }),
    ]);
    const receipts = proxy!.getReceipts();
    expect(receipts.map((one) => [one.decision, one.reason])).toEqual([
      ['DENIED', 'notification_refused'], ['DENIED', 'notification_refused'], ['DENIED', 'method_denied'],
      ['PERMITTED', 'method_unchecked'], ['DENIED', 'call_invalid'], ['DENIED', 'arguments_unreadable'], ['PERMITTED', 'audit_only'],
    ]);
    const data = { receipt_id: expect.any(String), decision: 'DENIED' };
    expect([1, 2, 3, 4, 5].map((id) => answers.get(id)?.error)).toEqual([
      { code: -32600, message: 'Invalid Request: a notification carries no id', data },
      { code: -32600, message: 'Method denied by policy: admin/secret-method', data },
      { code: -32603, message: 'No upstream configured' },
      { code: -32600, message: 'Missing tool name', data },
      { code: -32600, message: 'Tool denied: uncanonicalizable arguments', data },
    ]);
    // The method, the tool's name and the request id have members of their own. Nothing else of a call can be read in a receipt.
    expect(JSON.stringify(receipts.map(({ method: _method, tool_name: _name, request_id: _id, ...rest }) => rest))).not.toContain('secret');
  });
});
