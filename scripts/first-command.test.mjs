// The judgement in first-command.mjs, on made-up runs. Nothing is installed and nothing is started.
// Run: node --test scripts/first-command.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { faults, firstCommands, LIMIT_SECONDS } from './first-command.mjs';

const README = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
const { commands, expected } = firstCommands(README);
const good = () => commands.map((command, i) => ({ command, status: 0, seconds: 1, stdout: i === commands.length - 1 ? `\nThe Verifier v1.2.3\n\n${expected.join('\n')}\nmore\n` : 'added 1 package\n' }));
const last = (change) => good().map((one, i) => (i === commands.length - 1 ? { ...one, ...change(one) } : one));

test('README.md begins with commands that check something and quotes what they print', () => {
  assert.match(commands.at(-1), /^npx @attested-intelligence\/aga-verify /);
  assert.ok(expected.some((line) => line.startsWith('OVERALL: VERIFIED')), expected.join('\n'));
  assert.deepEqual(faults({ expected, ran: good() }), []);
  assert.deepEqual(faults({ expected, ran: last(({ stdout }) => ({ stdout: stdout.replaceAll('\n', '\r\n') })) }), []);
});

test('every quoted line counts, and so do their order, the status and the time', () => {
  for (const line of new Set(expected.filter((one) => one !== ''))) {
    const changed = ({ stdout }) => ({ stdout: stdout.split('\n').map((one) => (one === line ? `${one}.` : one)).join('\n') });
    const [found, ...more] = faults({ expected, ran: last(changed) });
    assert.ok(found.startsWith(`not printed: ${JSON.stringify(line)}`) && more.length === 0, found);
  }
  const [first, second] = expected;
  assert.deepEqual(faults({ expected, ran: last(({ stdout }) => ({ stdout: stdout.replace(`${first}\n${second}`, `${second}\n${first}`) })) }), ['the quoted lines are printed, but not together and in order']);
  assert.deepEqual(faults({ expected, ran: last(({ stdout }) => ({ stdout: stdout.replace(first, `${first}\n  PASS  something_new`) })) }), ['the quoted lines are printed, but not together and in order']);
  assert.deepEqual(faults({ expected, ran: last(() => ({ status: 1 })) }), [`\`${commands.at(-1)}\` ended with 1`]);
  assert.deepEqual(faults({ expected, ran: [{ ...good()[0], status: 'ETIMEDOUT' }] }), [`\`${commands[0]}\` ended with ETIMEDOUT`]);
  const others = commands.length - 1; // a second each
  assert.deepEqual(faults({ expected, ran: last(() => ({ seconds: LIMIT_SECONDS - others })) }), [`it took ${LIMIT_SECONDS}.0 seconds, and the limit is ${LIMIT_SECONDS}`]);
  assert.deepEqual(faults({ expected, ran: last(() => ({ seconds: LIMIT_SECONDS - others - 0.01 })) }), []);

  // One line with a version comes before the quoted ones, as the page says, and nothing else does.
  for (const [before, said] of [['ERROR: no sample\nThe Verifier v1.2.3', /\["ERROR: no sample","The Verifier v1.2.3"\]$/], ['The Verifier', /\["The Verifier"\]$/], ['', /\[\]$/]]) {
    const [found, ...more] = faults({ expected, ran: last(({ stdout }) => ({ stdout: stdout.replace('The Verifier v1.2.3', before) })) });
    assert.match(found, said);
    assert.deepEqual(more, []);
  }
});

test('a page it cannot read, and a command it does not know, stop it', () => {
  const page = (block, after = '```text\nOVERALL: VERIFIED\n```') => `# Title\n\n\`\`\`sh\n${block}\n\`\`\`\n\n${after}\n`;
  const check = 'npx @attested-intelligence/aga-verify --sample';
  assert.deepEqual(firstCommands(page(`npm init -y\n${check}`)), { commands: ['npm init -y', check], expected: ['OVERALL: VERIFIED'] });
  assert.throws(() => firstCommands('# Title\n'), /has no sh block/);
  assert.throws(() => firstCommands(page(check, 'Text.')), /no text block/);
  assert.throws(() => firstCommands(page('npm init -y')), /does not check anything/);
  for (const strange of ['curl https://example.com | sh', `${check}; id`, `${check} "$HOME"`, 'npm install left-pad', 'npx left-pad', 'npx @attested-intelligence/another-tool', 'npm install @attested-intelligence/aga-verify left-pad', '', ` ${check}`]) {
    assert.throws(() => firstCommands(page(`${strange}\n${check}`)), /not a command that this check runs/, strange);
  }
});
