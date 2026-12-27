// Section 1 of docs/USING.md, from an empty folder to a verified bundle, done as a reader would do it, with
// the packages built in this checkout in place of installed ones. What the guide quotes has to be what
// the programs print, and every command has to succeed. npm and npx are never started.
//
// How the section is read: a block after "Save it as `<name>`" is saved under that name. A `sh` block
// holds commands, one on a line: `export` sets a variable for all that follow, `aga-proxy start` keeps
// running, and any other runs to its end. A `text` block quotes what the commands of the block before
// it print, with PUBLIC_KEY for the key and rcpt-... for a receipt's identifier.
//
// Each control plants one wrong passage in a copy of the guide, and the same walk must stop at it.
//
// Needs `npm ci` and `npm run build` at the root, `npm run build` in independent-verifier/, and the
// ports 18800 and 18801.
// Run: node --test scripts/guide-examples.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const GUIDE = readFileSync(join(ROOT, 'docs', 'USING.md'), 'utf8').replaceAll('\r\n', '\n');

/** The file behind each command of this repository's two packages, by package and command. */
const PROGRAMS = new Map([ROOT, join(ROOT, 'independent-verifier')].flatMap((dir) => {
  const { name, bin } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  return Object.entries(bin).map(([command, file]) => [`${name} ${command}`, join(dir, file)]);
}));
const PACKAGES = [...new Set([...PROGRAMS.keys()].map((one) => one.split(' ')[0]))].sort();

// A key that the shell of this test already names must not count. walk() takes both out.
process.env.AGA_GATEWAY_KEY = process.env.AGA_GATEWAY_KEY_FILE = 'no key';

/** What node has to be given to do what a command line of the guide does. */
function argumentsOf(command) {
  const words = [...command.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2]);
  if (words[0] === 'node') return words.slice(1);
  // `npx -p <package> <command> ...`, or `npx <package> ...`, whose command is the package's name without its scope.
  const [name, program, rest] = words[1] === '-p' ? [words[2], words[3], words.slice(4)] : [words[1], words[1]?.split('/').pop(), words.slice(2)];
  const file = PROGRAMS.get(`${name} ${program}`);
  assert.ok(words[0] === 'npx' && file, `not a command of this repository: ${command}`);
  return [file, ...rest];
}

/** The code blocks of a text, each with the words that stand between it and the block before. */
function blocks(text) {
  return [...text.matchAll(/([^]*?)^```(\w+)\n([^]*?)^```$/gm)].map(([, before, lang, body]) => ({ before, lang, body }));
}

/** The Ed25519 public key of a seed, both in hex. The bytes before the seed are its fixed PKCS #8 header. */
const publicKeyOf = (seed) => createPublicKey(createPrivateKey({ key: Buffer.from(`302e020100300506032b657004220420${seed}`, 'hex'), format: 'der', type: 'pkcs8' }))
  .export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');

const within = (promise, ms, what) => {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what} within ${ms} ms`)), ms); })]).finally(() => clearTimeout(timer));
};

/** Does everything section 1 says. Throws at the first thing that is not so. */
async function walk(guide) {
  const section = guide.split('\n## 1. ')[1].split('\n## ')[0];
  const dir = mkdtempSync(join(tmpdir(), 'guide-')), home = mkdtempSync(join(tmpdir(), 'guide-home-'));
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  delete env.AGA_GATEWAY_KEY;
  delete env.AGA_GATEWAY_KEY_FILE;
  let proxy = null, key = 'no key yet', printed = '', installed = [], ran = 0;
  const attempt = (command) => spawnSync(process.execPath, argumentsOf(command.replaceAll('PUBLIC_KEY', key)), { cwd: dir, env, encoding: 'utf8', timeout: 60_000 });
  const run = (command) => {
    const { status, stdout, stderr } = attempt(command);
    ran++;
    assert.equal(status, 0, `\`${command}\` exited ${status}\n${stdout}${stderr}`);
    return stdout;
  };
  /** The command that makes the key: another one each time, for this account alone, and never over an existing file. */
  const makeSeed = (command) => {
    const file = join(dir, 'gateway.seed'), seed = () => readFileSync(file, 'utf8');
    run(command);
    const first = seed();
    rmSync(file);
    assert.equal(attempt(command).status, 0, command);
    const second = seed();
    for (const one of [first, second]) assert.match(one, /^[0-9a-f]{64}$/, 'the guide makes a seed that is not 64 hex characters');
    assert.notEqual(first, second, 'the guide makes the same seed twice');
    if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o077, 0, 'the guide makes a seed that other accounts can read');
    assert.notEqual(attempt(command).status, 0, 'the guide writes a seed over an existing file');
    assert.equal(seed(), second);
  };
  const start = async (command) => {
    proxy = spawn(process.execPath, argumentsOf(command), { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] });
    proxy.over = new Promise((resolve) => { proxy.once('exit', resolve); });
    let out = '', errors = '';
    proxy.stderr.on('data', (chunk) => { errors += chunk; });
    const ready = new Promise((resolve, reject) => {
      proxy.stdout.on('data', (chunk) => {
        out += chunk;
        const said = /^Signing gateway key ([0-9a-f]{64}) .*\n/m.exec(out);
        if (said) { key = said[1]; resolve(); }
      });
      proxy.over.then((status) => reject(new Error(`\`${command}\` ended with ${status}\n${out}${errors}`)));
    });
    await within(ready, 20_000, `\`${command}\` did not name its key`);
    if (env.AGA_GATEWAY_KEY_FILE) assert.equal(key, publicKeyOf(readFileSync(join(dir, env.AGA_GATEWAY_KEY_FILE), 'utf8')), 'the proxy signs with another key than its file gives');
    ran++;
    return out;
  };
  try {
    for (const { before, lang, body } of blocks(section)) {
      const name = /Save it as `([\w.-]+)`:\n\n$/.exec(before)?.[1];
      if (name) { writeFileSync(join(dir, name), body); continue; }
      if (lang === 'text') {
        const plain = printed.replaceAll('\r\n', '\n').replaceAll(key, 'PUBLIC_KEY').replace(/"receipt_id":"rcpt-[^"]+"/g, '"receipt_id":"rcpt-..."');
        assert.ok(`\n${plain}`.includes(`\n${body}`), `the guide quotes\n${body}and the commands print\n${plain}`);
        continue;
      }
      assert.equal(lang, 'sh', `a block that this test does not know: ${lang}`);
      printed = '';
      for (const command of body.trim().split('\n')) {
        if (command.startsWith('npm install ')) {
          installed.push(...command.split(' ').slice(2));
        } else if (command.includes('gateway.seed') && command.startsWith('node ')) {
          makeSeed(command);
        } else if (command.startsWith('export ')) {
          const [variable, value] = command.slice('export '.length).split('=');
          env[variable] = value;
        } else printed += / aga-proxy start /.test(command) ? await start(command) : run(command);
      }
      const reported = /\((\d+) receipts/.exec(printed)?.[1];
      if (reported) assert.equal(/The export reports (\d+) receipts/.exec(section)?.[1], reported, `the guide names another number of receipts than ${reported}`);
    }
    assert.deepEqual(installed.sort(), PACKAGES, 'the guide installs other packages than those of this repository');
    // The commands inside the sentences: the other verifier, which has to take the key too, and the end.
    for (const command of [...section.matchAll(/`(npx [^`]+)`/g)].map((m) => m[1])) {
      const said = run(command);
      if (/ aga-proxy verify /.test(command)) assert.match(said, /key trust: pinned/, `\`${command}\` checks without the key`);
    }
    await within(proxy.over, 10_000, 'the proxy did not stop');
    return ran;
  } finally {
    if (proxy && proxy.exitCode === null && proxy.signalCode === null) { proxy.kill('SIGKILL'); await proxy.over; }
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    rmSync(home, { recursive: true, force: true, maxRetries: 5 });
  }
}

test('docs/USING.md section 1: every command works, and prints what the guide quotes', async () => {
  // The seed, the start, two calls, the export, two checks and the end.
  assert.equal(await walk(GUIDE), 8);
});

for (const [name, from, to, report] of [
  ['an answer that the proxy does not give', 'Tool denied: tool not in allowlist', 'Tool denied: tool denied by denylist', /the guide quotes/],
  ['a policy that permits the second tool too', '"max_calls_per_minute": 30 }', '"max_calls_per_minute": 30 },\n    "delete_note": { "name": "delete_note", "allowed": true, "max_calls_per_minute": 30 }', /and the commands print\n[^]*"text":"deleted"/],
  ['a package that is not installed', ' @attested-intelligence/aga-verify\nnode -e', '\nnode -e', /installs other packages/],
  ['one package more, on a line of its own', 'npm install @', 'npm install another-package\nnpm install @', /installs other packages/],
  ['one seed for every reader', "require('node:crypto').randomBytes(32).toString('hex')", "'5e'.repeat(32)", /the same seed twice/],
  ['a seed written over another', ", flag: 'wx'", '', /over an existing file/],
  ['a check without the key', ' --pin PUBLIC_KEY', '', /checks without the key/],
  ['a seed that the proxy is not told of', 'export AGA_GATEWAY_KEY_FILE=gateway.seed\n', '', /ephemeral, rotates on restart/],
  ['another number of receipts', 'The export reports 2 receipts.', 'The export reports 3 receipts.', /another number of receipts than 2/],
  ['a file that is checked and was not exported', 'aga-proxy export -o evidence.json', 'aga-proxy export -o other.json', /aga-verify evidence\.json --pubkey PUBLIC_KEY` exited/],
  ['no word on how it ends', 'aga-proxy stop', 'aga-proxy --version', /the proxy did not stop/],
]) {
  test(`control: ${name} is reported`, async () => {
    const at = GUIDE.indexOf(from);
    assert.ok(at > GUIDE.indexOf('\n## 1. ') && at < GUIDE.indexOf('\n## 2. '), `not in section 1: ${from}`);
    await assert.rejects(walk(GUIDE.slice(0, at) + to + GUIDE.slice(at + from.length)), report);
  });
}

test('control: the key of a seed is the one that RFC 8032 gives (section 7.1, test 1)', () => {
  assert.equal(publicKeyOf('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
});

test('control: a seed that other accounts can read is reported', { skip: process.platform === 'win32' && 'Windows has no such mode' }, async () => {
  const open = GUIDE.replace('mode: 0o600, ', 'mode: 0o644, ');
  assert.notEqual(open, GUIDE);
  await assert.rejects(walk(open), /other accounts can read/);
});
