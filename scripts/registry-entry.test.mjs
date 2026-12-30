// The checks of scripts/registry-entry.mjs, each with a wrong input that must fail. npm and the MCP
// registry are played by fixed answers here, so nothing in this file uses the network; the workflow
// (.github/workflows/registry.yml) then asks the real ones. Versions are read from package.json, so
// the cases do not go stale at the next release.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildEntry, oldVersion, plan, readBack } from './registry-entry.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const json = (path) => JSON.parse(readFileSync(path, 'utf8'));
const PKG = json(join(ROOT, 'package.json'));
const SOURCE = json(join(ROOT, 'config', 'mcp-registry-entry.json'));
const ENTRY = buildEntry(SOURCE, PKG);
const PACKAGE = SOURCE.packages[0];

const NONE = { status: 404, body: null };
const ON_NPM = { status: 200, body: { name: PKG.name, version: PKG.version, mcpName: PKG.mcpName } };
const listed = (server = ENTRY, official = { status: 'active', isLatest: true }) =>
  ({ status: 200, body: { server, _meta: { 'io.modelcontextprotocol.registry/official': official } } });

/** Plays both services. Any other address is an error, so a read of the wrong one cannot pass. */
const LISTING = `https://registry.modelcontextprotocol.io/v0.1/servers/${encodeURIComponent(PKG.mcpName)}/versions/${PKG.version}?include_deleted=true`;
const world = ({ npm = ON_NPM, latest = npm, registry = NONE }) => async (url) => {
  if (url === `https://registry.npmjs.org/${encodeURIComponent(PKG.name)}/${PKG.version}`) return npm;
  if (url === `https://registry.npmjs.org/${encodeURIComponent(PKG.name)}/latest`) return latest;
  if (url === LISTING) return registry;
  throw new Error(`unexpected address ${url}`);
};
const OTHER_LATEST = { status: 200, body: { ...ON_NPM.body, version: '99.0.0' } };
const NOT_LATEST = listed(ENTRY, { status: 'active', isLatest: false });

/** The registry's answers in turn, then the last one again and again. It counts the reads. */
const inTurn = (...answers) => {
  const get = async (url) => {
    assert.equal(url, LISTING);
    const answer = answers[Math.min(get.reads++, answers.length - 1)];
    if (answer instanceof Error) throw answer;
    return answer;
  };
  get.reads = 0;
  return get;
};

/** The same value with the keys of every object in reverse order, as a store may return them. */
const reversed = (value) => {
  if (Array.isArray(value)) return value.map(reversed);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).reverse().map(([key, inner]) => [key, reversed(inner)]));
};

test('the entry takes its names and versions from package.json, and its text from the source', () => {
  for (const { name, mcpName, version } of [PKG, { name: '@other/package', mcpName: 'io.github.other/server', version: '99.0.0' }]) {
    assert.deepEqual(buildEntry(SOURCE, { name, mcpName, version }), {
      ...SOURCE, name: mcpName, version, packages: [{ ...PACKAGE, identifier: name, version }],
    });
  }
});

for (const [name, source, pkg, message] of [
  ['a version typed for the server', { ...SOURCE, version: 'next' }, PKG, /a version typed in it/],
  ['a version typed for the package', { ...SOURCE, packages: [{ ...PACKAGE, version: 'next' }] }, PKG, /a version typed in it/],
  ['a version named in the text', { ...SOURCE, description: `Receipts since ${PKG.version}.` }, PKG, /a version typed in it/],
  ['a server name typed in the source', { ...SOURCE, name: 'io.github.other/server' }, PKG, /a name typed in it/],
  ['a package name typed in the source', { ...SOURCE, packages: [{ ...PACKAGE, identifier: 'other' }] }, PKG, /a name typed in it/],
  ['two packages', { ...SOURCE, packages: [PACKAGE, PACKAGE] }, PKG, /one package/],
  ['a package.json without mcpName', SOURCE, { ...PKG, mcpName: undefined }, /no mcpName/],
  ['a package.json without a version', SOURCE, { ...PKG, version: undefined }, /no version/],
]) {
  test(`build refuses ${name}`, () => assert.throws(() => buildEntry(source, pkg), message));
}

test("plan tells an entry to publish from one already listed and from one that is not npm's latest", async () => {
  const state = async (answers, npmRequired) => (await plan(ENTRY, { get: world(answers), npmRequired })).state;
  assert.equal(await state({}, true), 'publish');
  assert.equal(await state({ registry: listed(reversed(ENTRY)) }, true), 'listed');
  assert.equal(await state({ npm: NONE }), 'not-on-npm');
  assert.equal(await state({ latest: OTHER_LATEST }), 'not-latest');
  assert.equal(await state({ latest: OTHER_LATEST, registry: listed() }), 'listed');
});

test("plan fails on npm's latest listed as not the registry's latest, but not in a run meant to publish", async () => {
  const state = async (answers, npmRequired) => (await plan(ENTRY, { get: world(answers), npmRequired })).state;
  for (const registry of [NOT_LATEST, listed(ENTRY, { status: 'active' })]) {
    await assert.rejects(state({ registry }), /which is npm's latest, but not as its own latest/);
    assert.equal(await state({ registry }, true), 'listed');
  }
  assert.equal(await state({ registry: listed() }), 'listed');
  assert.equal(await state({ latest: OTHER_LATEST, registry: NOT_LATEST }), 'listed');
});

for (const [name, answers, message] of [
  ['a version npm does not have', { npm: NONE }, /npm does not have/],
  ['a version npm does not have, though the registry lists it', { npm: NONE, registry: listed() }, /npm does not have/],
  ["a version that is not npm's latest", { latest: OTHER_LATEST }, /npm's latest is 99\.0\.0, not/],
  ["a version that is not npm's latest, though the registry lists it", { latest: OTHER_LATEST, registry: listed() }, /npm's latest is 99\.0\.0, not/],
  ["an error from npm about its latest", { latest: { status: 503, body: null } }, /npm answered 503 for .* latest/],
  ["an npm answer about another package's latest", { latest: { status: 200, body: { ...ON_NPM.body, name: '@other/package' } } }, /did not say .* \(it answered with @other\/package /],
  ["an npm answer about its latest without a version", { latest: { status: 200, body: { ...ON_NPM.body, version: undefined } } }, /did not say which version/],
  ['an npm package without a latest', { latest: NONE }, /did not say which version/],
  ['an npm package that names another server', { npm: { status: 200, body: { ...ON_NPM.body, mcpName: 'io.github.other/server' } } }, /names the server/],
  ['an npm answer about another version', { npm: { status: 200, body: { ...ON_NPM.body, version: '99.0.0' } } }, /npm answered with/],
  ['an error from npm', { npm: { status: 503, body: null } }, /npm answered 503/],
  ['the same version with a changed field', { registry: listed({ ...ENTRY, description: 'Other text.' }) }, /different content \(description\)/],
  ['the same version with one field more', { registry: listed({ ...ENTRY, title: 'Other' }) }, /different content \(title\)/],
  ['the same version with a change deep inside', { registry: listed({ ...ENTRY, packages: [{ ...ENTRY.packages[0], environmentVariables: [] }] }) }, /different content \(packages\)/],
  ['the same version, deprecated', { registry: listed(ENTRY, { status: 'deprecated' }) }, /deprecated, not active/],
  ['the same version, deleted', { registry: listed(ENTRY, { status: 'deleted' }) }, /deleted, not active/],
  ['an error from the registry', { registry: { status: 500, body: null } }, /registry answered 500/],
]) {
  test(`plan fails on ${name}`, () => assert.rejects(plan(ENTRY, { get: world(answers), npmRequired: true }), message));
}

test('readback waits for the entry, past a version not listed yet, a failed read and one not the latest yet', async () => {
  const get = inTurn(NONE, new Error('connection reset'), NOT_LATEST, listed(), NONE);
  assert.equal((await readBack(ENTRY, { get, tries: 9, pause: 0 })).isLatest, true);
  assert.equal(get.reads, 4);
});

for (const [name, get, message, reads] of [
  ['an entry that never appears', inTurn(NONE), /did not show .* in 3 reads \(the version is not listed\)/, 3],
  ['a registry that cannot be read', inTurn(new Error('connection reset')), /in 3 reads \(connection reset\)/, 3],
  ['an entry that never becomes the latest', inTurn(NOT_LATEST), /in 3 reads \(the version is listed, but not as the latest\)/, 3],
  ['an entry stored with different content', inTurn(listed({ ...ENTRY, websiteUrl: 'https://example.com' }), listed()), /different content \(websiteUrl\)/, 1],
]) {
  test(`readback fails on ${name}`, async () => {
    await assert.rejects(readBack(ENTRY, { get, tries: 3, pause: 0 }), message);
    assert.equal(get.reads, reads);
  });
}

test('readback pauses longer each time, up to half a minute', async () => {
  const pauses = [];
  const wait = async (ms) => { pauses.push(ms); };
  await assert.rejects(readBack(ENTRY, { get: inTurn(NONE), wait }), /in 12 reads/);
  assert.deepEqual(pauses, [5_000, 10_000, 20_000, ...Array(8).fill(30_000)]);
});

test('an old version is marked only with that status and that message, and is touched only while active without one', async () => {
  const stands = async (answer) => {
    const asked = [];
    const state = await oldVersion(PKG.mcpName, '0.0.1', 'Use the next one.', async (url) => { asked.push(url); return answer; });
    assert.deepEqual(asked, [LISTING.replace(`/${PKG.version}?`, '/0.0.1?')]);
    return state;
  };
  assert.equal(await stands(listed(ENTRY, { status: 'deprecated', statusMessage: 'Use the next one.' })), 'marked');
  assert.equal(await stands(listed()), 'active');
  assert.equal(await stands(listed(ENTRY, { status: 'active', statusMessage: 'Use the next one.' })), 'other');
  assert.equal(await stands(listed(ENTRY, { status: 'deprecated', statusMessage: 'Other.' })), 'other');
  assert.equal(await stands(listed(ENTRY, { status: 'deprecated' })), 'other');
  assert.equal(await stands(listed(ENTRY, { status: 'deleted' })), 'other');
  assert.equal(await stands(NONE), 'other');
});

test('the command line writes the entry, and refuses an unknown command, option or argument count', () => {
  const dir = mkdtempSync(join(tmpdir(), 'registry-entry-'));
  const run = (...args) => {
    const env = { ...process.env, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '' };
    const { status, stdout, stderr } = spawnSync(process.execPath, [join(ROOT, 'scripts', 'registry-entry.mjs'), ...args], { encoding: 'utf8', env });
    return { status, out: stdout + stderr };
  };
  try {
    const file = join(dir, 'server.json');
    const built = run('build', file);
    assert.equal(built.status, 0, built.out);
    assert.deepEqual(json(file), ENTRY);
    for (const [args, message] of [
      [['publish', file], /usage:/],
      [['plan'], /usage:/],
      [['old', '1.0.0'], /usage:/],
      [['plan', file, '--npm-require'], /Unknown option/],
    ]) {
      const refused = run(...args);
      assert.equal(refused.status, 1, refused.out);
      assert.match(refused.out, message);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
