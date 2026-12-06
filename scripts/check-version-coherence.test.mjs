// Planted-literal tests for scripts/check-version-coherence.mjs. Each case copies the checked
// documents into a temporary directory, plants one stale literal, and requires the check to fail on
// that file and line; the unplanted copy and a historical sentence must pass. Versions are read from
// package.json, so the cases do not go stale at the next release.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = join(ROOT, 'scripts', 'check-version-coherence.mjs');
const DOCS = ['package.json', 'README.md', 'CHANGELOG.md', 'DEPLOYMENT.md', 'THREAT_BOUNDARY.md', 'SECURITY.md',
  'REPRODUCIBILITY.md', 'independent-verifier/package.json', 'independent-verifier/README.md',
  'independent-verifier/CHANGELOG.md', 'independent-verifier/SECURITY.md'];
const RUNTIME_V = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;
const VERIFIER_V = JSON.parse(readFileSync(join(ROOT, 'independent-verifier', 'package.json'), 'utf8')).version;
const STALE = '0.0.1';

function copyRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-'));
  mkdirSync(join(dir, 'independent-verifier'));
  for (const d of DOCS) copyFileSync(join(ROOT, d), join(dir, d));
  return dir;
}
function run(...args) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });
  return { status: r.status, out: r.stdout + r.stderr };
}
function append(dir, doc, text) {
  const p = join(dir, doc);
  const before = readFileSync(p, 'utf8');
  writeFileSync(p, `${before.replace(/\n?$/, '\n')}${text}\n`);
  return before.replace(/\n?$/, '\n').split('\n').length; // 1-based line of the planted text
}

test('the documents as committed agree with package.json', () => {
  const dir = copyRepo();
  try {
    const r = run(dir);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /: 9 documents read/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a historical sentence naming an older version is not a current-version literal', () => {
  const dir = copyRepo();
  try {
    append(dir, 'README.md', `Measured on ${STALE} from npm; since ${STALE} the proxy binds loopback.`);
    assert.equal(run(dir).status, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

for (const [name, doc, text] of [
  ['a runtime install reference', 'README.md', `npx -y @attested-intelligence/aga-mcp-server@${STALE}`],
  ['a verifier reference in the runtime documents', 'README.md', `npx -y @attested-intelligence/aga-verify@${STALE} bundle.json`],
  ['"reference runtime"', 'DEPLOYMENT.md', `Reference runtime ${STALE} evaluates covered calls.`],
  ['"Current runtime release:"', 'REPRODUCIBILITY.md', `Current runtime release: ${STALE}, published long ago.`],
  ['a candidate label naming the current version', 'THREAT_BOUNDARY.md', `The ${RUNTIME_V} candidate bounds a download.`],
  ['a verifier install reference', 'independent-verifier/README.md', `npx @attested-intelligence/aga-verify@${STALE} sample-bundle.json`],
  ['"Current verifier release:"', 'independent-verifier/README.md', `Current verifier release: ${STALE}, published long ago.`],
  ['a runtime reference in the verifier documents', 'independent-verifier/SECURITY.md', `npx -p @attested-intelligence/aga-mcp-server@${STALE} aga-proxy export`],
  ['a verifier candidate label', 'independent-verifier/CHANGELOG.md', `The ${VERIFIER_V} candidate is not yet published.`],
]) {
  test(`a planted stale literal fails: ${name}`, (t) => {
    const dir = copyRepo();
    try {
      const line = append(dir, doc, text);
      const r = run(dir);
      assert.equal(r.status, 1, r.out);
      assert.ok(r.out.includes(`${doc}:${line}:`), `expected ${doc}:${line} in\n${r.out}`);
      t.diagnostic(`exit ${r.status}; ${r.out.split('\n').filter((l) => l.includes(`${doc}:${line}:`)).join(' | ').trim()}`);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
}

for (const doc of ['CHANGELOG.md', 'independent-verifier/CHANGELOG.md']) {
  test(`a changelog whose first numbered heading is not package.json's version fails: ${doc}`, (t) => {
    const dir = copyRepo();
    try {
      const p = join(dir, doc);
      const text = readFileSync(p, 'utf8');
      const i = text.search(/^## \[?\d+\.\d+\.\d+/m);
      assert.ok(i > 0, 'the committed changelog has a numbered heading');
      writeFileSync(p, `${text.slice(0, i)}## 99.0.0 | 2099-01-01\n\n- Planted.\n\n${text.slice(i)}`);
      const r = run(dir);
      assert.equal(r.status, 1, r.out);
      assert.match(r.out, /first numbered heading is 99\.0\.0/);
      t.diagnostic(`exit ${r.status}; ${r.out.split('\n').filter((l) => l.includes('99.0.0')).join(' | ').trim()}`);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
}

test('a missing document is an error, not a pass', () => {
  const dir = copyRepo();
  try {
    rmSync(join(dir, 'SECURITY.md'));
    assert.equal(run(dir).status, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// A minimal ustar writer, so the tarball path is tested on archives built here.
function tgz(entries) {
  const blocks = [];
  for (const [name, text] of entries) {
    const body = Buffer.from(text, 'utf8');
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, 'utf8');
    h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124);
    h.write('00000000000\0', 136);
    h.write('        ', 148);
    h.write('0', 156);
    h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}
function packOf(readmeExtra) {
  const pkg = readFileSync(join(ROOT, 'package.json'), 'utf8');
  return [['package/package.json', pkg],
    ['package/README.md', `${readFileSync(join(ROOT, 'README.md'), 'utf8')}\n${readmeExtra}\n`],
    ['package/CHANGELOG.md', readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8')],
    ['package/dist/index.js', `// @attested-intelligence/aga-mcp-server@${STALE} in code is not a document\n`]];
}

test('a packed tarball: clean passes, a planted literal fails, the peer is checked with --repo', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-tgz-'));
  try {
    const clean = join(dir, 'clean.tgz');
    writeFileSync(clean, tgz(packOf('')));
    let r = run(clean, '--repo', ROOT);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /2 documents read/);

    const planted = join(dir, 'planted.tgz');
    writeFileSync(planted, tgz(packOf(`npx -y @attested-intelligence/aga-mcp-server@${STALE}`)));
    r = run(planted, '--repo', ROOT);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /planted\.tgz:package\/README\.md:\d+: .*says 0\.0\.1/);
    t.diagnostic(`exit ${r.status}; ${r.out.split('\n').filter((l) => l.includes('says 0.0.1')).join(' | ').trim()}`);

    const peer = join(dir, 'peer.tgz');
    writeFileSync(peer, tgz(packOf(`npx -y @attested-intelligence/aga-verify@${STALE} bundle.json`)));
    assert.equal(run(peer, '--repo', ROOT).status, 1);
    r = run(peer);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /not checked/);

    const foreign = join(dir, 'foreign.tgz');
    writeFileSync(foreign, tgz([['package/package.json', '{"name":"other","version":"1.0.0"}'], ['package/README.md', 'x']]));
    assert.equal(run(foreign).status, 2);

    const empty = join(dir, 'empty.tgz');
    writeFileSync(empty, tgz([['package/package.json', readFileSync(join(ROOT, 'package.json'), 'utf8')]]));
    assert.equal(run(empty).status, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a packed tarball: a document below the top level is read, and a planted literal there fails', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-nested-'));
  const nested = (text) => [...packOf(''), ['package/docs/guide/USING.md', `# Using it\n\n${text}\n`]];
  try {
    const clean = join(dir, 'clean.tgz');
    writeFileSync(clean, tgz(nested('Install the version package.json names.')));
    let r = run(clean, '--repo', ROOT);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /3 documents read/);

    const planted = join(dir, 'planted.tgz');
    writeFileSync(planted, tgz(nested(`npx -y @attested-intelligence/aga-mcp-server@${STALE}`)));
    r = run(planted, '--repo', ROOT);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /planted\.tgz:package\/docs\/guide\/USING\.md:3: .*says 0\.0\.1/);
    t.diagnostic(`exit ${r.status}; ${r.out.split('\n').filter((l) => l.includes('says 0.0.1')).join(' | ').trim()}`);

    // A changelog below the top level is read for the literals, not held to the package's version
    // heading; the count shows it was read.
    const deep = join(dir, 'deep-changelog.tgz');
    writeFileSync(deep, tgz([...packOf(''), ['package/docs/vendor/CHANGELOG.md', `# Changelog\n\n## ${STALE} | 2001-01-01\n\n- Old.\n`]]));
    r = run(deep, '--repo', ROOT);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /3 documents read/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
