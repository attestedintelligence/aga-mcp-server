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
const DOCS = ['package.json', 'README.md', 'CHANGELOG.md', 'SPEC.md', 'LIMITS.md', 'SECURITY.md',
  'docs/USING.md', 'docs/CHECK-A-RELEASE.md', 'independent-verifier/package.json', 'independent-verifier/README.md',
  'independent-verifier/CHANGELOG.md'];
const RUNTIME_V = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;
const VERIFIER_V = JSON.parse(readFileSync(join(ROOT, 'independent-verifier', 'package.json'), 'utf8')).version;
const STALE = '0.0.1';

function copyRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-'));
  mkdirSync(join(dir, 'independent-verifier'));
  mkdirSync(join(dir, 'docs'));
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
  ['"reference runtime"', 'docs/USING.md', `Reference runtime ${STALE} evaluates covered calls.`],
  ['"Current runtime release:"', 'docs/CHECK-A-RELEASE.md', `Current runtime release: ${STALE}, published long ago.`],
  ['a candidate label naming the current version', 'LIMITS.md', `The ${RUNTIME_V} candidate bounds a download.`],
  ['a verifier install reference', 'independent-verifier/README.md', `npx @attested-intelligence/aga-verify@${STALE} sample-bundle.json`],
  ['"Current verifier release:"', 'independent-verifier/README.md', `Current verifier release: ${STALE}, published long ago.`],
  ['a runtime reference in the verifier documents', 'independent-verifier/README.md', `npx -p @attested-intelligence/aga-mcp-server@${STALE} aga-proxy export`],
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

test('a release candidate is read whole in the changelog', () => {
  const dir = copyRepo();
  try {
    const candidate = `${RUNTIME_V}-rc.1`, pack = join(dir, 'package.json'), log = join(dir, 'CHANGELOG.md');
    writeFileSync(pack, readFileSync(pack, 'utf8').replace(`"version": "${RUNTIME_V}"`, `"version": "${candidate}"`));
    assert.match(run(dir).out, new RegExp(`first numbered heading is ${RUNTIME_V.replaceAll('.', '\\.')}, `)); // the control: no heading for it yet
    const text = readFileSync(log, 'utf8'), i = text.search(/^## \[?\d+\.\d+\.\d+/m);
    writeFileSync(log, `${text.slice(0, i)}## ${candidate} (released 2099-01-01)\n\n- Planted.\n\n${text.slice(i)}`);
    assert.doesNotMatch(run(dir).out, /first numbered heading/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a missing document is an error, not a pass', () => {
  const dir = copyRepo();
  try {
    rmSync(join(dir, 'SECURITY.md'));
    assert.equal(run(dir).status, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// A minimal ustar writer, so the tarball path is tested on archives built here. An entry is
// [name, text] or [name, text, type]; the type defaults to '0', a regular file.
function tar(entries) {
  const blocks = [];
  for (const [name, text, type = '0'] of entries) {
    const body = Buffer.from(text, 'utf8');
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, 'utf8');
    h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124);
    h.write('00000000000\0', 136);
    h.write('        ', 148);
    h.write(type, 156);
    h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
const tgz = (entries) => gzipSync(tar(entries));
// A PAX 'x' entry whose path record names the next entry, as node-tar writes for a long name.
function paxPath(path) {
  const rec = ` path=${path}\n`;
  // The record's length counts its own digits.
  let digits = String(rec.length).length;
  let n = rec.length + digits;
  if (String(n).length !== digits) { digits = String(n).length; n = rec.length + digits; }
  return ['PaxHeader/entry', `${n}${rec}`, 'x'];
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

/** A document's text on the release day: the date and every place in double square brackets filled. */
const onTheDay = (s, date = '2026-12-31') => s.replaceAll('YYYY-MM-DD', date).replace(/\[\[.*?\]\]/g, '1');

test('a packed tarball with --release: a release-date placeholder fails, a filled date passes', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-release-'));
  try {
    // The committed documents may hold placeholders until the release day: fill them, then plant one
    // line in another wording, so the failure can only come from the planted line.
    const fill = (entries) => entries.map(([p, s]) => [p, onTheDay(s)]);
    const held = join(dir, 'held.tgz');
    const planted = fill(packOf('')).map(([p, s]) => [p, p === 'package/README.md' ? `${s}## Notes | YYYY-MM-DD\n` : s]);
    writeFileSync(held, tgz(planted));
    let r = run(held, '--repo', ROOT, '--release');
    assert.equal(r.status, 1, r.out);
    const hits = r.out.split('\n').filter((l) => l.includes('placeholder'));
    assert.equal(hits.length, 1, r.out);
    const readme = planted.find(([p]) => p === 'package/README.md')[1];
    const line = readme.split('\n').indexOf('## Notes | YYYY-MM-DD') + 1;
    assert.ok(line > 0);
    assert.match(hits[0], new RegExp(`held\\.tgz:package/README\\.md:${line}: the release date is still the placeholder`));
    t.diagnostic(`exit ${r.status}; ${r.out.split('\n').filter((l) => l.includes('placeholder')).join(' | ').trim()}`);
    assert.equal(run(held, '--repo', ROOT).status, 0, 'without --release the placeholder is not checked');
    for (const [file, place] of [['README.md', '[[MEDIAN]]'], ['CHANGELOG.md', '[[the slowest [ms] of all]]']]) {
      const unfilled = join(dir, 'unfilled.tgz');
      const pack = fill(packOf(''));
      assert.ok(pack.some(([p]) => p === `package/${file}`), file);
      writeFileSync(unfilled, tgz(pack.map(([p, s]) => [p, p === `package/${file}` ? `${s}It takes ${place} ms.\n` : s])));
      r = run(unfilled, '--repo', ROOT, '--release');
      assert.equal(r.status, 1, r.out);
      const said = r.out.split('\n').filter((l) => l.includes('that nobody has filled'));
      assert.equal(said.length, 1, r.out);
      assert.ok(said[0].includes(`package/${file}:`) && said[0].includes(`: ${place} is a placeholder`), said[0]);
    }
    const dated = join(dir, 'dated.tgz');
    writeFileSync(dated, tgz(fill(packOf('## Notes (released 2026-12-31)'))));
    r = run(dated, '--repo', ROOT, '--release');
    assert.equal(r.status, 0, r.out);
    assert.equal(run(ROOT, '--release').status, 2);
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

// Each case below fails if the part of the reader it names is reverted.
test('a packed tarball: the package changelog, long names, links and damaged archives', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-edge-'));
  const write = (file, buf) => { const p = join(dir, file); writeFileSync(p, buf); return p; };
  const withoutChangelog = () => packOf('').filter(([n]) => n !== 'package/CHANGELOG.md');
  const stale = `# Changelog\n\n## ${STALE} | 2001-01-01\n\n- Old.\n`;
  try {
    // The package's own changelog is held to its first numbered heading in a tarball too.
    let r = run(write('heading.tgz', tgz([...withoutChangelog(), ['package/CHANGELOG.md', stale]])), '--repo', ROOT);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /heading\.tgz:package\/CHANGELOG\.md:3: first numbered heading is 0\.0\.1/);
    t.diagnostic(`own changelog: exit ${r.status}`);

    // The same rule whatever the case of the file name.
    r = run(write('lower.tgz', tgz([...withoutChangelog(), ['package/changelog.md', stale]])), '--repo', ROOT);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /first numbered heading is 0\.0\.1/);

    // A changelog deeper in the tarball is not the package's own, even when a directory name ends in ":package".
    r = run(write('colon.tgz', tgz([...packOf(''), ['package/docs/x:package/CHANGELOG.md', stale]])), '--repo', ROOT);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /3 documents read/);

    // No package changelog: a read error, not a pass.
    r = run(write('nochangelog.tgz', tgz(withoutChangelog())), '--repo', ROOT);
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /no package\/CHANGELOG\.md/);

    // A long name carried in a PAX header, whose ustar name is cut short of ".md", is read.
    const long = `package/docs/${'d'.repeat(120)}/GUIDE.md`;
    const pax = (text) => tgz([...packOf(''), paxPath(long), [long.slice(0, 99), `# Guide\n\n${text}\n`]]);
    r = run(write('pax-clean.tgz', pax('Install the version package.json names.')), '--repo', ROOT);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /3 documents read/);
    r = run(write('pax-planted.tgz', pax(`npx -y @attested-intelligence/aga-mcp-server@${STALE}`)), '--repo', ROOT);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, new RegExp(`pax-planted\\.tgz:${long}:3: .*says 0\\.0\\.1`));
    t.diagnostic(`PAX name: exit ${r.status}`);

    // A document stored as a link cannot be read, so it is refused.
    r = run(write('link.tgz', tgz([...packOf(''), ['package/docs/LINK.md', '', '2']])), '--repo', ROOT);
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /as a link/);

    // A truncated archive is a read error, even when its first entries were read.
    const whole = tar(packOf(''));
    r = run(write('truncated.tgz', gzipSync(whole.subarray(0, 700))), '--repo', ROOT);
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /truncated/);
    // Control: the same archive whole passes.
    assert.equal(run(write('whole.tgz', gzipSync(whole)), '--repo', ROOT).status, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('--release: every "(released ...)" is a calendar date, and the package gives its own version one date', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-dates-'));
  const fill = (entries, date = '2026-12-31') => entries.map(([p, s]) => [p, onTheDay(s, date)]);
  try {
    // Control: every placeholder filled with one real date passes.
    const good = join(dir, 'good.tgz');
    writeFileSync(good, tgz(fill(packOf(''))));
    assert.equal(run(good, '--repo', ROOT, '--release').status, 0);
    for (const [label, bad] of [['a half-filled date', '2026-12-DD'], ['a word', 'TBD'], ['a date that does not exist', '2026-02-30']]) {
      const p = join(dir, 'bad.tgz');
      writeFileSync(p, tgz(fill(packOf(`Version ${RUNTIME_V} (released ${bad}) notes.`))));
      const r = run(p, '--repo', ROOT, '--release');
      assert.equal(r.status, 1, `${label}: ${r.out}`);
      assert.ok(r.out.includes(`"(released ${bad})" is not a calendar date`), `${label}: ${r.out}`);
      t.diagnostic(`${label}: exit ${r.status}`);
    }
    // A fill that capitalized the word or left nothing after it is still read.
    for (const [label, line, shown] of [
      ['a capitalized "(Released"', `Version ${RUNTIME_V} (Released 2026-02-30) notes.`, '(released 2026-02-30)'],
      ['nothing after "released"', `Version ${RUNTIME_V} (released) notes.`, '(released)'],
    ]) {
      const p = join(dir, 'bad.tgz');
      writeFileSync(p, tgz(fill(packOf(line))));
      const r = run(p, '--repo', ROOT, '--release');
      assert.equal(r.status, 1, `${label}: ${r.out}`);
      assert.ok(r.out.includes(`"${shown}" is not a calendar date`), `${label}: ${r.out}`);
    }
    // The tail of a longer dotted number is not this version: 1.<version> with another date passes.
    const longer = join(dir, 'longer.tgz');
    writeFileSync(longer, tgz(fill(packOf(`Version 1.${RUNTIME_V} (released 2099-01-02) notes.`))));
    assert.equal(run(longer, '--repo', ROOT, '--release').status, 0, 'a longer version is another version');
    // A second date for this version; 2099-01-01 is a date no release of this package can have, so
    // the plant differs from the real date once the documents are filled.
    const two = join(dir, 'two.tgz');
    writeFileSync(two, tgz(fill(packOf(`Version ${RUNTIME_V} (released 2099-01-01) notes.`))));
    const r = run(two, '--repo', ROOT, '--release');
    assert.equal(r.status, 1, r.out);
    assert.ok(r.out.includes(`${RUNTIME_V} is given more than one release date`), r.out);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('--repo whose value begins with "-" is a usage error, so --release is never taken as the path', () => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-repo-'));
  try {
    const p = join(dir, 'p.tgz');
    writeFileSync(p, tgz(packOf('')));
    // The message is asserted, not only the exit code: before this refusal, both lists also exited 2,
    // for other reasons (no such repository "--release"; an unknown option).
    for (const args of [['--repo', '--release'], ['--repo']]) {
      const r = run(p, ...args);
      assert.equal(r.status, 2, r.out);
      assert.ok(r.out.includes('--repo needs a repository root'), `${args.join(' ')}: ${r.out}`);
    }
    assert.equal(run(p, '--repo', ROOT).status, 0, 'control');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a tarball entry of a type the reader does not know is refused, not skipped', () => {
  const dir = mkdtempSync(join(tmpdir(), 'coherence-type-'));
  try {
    const p = join(dir, 'p.tgz');
    writeFileSync(p, tgz([...packOf(''), ['package/NOTES.md', `npx -y @attested-intelligence/aga-mcp-server@${STALE}`, '7']]));
    const r = run(p, '--repo', ROOT);
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /has type "7", which this check does not read/);
    writeFileSync(p, tgz([...packOf(''), ['package/docs/', '', '5']]));
    assert.equal(run(p, '--repo', ROOT).status, 0, 'a directory entry is read past (control)');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
