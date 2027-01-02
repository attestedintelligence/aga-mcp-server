/**
 * Tries the gate of a release: the inputs that it must refuse, then the right ones, and then its record.
 *
 *   node --test scripts/release-gate.test.mjs
 *
 * In ci.yml it runs the gate directly, on two made-up archives. In release.yml, which sets GATE, it runs the gate in its
 * container and on the files that are staged for the release, before anybody is asked to approve them.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, truncateSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { verifySepBundle } from '@attested-intelligence/aga-mcp-server/verify';

const staged = process.env.GATE !== undefined;
const work = mkdtempSync(join(tmpdir(), 'aga-release-gate-'));
const files = staged ? '/tmp/release' : join(work, 'files');
const home = join(work, 'home');
const [program, ...options] = staged ? process.env.GATE.trim().split(/\s+/) : [process.execPath, fileURLToPath(new URL('release-gate.mjs', import.meta.url))];
const RUN = { GITHUB_REPOSITORY: 'attestedintelligence/aga-mcp-server', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: 'a'.repeat(40), GITHUB_RUN_ID: '7', GITHUB_RUN_ATTEMPT: '1' };

function gate(args, env = {}) {
  const { status, stdout, stderr } = spawnSync(program, [...options, ...args], {
    encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home, RELEASE_FILES: files, SCANNED: scanned, ...RUN, ...env },
  });
  return { status, stdout, stderr };
}

const review = (id, login, type, state = 'approved', comment = '', environment = 'publish') => ({ state, comment, environments: [{ name: environment }], user: { login, id, type } });
const OWNER = [251516328, 'attestedintelligence', 'User'];
// As GitHub reported the releases of December 8, 2026: the wait timer stands beside the approval, and it says "approved" too.
const TIMER = review(41898282, 'github-actions[bot]', 'Bot', 'approved', '5 minute wait timer');
const APPROVED = [TIMER, review(...OWNER)];
const reviewed = (reviews) => writeFileSync(join(files, 'approvals.json'), JSON.stringify(reviews));

/** The words with which release.yml asks about an act. */
const wordsOf = ({ tool, file, package: name, version, tag }) => [tool, file, name, version, ...(tag === undefined ? [] : [tag])];
/** What the record has to hold in the end: a decision, a reason, the words of the question and the list, in this order. */
const asked = [];
let acts, key;
/** What the run was given as scanned. A rehearsal is given nothing, since its files are the ones that will be scanned. */
let scanned = process.env.SCANNED ?? '';
const isGiven = scanned !== '';

before(() => {
  if (!staged) {
    mkdirSync(files);
    mkdirSync(home);
    for (const [file, name, version] of [['verifier.tgz', 'aga-verify', '3.0.1'], ['server.tgz', 'aga-mcp-server', '4.1.0']]) {
      mkdirSync(join(work, file, 'package'), { recursive: true });
      writeFileSync(join(work, file, 'package', 'package.json'), JSON.stringify({ name: `@attested-intelligence/${name}`, version }));
      writeFileSync(join(files, file), execFileSync('tar', ['-czf', '-', 'package'], { cwd: join(work, file) }));
    }
    writeFileSync(join(files, 'server.json'), JSON.stringify({ name: 'io.github.attestedintelligence/aga-mcp-server', version: '4.1.0' }));
    const listed = gate(['list', 'latest']);
    assert.equal(listed.status, 0, listed.stderr);
    writeFileSync(join(files, 'acts.json'), listed.stdout);
  }
  acts = JSON.parse(readFileSync(join(files, 'acts.json'), 'utf8'));
  if (!isGiven) scanned = acts.map((act) => act.sha256).join(' ');
  const begun = gate(['begin']);
  assert.equal(begun.status, 0, begun.stderr);
  key = begun.stdout.trim();
  assert.match(key, /^[0-9a-f]{64}$/);
});
after(() => {
  rmSync(join(files, 'approvals.json'), { force: true });
  rmSync(work, { recursive: true, force: true });
});

test('the list names each staged file once, by what is in it', { skip: staged && 'the workflow has printed it' }, () => {
  assert.deepEqual(acts.map(wordsOf), [
    ['npm_publish', 'verifier.tgz', '@attested-intelligence/aga-verify', '3.0.1', 'latest'],
    ['npm_publish', 'server.tgz', '@attested-intelligence/aga-mcp-server', '4.1.0', 'latest'],
    ['mcp_registry_publish', 'server.json', 'io.github.attestedintelligence/aga-mcp-server', '4.1.0'],
  ]);
});

test('the scanned files are the ones on the list, no fewer and no more', { skip: !isGiven && 'a rehearsal' }, () => {
  assert.deepEqual(scanned.split(' ').sort(), acts.map((act) => act.sha256).sort());
});

/** Asks with something wrong, which must be refused for this reason and written down. */
function refused(reason, words, env, list = acts) {
  const { status, stdout, stderr } = gate(['ask', ...words], env);
  assert.deepEqual([status, stdout], [1, ''], stderr);
  assert.match(stderr, new RegExp(`refused \\(${reason}\\)`));
  asked.push(['DENIED', reason, words, list]);
}

for (const [what, reviews] of [
  ['nobody', []],
  ['the wait timer alone', [TIMER]],
  ['another account', [TIMER, review(7, 'someone-else', 'User')]],
  ['another account that has taken the name', [TIMER, review(7, 'attestedintelligence', 'User')]],
  ['the right account for another environment', [TIMER, review(...OWNER, 'approved', '', 'preview')]],
  ['a comment without an approval', [TIMER, review(...OWNER, 'pending', 'later')]],
  ['the right account, which had also rejected the run', [...APPROVED, review(...OWNER, 'rejected')]],
]) test(`approved by ${what}: refused`, () => { reviewed(reviews); refused('not_approved', wordsOf(acts[0])); });

test('an act that is not on the list: refused', () => {
  reviewed(APPROVED);
  const [tool, file, name, version, ...tag] = wordsOf(acts[0]);
  refused('not_listed', [tool, file, name, `${version}-other`, ...tag]);
  refused('not_listed', [tool, file, `${name}-other`, version, ...tag]);
  refused('not_listed', ['npm_unpublish', file, name, version, ...tag]);
  refused('not_listed', tag.length === 0 ? [tool, file, name, version, 'latest'] : [tool, file, name, version]);
});

test('a file with one byte more than the one on the list: refused', () => {
  reviewed(APPROVED);
  const file = join(files, acts[0].file), { size } = statSync(file);
  appendFileSync(file, '\n');
  try { refused('not_listed', wordsOf(acts[0])); } finally { truncateSync(file, size); }
});

test('a file that was not scanned: refused', () => {
  reviewed(APPROVED);
  const others = acts.slice(1).map((act) => act.sha256);
  for (const given of ['', ['0'.repeat(64), ...others].join(' '), `0${acts[0].sha256}`]) refused('not_scanned', wordsOf(acts[0]), { SCANNED: given });
});

test('a release candidate under the tag latest, or for the MCP registry: refused', () => {
  reviewed(APPROVED);
  const file = join(files, 'acts.json'), listed = readFileSync(file), { tag, ...untagged } = { ...acts[0], version: '9.9.9-rc.1' };
  const candidates = [{ ...untagged, tag: 'latest' }, { ...untagged, tool: 'mcp_registry_publish' }];
  writeFileSync(file, JSON.stringify(candidates));
  try { for (const act of candidates) refused('prerelease', wordsOf(act), {}, candidates); } finally { writeFileSync(file, listed); }
});

test('a run of another branch, or of another repository: refused', () => {
  reviewed(APPROVED);
  refused('other_run', wordsOf(acts[0]), { GITHUB_REF: 'refs/heads/other' });
  refused('other_run', wordsOf(acts[0]), { GITHUB_REPOSITORY: 'someone-else/aga-mcp-server' });
});

test('a second attempt of the run: refused', () => {
  reviewed(APPROVED);
  refused('second_attempt', wordsOf(acts[0]), { GITHUB_RUN_ATTEMPT: '2' });
});

test('without the list of reviews nothing is asked, and nothing is permitted', () => {
  rmSync(join(files, 'approvals.json'), { force: true });
  assert.equal(gate(['ask', ...wordsOf(acts[0])]).status, 1);
});

test('a word too few, a word too many and an unknown command are a wrong use', () => {
  for (const words of [[], ['ask', 'npm_publish'], ['ask', ...wordsOf(acts[0]), 'more', 'more'], ['toString']]) assert.equal(gate(words).status, 2);
});

test('each act of the list, approved: permitted', () => {
  reviewed(APPROVED);
  for (const act of acts) {
    const { status, stdout, stderr } = gate(['ask', ...wordsOf(act)]);
    assert.equal(status, 0, stderr);
    assert.equal(stdout, `Permitted: ${act.tool} ${act.package} ${act.version}\n`);
    asked.push(['PERMITTED', 'allowed', wordsOf(act), acts]);
  }
});

test('the record holds all of it in this order, under the key that was printed, and each receipt can be opened', () => {
  const printed = gate(['record']);
  assert.equal(printed.status, 0, printed.stderr);
  const bundle = JSON.parse(printed.stdout);
  const { verdict, issuerVerified } = verifySepBundle(bundle, key);
  assert.deepEqual([verdict, issuerVerified], ['VERIFIED', true]);
  assert.deepEqual(bundle.receipts.map(({ decision, reason, tool_name: tool }) => [decision, reason, tool]), asked.map(([decision, reason, [tool]]) => [decision, reason, tool]));

  const opened = gate(['opened']);
  assert.equal(opened.status, 0, opened.stderr);
  const lines = opened.stdout.trimEnd().split('\n').map((line) => JSON.parse(line));
  assert.equal(lines.length, asked.length);
  lines.forEach((line, i) => {
    const receipt = bundle.receipts[i], [, , [, file, name, version, tag], list] = asked[i], call = JSON.parse(line.arguments);
    assert.equal(line.receipt_id, receipt.receipt_id);
    assert.equal(createHmac('sha256', Buffer.from(line.arguments_key, 'hex')).update(line.arguments).digest('hex'), receipt.arguments_hash);
    assert.deepEqual([call.file, call.package, call.version, call.tag], [file, name, version, tag]);
    assert.deepEqual([call.run.commit, call.run.id, call.list], [RUN.GITHUB_SHA, RUN.GITHUB_RUN_ID, list]);
  });
  const { run, reviews, scanned: given } = JSON.parse(lines.at(-1).arguments);
  assert.deepEqual(given, scanned.split(' '));
  assert.equal(run.attempt, '1');
  assert.deepEqual(reviews.map(({ by, id, type, state }) => [by, id, type, state]), [['github-actions[bot]', 41898282, 'Bot', 'approved'], ['attestedintelligence', 251516328, 'User', 'approved']]);
});

test('once the ledger has begun a second record nothing goes ahead, and the release record holds all that did', { skip: staged && 'the ledger is in the container' }, () => {
  const receipts = () => {
    const { status, stdout, stderr } = gate(['record']);
    assert.equal(status, 0, stderr);
    return JSON.parse(stdout).receipts;
  };
  const went = receipts();
  assert.equal(went.length, asked.length);
  writeFileSync(join(home, '.aga-ledger', 'release', '000002.jsonl'), '');
  const { status, stdout, stderr } = gate(['ask', ...wordsOf(acts[0])]);
  assert.deepEqual([status, stdout], [1, '']);
  assert.match(stderr, /has begun a second record/);
  assert.deepEqual(receipts(), went);
});
