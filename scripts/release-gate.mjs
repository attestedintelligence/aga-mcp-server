/**
 * The gate of a release. Before each act of `.github/workflows/release.yml` it looks at who approved the run, asks its
 * rules and signs a receipt. Only then does the act run. Its receipts are the release record.
 *
 *   node release-gate.mjs list <tag>                                      prints the acts that the staged files are for
 *   node release-gate.mjs begin                                           makes the run's ledger and prints its public key
 *   node release-gate.mjs ask <tool> <file> <package> <version> [<tag>]   exit 0: permitted, and the receipt is on disk
 *   node release-gate.mjs record                                          prints the record, a bundle that verifiers read
 *   node release-gate.mjs opened                                          prints what each receipt was about, a line for each
 *
 * The staged files are in /release, or in the folder that RELEASE_FILES names. `ask` also needs two files there:
 * acts.json, which `list` printed before anybody approved, and approvals.json, GitHub's list of the reviews of this run.
 * SCANNED holds the SHA-256 of each file that the maintainer has scanned, as given by whoever started the run.
 *
 * The workflow runs all but `list` in a container without a network, with nothing but those files and a volume of its
 * own. So the gate can stop an act and cannot cause one. It shows what was permitted, not that the act succeeded.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { openLedger, RefusedError } from '@attested-intelligence/aga-mcp-server/ledger';

const REPOSITORY = 'attestedintelligence/aga-mcp-server';
/** The accounts whose approval counts, by number, because a name can pass to another account: attestedintelligence. */
const APPROVERS = [251516328];
const LEDGER = 'release';

const files = process.env.RELEASE_FILES ?? '/release';
const calls = join(homedir(), 'calls');
const read = (name) => readFileSync(join(files, name));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** The rules. All that they look at is in the arguments of the call, so whoever has those can ask the rules again. */
const RULES = {
  // GitHub reports a wait timer that has run out as an approval too, by a bot. After a rejection a new run is needed.
  not_approved: (tool, { reviews }) => !reviews.some((review) => review.state === 'approved'
      && review.environment === 'publish' && APPROVERS.includes(review.id))
    || reviews.some((review) => review.state === 'rejected'),
  // The bytes count too: the gate has read the file itself.
  not_listed: (tool, call) => !call.list.some((act) => act.tool === tool
    && ['file', 'package', 'version', 'tag', 'sha256'].every((member) => act[member] === call[member])),
  // Whether the scan was made, and what it looked for, cannot be seen here. But no other bytes than these get out.
  not_scanned: (tool, { sha256, scanned }) => !scanned.includes(sha256),
  // Neither npm's tag `latest` nor the MCP registry, whose entries cannot be changed, is for a version like 1.0.0-rc.1.
  prerelease: (tool, { version, tag }) => version.includes('-') && tag !== 'rc',
  other_run: (tool, { run }) => run.repository !== REPOSITORY || run.ref !== 'refs/heads/main',
  // GitHub's list does not say for which attempt of a run a review was given, so only the first one can publish.
  second_attempt: (tool, { run }) => run.attempt !== '1',
};

/** The acts of this release, read from the staged files themselves. */
function list(tag) {
  const acts = [];
  for (const file of ['verifier.tgz', 'server.tgz']) {
    if (!existsSync(join(files, file))) continue;
    const archive = read(file);
    const { name, version } = JSON.parse(execFileSync('tar', ['-xzOf', '-', 'package/package.json'], { input: archive }).toString());
    acts.push({ tool: 'npm_publish', file, package: name, version, tag, sha256: sha256(archive) });
  }
  if (existsSync(join(files, 'server.json'))) {
    const entry = read('server.json');
    const { name, version } = JSON.parse(entry.toString());
    acts.push({ tool: 'mcp_registry_publish', file: 'server.json', package: name, version, sha256: sha256(entry) });
  }
  if (acts.length === 0) throw new Error(`${files} holds nothing to publish`);
  return acts;
}

async function ask(tool, file, name, version, tag) {
  const { GITHUB_REPOSITORY: repository, GITHUB_REF: ref, GITHUB_SHA: commit, GITHUB_RUN_ID: id, GITHUB_RUN_ATTEMPT: attempt } = process.env;
  const call = {
    file, package: name, version, ...(tag === undefined ? {} : { tag }), sha256: sha256(read(file)),
    scanned: (process.env.SCANNED ?? '').split(' ').filter(Boolean),
    run: { repository, ref, commit, id, attempt }, list: JSON.parse(read('acts.json').toString()),
    reviews: JSON.parse(read('approvals.json').toString()).flatMap(({ state, comment, user, environments }) => environments.map(
      (environment) => ({ environment: environment.name, state, by: user.login, id: user.id, type: user.type, comment }))),
  };
  // Kept beside the ledger, because a receipt holds only a hash of them.
  const keep = (receiptId) => {
    mkdirSync(calls, { recursive: true });
    writeFileSync(join(calls, `${receiptId}.json`), JSON.stringify(call));
  };
  const ledger = await openLedger(LEDGER, { refuseIf: RULES });
  try {
    await ledger.guard(tool, call, (_, receiptId) => {
      keep(receiptId);
      // `record` prints the ledger's first record, and nothing may go ahead that is not in it. The ledger begins another
      // one when the clock has stepped back, for example.
      if (existsSync(join(ledger.folder, '000002.jsonl'))) throw new Error('the ledger has begun a second record, which the release record would not hold');
    });
  } catch (error) {
    if (error instanceof RefusedError) keep(error.receiptId);
    throw error;
  }
  console.log(`Permitted: ${tool} ${name} ${version}`);
}

/** Runs the command `aga-ledger` of the same package, and gives what it prints. */
function command(...args) {
  const entry = createRequire(import.meta.url).resolve('@attested-intelligence/aga-mcp-server/package.json');
  const program = join(entry, '..', JSON.parse(readFileSync(entry, 'utf8')).bin['aga-ledger']);
  return execFileSync(process.execPath, [program, ...args], { encoding: 'utf8', maxBuffer: 1 << 26 });
}

function record() {
  const file = join(mkdtempSync(join(homedir(), 'record-')), 'record.json');
  command('export', LEDGER, file, '--record', '1');
  return readFileSync(file, 'utf8');
}

const [what, ...args] = process.argv.slice(2);
/** How many words each command takes: at least, at most. */
const words = new Map([['list', [1, 1]], ['begin', [0, 0]], ['ask', [4, 5]], ['record', [0, 0]], ['opened', [0, 0]]]).get(what);
if (words === undefined || args.length < words[0] || args.length > words[1]) {
  console.error('usage: release-gate.mjs list <tag> | begin | ask <tool> <file> <package> <version> [<tag>] | record | opened');
  process.exit(2);
}
try {
  if (what === 'list') console.log(JSON.stringify(list(args[0]), null, 2));
  if (what === 'begin') {
    command('init', LEDGER);
    console.log((await openLedger(LEDGER)).publicKey);
  }
  if (what === 'ask') await ask(...args);
  if (what === 'record') process.stdout.write(record());
  if (what === 'opened') {
    for (const { receipt_id: id } of JSON.parse(record()).receipts) process.stdout.write(command('open', LEDGER, join(calls, `${id}.json`), '--id', id));
  }
} catch (error) {
  console.error(`release gate: ${error.message}${error.cause ? ` (${error.cause.message})` : ''}`);
  process.exitCode = 1;
}
