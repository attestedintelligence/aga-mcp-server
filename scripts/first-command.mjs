// Runs the first commands of README.md as a stranger would: in a new, empty folder, with a home folder
// that holds nothing, against the npm registry. They must end well, print what README.md quotes right
// after one line with a version, and take less than a minute together.
//
//   node scripts/first-command.mjs             the page as it stands
//   node scripts/first-command.mjs --planted   the page with one quoted line changed: passes if exactly
//                                              that line is reported
//
// scripts/readme-examples.test.mjs runs every example of README.md too, but on the packages built from
// the checkout and without npm. This one asks whether the published ones do what the page promises.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

export const LIMIT_SECONDS = 60;

/** Only npm, and only this repository's two packages: a change to README.md must not make this run anything else. */
const KNOWN = [
  /^npm init -y$/,
  /^npm install(?: @attested-intelligence\/(?:aga-mcp-server|aga-verify))+$/,
  /^npx @attested-intelligence\/(?:aga-mcp-server|aga-verify)(?: [\w./-]+)*$/,
];

/** The commands of the first `sh` block, and the lines of the `text` block that follows it. */
export function firstCommands(readme) {
  const blocks = [...readme.replace(/\r\n/g, '\n').matchAll(/^```(\w+)\n([\s\S]*?)\n```$/gm)];
  const at = blocks.findIndex(([, language]) => language === 'sh');
  if (at < 0) throw new Error('README.md has no sh block');
  if (blocks[at + 1]?.[1] !== 'text') throw new Error('no text block with the expected output follows the first sh block');
  const commands = blocks[at][2].split('\n');
  const strange = commands.filter((command) => !KNOWN.some((form) => form.test(command)));
  if (strange.length > 0) throw new Error(`not a command that this check runs: ${strange.join(' | ')}`);
  if (!commands.at(-1).startsWith('npx ')) throw new Error('the last of the first commands does not check anything');
  return { commands, expected: blocks[at + 1][2].split('\n') };
}

/** What is wrong with the run, in words. An empty list is a pass. */
export function faults({ expected, ran }) {
  const found = ran.filter(({ status }) => status !== 0).map(({ command, status }) => `\`${command}\` ended with ${status}`);
  if (found.length > 0) return found;
  const printed = ran.at(-1).stdout.replace(/\r\n/g, '\n').split('\n');
  const from = printed.findIndex((_, at) => expected.every((line, i) => printed[at + i] === line));
  if (from < 0) {
    const missing = expected.filter((line) => !printed.includes(line));
    found.push(missing.length > 0 ? `not printed: ${missing.map((line) => JSON.stringify(line)).join(', ')}` : 'the quoted lines are printed, but not together and in order');
  } else {
    const before = printed.slice(0, from).filter((line) => line.trim() !== '');
    if (before.length !== 1 || !/\d+\.\d+\.\d+/.test(before[0])) found.push(`before the quoted lines stands not one line with a version, but ${JSON.stringify(before)}`);
  }
  const seconds = ran.reduce((sum, one) => sum + one.seconds, 0);
  if (seconds >= LIMIT_SECONDS) found.push(`it took ${seconds.toFixed(1)} seconds, and the limit is ${LIMIT_SECONDS}`);
  return found;
}

function run(commands) {
  const place = mkdtempSync(join(tmpdir(), 'first-command-'));
  const home = join(place, 'home'), project = join(place, 'project');
  mkdirSync(home);
  mkdirSync(project);
  // Nothing of this computer's npm settings, cache or account, as on one that never saw these packages.
  const env = { PATH: process.env.PATH, HOME: home, LANG: 'C.UTF-8', NPM_CONFIG_GLOBALCONFIG: join(home, 'none') };
  const ran = [];
  try {
    for (const command of commands) {
      const from = performance.now();
      const { status, signal, error, stdout, stderr } = spawnSync('bash', ['--noprofile', '--norc', '-c', command], { cwd: project, env, encoding: 'utf8', timeout: 2 * LIMIT_SECONDS * 1000 });
      ran.push({ command, status: status ?? signal ?? error?.code ?? 'no status', stdout: stdout ?? '', stderr: stderr ?? '', seconds: (performance.now() - from) / 1000 });
      if (status !== 0) break;
    }
  } finally {
    rmSync(place, { recursive: true, force: true });
  }
  return ran;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const isPlanted = process.argv[2] === '--planted';
  const { commands, expected } = firstCommands(readFileSync(new URL('../README.md', import.meta.url), 'utf8'));
  if (isPlanted) expected.push(`${expected.pop()} (planted)`);
  const ran = run(commands);
  for (const { command, status, stdout, stderr, seconds } of ran) console.log(`$ ${command}\n${stdout}${status === 0 ? '' : stderr}(${status}, ${seconds.toFixed(1)} s)\n`);
  const found = faults({ expected, ran });
  for (const fault of found) console.log(`FAIL  ${fault}`);
  if (found.length === 0) console.log(`PASS  the first commands of README.md, in ${ran.reduce((sum, one) => sum + one.seconds, 0).toFixed(1)} seconds`);
  const wanted = isPlanted ? [`not printed: ${JSON.stringify(expected.at(-1))}`] : [];
  const isAsWanted = JSON.stringify(found) === JSON.stringify(wanted);
  if (isPlanted) console.log(isAsWanted ? 'as it should be: the planted line was reported, and nothing else' : 'WRONG: the planted line, and only it, should have been reported');
  process.exitCode = isAsWanted ? 0 : 1;
}
