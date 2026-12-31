// Runs the first commands of README.md as a stranger would: in a new, empty folder, with a home folder
// that holds nothing, against the npm registry. They must end well, print what README.md quotes, and
// take less than a minute together.
//
//   node scripts/first-command.mjs [README.md]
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

/** Only npm, and only packages of this project: a change to README.md must not make this run anything else. */
const KNOWN = [
  /^npm init -y$/,
  /^npm install(?: @attested-intelligence\/[a-z-]+)+$/,
  /^npx @attested-intelligence\/[a-z-]+(?: [\w./-]+)*$/,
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
  const stands = printed.some((_, from) => expected.every((line, i) => printed[from + i] === line));
  if (!stands) {
    const missing = expected.filter((line) => !printed.includes(line));
    found.push(missing.length > 0 ? `not printed: ${missing.map((line) => JSON.stringify(line)).join(', ')}` : 'the quoted lines are printed, but not together and in order');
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
  const env = { PATH: process.env.PATH, HOME: home, LANG: 'C.UTF-8' };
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
  const { commands, expected } = firstCommands(readFileSync(process.argv[2] ?? new URL('../README.md', import.meta.url), 'utf8'));
  const ran = run(commands);
  for (const { command, status, stdout, stderr, seconds } of ran) console.log(`$ ${command}\n${stdout}${status === 0 ? '' : stderr}(${status}, ${seconds.toFixed(1)} s)\n`);
  const found = faults({ expected, ran });
  for (const fault of found) console.log(`FAIL  ${fault}`);
  if (found.length === 0) console.log(`PASS  the first commands of README.md, in ${ran.reduce((sum, one) => sum + one.seconds, 0).toFixed(1)} seconds`);
  process.exitCode = found.length === 0 ? 0 : 1;
}
