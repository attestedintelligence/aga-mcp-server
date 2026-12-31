// The examples of README.md, run as a reader would run them, against this checkout's built packages
// and the sample bundle that the verifier package ships. Nothing here reaches the network, and npm
// and npx are never started.
//
// How README.md is read:
//   - A `sh` block holds commands, one on a line. Five kinds are known, and any other is a failure:
//       npm init -y                 not run. The project folder is new and empty.
//       npm install <package> ...   not run. Each name must be a package of this repository. The
//                                   package is then put into a new project folder from this checkout:
//                                   aga-verify as a copy of the files its package.json ships,
//                                   aga-mcp-server as a link, so that its dependencies resolve.
//       npx [--no] <command> <arguments>
//                                   run as node on the `bin` file of a package that an earlier line
//                                   installed. A scoped package name stands for its command.
//       node -e "<script>"          run. It makes the changed copy of the sample: every .json file it
//                                   writes must be the shipped sample with exactly one byte changed.
//       node <name>.mjs             the `js` block above it is saved under that name and run.
//   - Every .json file that an npx or a `node <name>.mjs` line writes must be VERIFIED by the built
//     aga-verify. All commands have one new, empty home folder.
//   - A `text` block after a `sh` block quotes output of that block's last command: its lines must
//     stand in that command's standard output as whole lines, together and in order. The command must
//     exit 1 if the quoted lines hold OVERALL: FAILED. Every other command must exit 0.
//   - The `jsonc` block must be, without its comment lines, the third receipt of the shipped sample,
//     member for member.
// Each control plants one wrong expectation or one wrong command in a copy of the README's text, and
// the same reading must report it.
//
// Needs `npm ci` and `npm run build` at the root, and `npm run build` in independent-verifier/.
// Run: node --test scripts/readme-examples.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, rmSync, symlinkSync,
  unlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERIFIER = join(ROOT, 'independent-verifier');
const README = readFileSync(join(ROOT, 'README.md'), 'utf8');
const SAMPLE = join(VERIFIER, 'example-bundle.json');
const BUILT = [join(ROOT, 'dist', 'sep', 'index.js'), join(VERIFIER, 'dist', 'aga-verify.mjs')];
const manifest = (dir) => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
// The two packages this repository publishes: name, and the folder it is packed from.
const PACKAGES = new Map([ROOT, VERIFIER].map((dir) => [manifest(dir).name, dir]));

/** The fenced code blocks of a Markdown text, in order: its language, its text and its first line. */
function blocks(markdown) {
  const found = [];
  let open = null;
  markdown.split(/\r?\n/).forEach((line, i) => {
    const fence = /^```(\w*)\s*$/.exec(line);
    if (open === null) {
      if (fence) open = { lang: fence[1], lines: [], line: i + 1 };
    } else if (fence && fence[1] === '') {
      found.push({ lang: open.lang, text: open.lines.join('\n'), line: open.line });
      open = null;
    } else open.lines.push(line);
  });
  assert.equal(open, null, 'README.md ends inside a code block');
  return found;
}

/** What `npm install <name>` gives the project, taken from this checkout and never from the registry. */
function install(project, name) {
  const from = PACKAGES.get(name);
  const to = join(project.dir, 'node_modules', ...name.split('/'));
  if (existsSync(to)) return;
  mkdirSync(dirname(to), { recursive: true });
  const pkg = manifest(from);
  if (Object.keys(pkg.dependencies ?? {}).length > 0) {
    // A link, as `npm link` makes one: the package's own imports then resolve from this checkout.
    symlinkSync(from, to, 'junction');
    project.links.push(to);
  } else {
    // A copy of what the package ships and nothing else, so that a file missing from `files` is missed.
    mkdirSync(to);
    for (const entry of ['package.json', ...pkg.files].map((e) => e.replace(/\/+$/, ''))) {
      if (existsSync(join(from, entry))) cpSync(join(from, entry), join(to, entry), { recursive: true });
    }
  }
  project.installed.push(to);
}

function node(project, args) {
  const env = { ...process.env, HOME: project.home, USERPROFILE: project.home };
  const r = spawnSync(process.execPath, args, { cwd: project.dir, env, encoding: 'utf8', timeout: 60_000 });
  return { status: r.status, stdout: String(r.stdout ?? '').replace(/\r\n/g, '\n'), stderr: String(r.stderr ?? '') };
}

/**
 * Runs one command line of the README in the project. Returns what it exited with and printed, null
 * for a line that is checked and not run, or a sentence that says why the line cannot be run.
 */
function execute(project, command, script) {
  let m;
  if (command === 'npm init -y') return null;
  if ((m = /^npm install((?: \S+)+)$/.exec(command))) {
    const names = m[1].trim().split(' ');
    const unknown = names.filter((name) => !PACKAGES.has(name));
    if (unknown.length > 0) return `${unknown.join(', ')}: not a package of this repository, named as its package.json names it`;
    for (const name of names) install(project, name);
    return null;
  }
  if ((m = /^npx(?: --no)? (\S+)((?: \S+)*)$/.exec(command))) {
    const bins = project.installed.map((dir) => [dir, manifest(dir)])
      .map(([dir, pkg]) => [dir, pkg.bin?.[pkg.name === m[1] ? m[1].split('/').pop() : m[1]]])
      .filter(([, file]) => typeof file === 'string');
    if (bins.length !== 1) return `${bins.length} of the packages installed by the lines above have a command named ${m[1]}`;
    const args = m[2].trim() === '' ? [] : m[2].trim().split(' ');
    if (args.some((arg) => /["'`$\\*?<>|&;]/.test(arg))) return 'an argument that a shell would read as something else';
    return node(project, [join(...bins[0]), ...args]);
  }
  // No character between the quotation marks that sh, cmd.exe or PowerShell would change.
  if ((m = /^node -e "([^"`$\\!%]*)"$/.exec(command))) return node(project, ['-e', m[1]]);
  if ((m = /^node ([\w-]+\.mjs)$/.exec(command))) {
    if (script === null) return 'no js block above it to save under that name';
    writeFileSync(join(project.dir, m[1]), `${script}\n`);
    return node(project, [m[1]]);
  }
  return 'a command this test cannot run';
}

/** What is wrong with the receipt the README shows; nothing, if it is the third receipt of the shipped sample. */
function receiptProblems(block, at) {
  let receipt;
  try {
    receipt = JSON.parse(block.text.split('\n').filter((line) => !/^\s*\/\//.test(line)).join('\n'));
  } catch (e) {
    return [`${at}: without its comment lines the receipt is not JSON: ${e.message}`];
  }
  const shipped = JSON.parse(readFileSync(SAMPLE, 'utf8')).receipts;
  return JSON.stringify(shipped[2]) === JSON.stringify(receipt) ? []
    : [`${at}: the receipt is not the third receipt of independent-verifier/example-bundle.json, member for member`];
}

/** What is wrong with a .json file that a command wrote. */
function writtenProblems(project, command, file, at) {
  const path = join(project.dir, file);
  if (command.startsWith('node -e ')) {
    const copy = readFileSync(path), sample = readFileSync(SAMPLE);
    if (copy.length !== sample.length) return [`${at}: ${file} has ${copy.length} bytes and the shipped sample ${sample.length}`];
    const changed = copy.reduce((n, byte, i) => n + (byte === sample[i] ? 0 : 1), 0);
    return changed === 1 ? [] : [`${at}: ${file} differs from the shipped sample in ${changed} bytes, not in one`];
  }
  const r = node(project, [BUILT[1], path]);
  return r.status === 0 ? []
    : [`${at}: aga-verify does not verify ${file}, which \`${command}\` wrote (exit ${r.status})\n${r.stdout}${r.stderr}`];
}

function remove(project) {
  // A link is taken away as a link, before anything is deleted, so that nothing is deleted through it.
  for (const link of project.links) {
    try { unlinkSync(link); } catch { rmdirSync(link); }
  }
  rmSync(project.dir, { recursive: true, force: true });
  rmSync(project.home, { recursive: true, force: true });
}

/**
 * Reads a README text as the head of this file says, in a new project folder. Returns what did not
 * hold, each as a sentence, and how much was run.
 */
function examples(markdown) {
  for (const file of BUILT) {
    assert.ok(existsSync(file), `${file} is missing: run "npm run build" at the root and in independent-verifier/`);
  }
  const project = {
    dir: mkdtempSync(join(tmpdir(), 'readme-examples-')), home: mkdtempSync(join(tmpdir(), 'readme-home-')), links: [], installed: [],
  };
  const jsonFiles = () => readdirSync(project.dir).filter((name) => name.endsWith('.json'));
  const problems = [];
  const ran = { commands: 0, outputs: 0, receipts: 0 };
  try {
    const list = blocks(markdown);
    let script = null; // the js block last seen, for the next `node <name>.mjs`
    list.forEach((block, i) => {
      const at = `README.md:${block.line}`;
      if (block.lang === 'js') { script = block.text; return; }
      if (block.lang === 'jsonc') { ran.receipts++; problems.push(...receiptProblems(block, at)); return; }
      if (block.lang === 'text') {
        if (list[i - 1]?.lang !== 'sh') problems.push(`${at}: an output block that follows no command block`);
        return;
      }
      if (block.lang !== 'sh') { problems.push(`${at}: a code block of a kind this test does not know: "${block.lang}"`); return; }
      const commands = block.text.split('\n').map((line) => line.trim()).filter((line) => line !== '');
      const quoted = list[i + 1]?.lang === 'text' ? list[i + 1].text.replace(/\s+$/, '') : null;
      commands.forEach((command, n) => {
        const output = n === commands.length - 1 ? quoted : null;
        const before = jsonFiles();
        const result = execute(project, command, script);
        if (typeof result === 'string') { problems.push(`${at}: \`${command}\`: ${result}`); return; }
        if (result === null) {
          if (output !== null) problems.push(`${at}: output is quoted for \`${command}\`, which this test does not run`);
          return;
        }
        ran.commands++;
        const said = `\n--- standard output\n${result.stdout}--- standard error\n${result.stderr}`;
        const exit = output !== null && /^OVERALL: FAILED/m.test(output) ? 1 : 0;
        if (result.status !== exit) problems.push(`${at}: \`${command}\` exited ${result.status}, not ${exit}${said}`);
        if (output !== null) {
          ran.outputs++;
          if (!`\n${result.stdout}\n`.includes(`\n${output}\n`)) {
            problems.push(`${at}: \`${command}\` does not print the lines the README quotes${said}`);
          }
        }
        for (const file of jsonFiles().filter((name) => !before.includes(name))) {
          problems.push(...writtenProblems(project, command, file, at));
        }
      });
    });
  } finally {
    remove(project);
  }
  return { problems, ran };
}

test('README.md: every command, the receipt and the code block do what the README says', () => {
  const { problems, ran } = examples(README);
  assert.deepEqual(problems, []);
  // Not a pass for want of anything to run: the sample and its changed copy are checked, a ledger is
  // made, the code block is run and its record exported, three outputs are compared and the receipt is.
  assert.ok(ran.commands >= 6 && ran.outputs >= 3 && ran.receipts >= 1, `too little was run: ${JSON.stringify(ran)}`);
});

/** Section 10 of docs/USING.md as a README would hold it: its program, the line that starts it, and what that prints. */
function inMemory(guide) {
  const section = guide.replaceAll('\r\n', '\n').split('\n## 10. Signing in memory\n')[1].split('\n## ')[0];
  const [program] = blocks(section).filter((block) => block.lang === 'js');
  const [, command, printed] = /`(node memory\.mjs)` prints `([^`]+)`/.exec(section);
  assert.match(section, /Save this as `memory\.mjs`/);
  const fenced = (lang, text) => ['```' + lang, text, '```'];
  return [...fenced('sh', 'npm install @attested-intelligence/aga-mcp-server'), ...fenced('js', program.text), ...fenced('sh', command), ...fenced('text', printed)].join('\n');
}
const USING = readFileSync(join(ROOT, 'docs', 'USING.md'), 'utf8');

test('docs/USING.md section 10: the program prints what the guide says, and its bundle verifies', () => {
  const { problems, ran } = examples(inMemory(USING));
  assert.deepEqual(problems, []);
  assert.deepEqual(ran, { commands: 1, outputs: 1, receipts: 0 });
});

test('control: a bundle of section 10 with a decision changed after signing is reported', () => {
  const changed = USING.replace("writeFileSync('memory.json', text)", "writeFileSync('memory.json', text.replace('DENIED', 'PERMITTED'))");
  assert.notEqual(changed, USING);
  assert.ok(examples(inMemory(changed)).problems.some((problem) => /aga-verify does not verify memory\.json/.test(problem)));
});

test('README.md: every relative link names a file or folder of this repository', () => {
  const missing = (text) => [...text.matchAll(/\]\((?!https?:|#)([^)#]+)/g)].map((m) => m[1]).filter((target) => !existsSync(join(ROOT, target)));
  assert.deepEqual(missing(README), []);
  assert.deepEqual(missing('[x](no-such-file.md)'), ['no-such-file.md']);
});

/** README.md with one text replaced. The text must be there exactly once, so no control plants nothing. */
function planted(from, to) {
  assert.equal(README.split(from).length - 1, 1, `this text must stand once in README.md: ${from}`);
  return README.replace(from, () => to);
}

for (const [name, from, to, reports] of [
  ['a verdict the sample does not get',
    'OVERALL: VERIFIED (integrity only; no --pubkey given)', 'OVERALL: VERIFIED (provenance verified)',
    [/`npx @attested-intelligence\/aga-verify --sample` does not print the lines the README quotes/]],
  ['a failing step quoted as passing',
    '  FAIL  receipt_signatures', '  PASS  receipt_signatures',
    [/`npx @attested-intelligence\/aga-verify changed\.json` does not print the lines the README quotes/]],
  ['a changed copy in which nothing is changed',
    "replace('search_web','search_wed')", "replace('search_web','search_web')",
    [/changed\.json differs from the shipped sample in 0 bytes/, /`npx @attested-intelligence\/aga-verify changed\.json` exited 0, not 1/]],
  ['a changed copy in which two bytes are changed',
    "replace('search_web','search_wed')", "replace('search_web','search_bed')",
    [/changed\.json differs from the shipped sample in 2 bytes/]],
  ['an answer the ledger does not give',
    'delete_file: no_deletes', 'delete_file: allowed',
    [/`node record\.mjs` does not print the lines the README quotes/]],
  ['a file that is written and does not verify',
    '// Your tools.', "import { writeFileSync } from 'node:fs';\nwriteFileSync('other.json', '{}');",
    [/aga-verify does not verify other\.json/]],
  ['a ledger that no line has made',
    'aga-ledger init shop', 'aga-ledger init other',
    [/`node record\.mjs` exited 1, not 0/, /`npx --no aga-ledger export shop bundle\.json` exited 1, not 0/]],
  ['a receipt that is not in the sample',
    '"decision": "DENIED"', '"decision": "PERMITTED"',
    [/the receipt is not the third receipt of independent-verifier\/example-bundle\.json/]],
  ['a package the README uses and never installs',
    'npm install @attested-intelligence/aga-mcp-server', 'npm install @attested-intelligence/aga-verify',
    [/`node record\.mjs` exited 1, not 0/]],
  ['a command of a kind this test does not know',
    'npx @attested-intelligence/aga-verify changed.json', 'aga-verify changed.json',
    [/`aga-verify changed\.json`: a command this test cannot run/]],
]) {
  test(`control: ${name} is reported`, () => {
    const { problems } = examples(planted(from, to));
    for (const report of reports) {
      assert.ok(problems.some((problem) => report.test(problem)), `not reported: ${report}\n${problems.join('\n')}`);
    }
  });
}
