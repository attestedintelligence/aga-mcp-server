/**
 * Fetch the known-answer vectors listed in fixtures/kat/SOURCES.json, each from its repository at
 * the pinned commit, and check each file's size and SHA-256 against the recorded values. A file
 * that differs is refused: nothing reads it.
 *
 *   node fixtures/kat/fetch.mjs --dir <dir> [--verify-only]
 *
 * --verify-only checks files already in <dir> without fetching (the workflow's control plants a
 * changed file and requires this to fail). Exit 0 when every file matches, 1 when one does not,
 * 2 on a usage error.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
let dir = null;
let verifyOnly = false;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--dir' && dir === null && argv[i + 1] && !argv[i + 1].startsWith('--')) dir = resolve(argv[++i]);
  else if (argv[i] === '--verify-only' && !verifyOnly) verifyOnly = true;
  else { console.error(`unknown or repeated argument: ${argv[i]}`); process.exit(2); }
}
if (!dir) { console.error('usage: fetch.mjs --dir <dir> [--verify-only]'); process.exit(2); }

const { files } = JSON.parse(readFileSync(join(HERE, 'SOURCES.json'), 'utf8'));
mkdirSync(dir, { recursive: true });
const rawUrl = (f) => {
  const m = /^https:\/\/github\.com\/([^/]+\/[^/]+)$/.exec(f.repo);
  if (!m || !/^[0-9a-f]{40}$/.test(f.commit)) throw new Error(`${f.id}: repo or commit is not of the pinned form`);
  return `https://raw.githubusercontent.com/${m[1]}/${f.commit}/${f.path}`;
};

let bad = 0;
for (const f of files) {
  const file = join(dir, f.name);
  if (!verifyOnly) {
    const res = await fetch(rawUrl(f));
    if (!res.ok) { console.error(`${f.id}: HTTP ${res.status} from ${rawUrl(f)}`); bad++; continue; }
    writeFileSync(file, Buffer.from(await res.arrayBuffer()));
  }
  if (!existsSync(file)) { console.error(`${f.id}: ${file} is missing`); bad++; continue; }
  const b = readFileSync(file);
  const got = createHash('sha256').update(b).digest('hex');
  const ok = b.length === f.bytes && got === f.sha256;
  if (!ok) bad++;
  console.log(`${ok ? 'ok     ' : 'REFUSED'} ${f.id} ${f.repo}@${f.commit.slice(0, 12)} ${f.path} sha256 ${got} (${b.length} bytes)${ok ? '' : `; recorded ${f.sha256} (${f.bytes} bytes)`}`);
}
process.exit(bad ? 1 : 0);
