#!/usr/bin/env node
/**
 * Version coherence: every literal that states the CURRENT version of a package must equal the
 * version in that package's package.json.
 *
 *   node scripts/check-version-coherence.mjs <repository root>
 *   node scripts/check-version-coherence.mjs <package.tgz> [--repo <repository root>] [--release]
 *
 * With --release (the publication workflow passes it), a document in the tarball that still holds the
 * release-date placeholder is a failure: any line holding the letters YYYY-MM-DD, in whatever wording
 * ("(released YYYY-MM-DD)" is the one the documents use); the date is filled on the release day.
 * So is a place still to be filled, which the documents write in double square brackets on one line.
 * Every "(released ...)", in any case and on one line, must then hold a real calendar date written
 * YYYY-MM-DD (not 2026-12-DD, TBD, 2026-02-30 or nothing), and every "<this package's version>
 * (released <date>)" must give the same date.
 * Only Markdown documents are read: the packed documents that carry dates are all .md.
 *
 * A repository root is read as two packages: the runtime (`package.json`, documents README.md,
 * CHANGELOG.md, SPEC.md, LIMITS.md, SECURITY.md, docs/USING.md, docs/CHECK-A-RELEASE.md) and the
 * standalone verifier (`independent-verifier/package.json`, documents independent-verifier/README.md
 * and independent-verifier/CHANGELOG.md). A packed tarball is read in
 * memory as one package: its package/package.json and every `.md` file under package/, at any depth,
 * with long names read from GNU or PAX headers; a tarball without package/CHANGELOG.md, with a `.md`
 * file stored as a link, or with a malformed or truncated entry is a read error. With
 * --repo, the other package's version is read from that checkout so the tarball's references to it
 * are checked too; without it they are not checked, and the report says so.
 *
 * A current-version literal is one of these, and nothing else (historical sentences such as
 * "measured on 3.6.2" or "since 3.5.0" are history, not a claim about the current version):
 *   - an install or run reference `@attested-intelligence/<package>@X.Y.Z`;
 *   - "reference runtime X.Y.Z" and "Current runtime release: X.Y.Z" (runtime);
 *   - "Current verifier release: X.Y.Z" (verifier);
 *   - the first numbered heading of the package's own CHANGELOG.md ("## X.Y.Z ..." or "## [X.Y.Z] ...";
 *     an "Unreleased" heading above it is allowed); a changelog deeper in a tarball is read for the
 *     other literals only;
 *   - "X.Y.Z candidate" naming the package's own version, which is a stale label once the version is
 *     in package.json (the release commit names the version, not a candidate).
 * Exit 0 when every literal agrees, 1 when one does not (each is printed with file and line), 2 on a
 * usage or read error. Zero documents read is an error, not a pass.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';

const RUNTIME = '@attested-intelligence/aga-mcp-server';
const VERIFIER = '@attested-intelligence/aga-verify';
const V = String.raw`(\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)`;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

function die(msg) { console.error(`check-version-coherence: ${msg}`); process.exit(2); }

// Literals for a package; `own` is that package's version, `peer` the other's (or null if unknown).
function rules(pkg, own, peer) {
  const peerName = pkg === RUNTIME ? VERIFIER : RUNTIME;
  const out = [
    { what: `${pkg}@<version>`, re: new RegExp(`${esc(pkg)}@${V}`, 'g'), want: own },
    { what: `${peerName}@<version>`, re: new RegExp(`${esc(peerName)}@${V}`, 'g'), want: peer },
    { what: '"<version> candidate" naming the current version', re: new RegExp(`\\b${V} candidate\\b`, 'g'), notEqual: own },
  ];
  if (pkg === RUNTIME) {
    out.push({ what: '"reference runtime <version>"', re: new RegExp(`\\breference runtime ${V}`, 'gi'), want: own });
    out.push({ what: '"Current runtime release: <version>"', re: new RegExp(`Current runtime release: \\[?${V}`, 'g'), want: own });
  } else {
    out.push({ what: '"Current verifier release: <version>"', re: new RegExp(`Current verifier release: \\[?${V}`, 'g'), want: own });
  }
  return out;
}

// ownChangelog: the document is the package's own CHANGELOG.md, held to the first-heading rule. The
// caller decides it from the path, never from the printed label.
function checkDocument(name, text, pkg, own, peer, problems, notes, ownChangelog) {
  const lines = text.split(/\r?\n/);
  for (const r of rules(pkg, own, peer)) {
    lines.forEach((line, i) => {
      for (const m of line.matchAll(r.re)) {
        if (r.notEqual !== undefined) {
          if (m[1] === r.notEqual) problems.push(`${name}:${i + 1}: ${r.what}: ${m[0]}`);
        } else if (r.want === null) {
          notes.add(`${r.what} not checked (the other package's version is unknown; pass --repo)`);
        } else if (m[1] !== r.want) {
          problems.push(`${name}:${i + 1}: ${r.what} says ${m[1]}, package.json says ${r.want}`);
        }
      }
    });
  }
  if (ownChangelog) {
    const idx = lines.findIndex((l) => new RegExp(`^## \\[?${V}`).test(l));
    if (idx === -1) problems.push(`${name}: no numbered version heading`);
    else {
      const head = new RegExp(`^## \\[?${V}`).exec(lines[idx])[1];
      if (head !== own) problems.push(`${name}:${idx + 1}: first numbered heading is ${head}, package.json says ${own}`);
    }
  }
}

// Minimal in-memory ustar reader for an npm tarball. Regular files are returned; a long name is taken
// from a GNU 'L' entry or a PAX 'x' path record; a link entry is returned by name in `links`, so the
// caller can refuse a document it cannot read. A malformed or truncated entry is a read error.
function readTgz(file) {
  const tar = gunzipSync(readFileSync(file));
  const files = new Map();
  const links = [];
  let off = 0;
  let longName = null;
  let paxPath = null;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const str = (a, b) => h.subarray(a, b).toString('utf8').replace(/\0.*$/s, '');
    let name = str(0, 100);
    const prefix = str(345, 500);
    if (prefix) name = `${prefix}/${name}`;
    const sizeField = str(124, 136).trim();
    if (!/^[0-7]*$/.test(sizeField)) throw new Error(`entry at byte ${off} has a malformed size`);
    const size = parseInt(sizeField || '0', 8);
    if (off + 512 + size > tar.length) throw new Error(`entry at byte ${off} is truncated`);
    const type = String.fromCharCode(h[156] || 48);
    const body = tar.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'L') { longName = body.toString('utf8').replace(/\0.*$/s, ''); continue; }
    if (type === 'x') {
      const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString('utf8'));
      if (m) paxPath = m[1];
      continue;
    }
    if (type === 'g') continue;
    if (paxPath !== null) name = paxPath;
    else if (longName !== null) name = longName;
    paxPath = null; longName = null;
    name = name.replace(/^(\.\/)+/, '').replace(/^\/+/, '');
    // A file type this reader does not know (contiguous, device, FIFO, a vendor type) could hold a
    // document it would never read: refuse the archive rather than skip the entry.
    if (!['0', '1', '2', '5'].includes(type)) throw new Error(`entry ${JSON.stringify(name)} has type ${JSON.stringify(type)}, which this check does not read`);
    if (type === '0') files.set(name, Buffer.from(body));
    else if (type === '1' || type === '2') links.push(name);
  }
  return { files, links };
}

// A real date in the proleptic Gregorian calendar, written YYYY-MM-DD.
function isCalendarDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCFullYear() === +m[1] && d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3];
}

const versionOf = (path) => {
  try { return JSON.parse(readFileSync(path, 'utf8')).version; } catch { return null; }
};

// ---- main ----
const args = process.argv.slice(2);
const target = args[0];
if (!target || target.startsWith('-')) die('usage: check-version-coherence.mjs <repository root | package.tgz> [--repo <repository root>] [--release]');
let repo = null;
let release = false;
for (let i = 1; i < args.length; i++) {
  if (args[i] === '--repo' && repo === null) {
    if (!args[i + 1] || args[i + 1].startsWith('-')) die('--repo needs a repository root, and no value begins with "-"');
    repo = args[++i];
    continue;
  }
  if (args[i] === '--release' && !release) { release = true; continue; }
  die(`unknown or repeated option ${args[i]}`);
}
if (!existsSync(target)) die(`no such path: ${target}`);

const problems = [];
const notes = new Set();
let read = 0;

if (target.endsWith('.tgz')) {
  let files, links;
  try { ({ files, links } = readTgz(target)); } catch (e) { die(`could not read ${target}: ${e.message}`); }
  const pj = files.get('package/package.json');
  if (!pj) die(`${target} has no package/package.json`);
  const linked = links.filter((p) => /^package\/.+\.md$/i.test(p));
  if (linked.length) die(`${target} holds a document as a link, which this check cannot read: ${linked.join(', ')}`);
  if (![...files.keys()].some((p) => /^package\/changelog\.md$/i.test(p))) die(`${target} has no package/CHANGELOG.md`);
  let name, version;
  try { ({ name, version } = JSON.parse(pj.toString('utf8'))); } catch (e) { die(`${target}: package/package.json does not parse: ${e.message}`); }
  if (name !== RUNTIME && name !== VERIFIER) die(`${target} is ${name}, not one of the two packages this check knows`);
  let peer = null;
  if (repo) {
    peer = versionOf(name === RUNTIME ? join(repo, 'independent-verifier', 'package.json') : join(repo, 'package.json'));
    if (!peer) die(`--repo ${repo} has no readable package.json for the other package`);
  }
  const ownDates = [];
  for (const [path, buf] of files) {
    if (!/^package\/.+\.md$/i.test(path)) continue;
    read++;
    const text = buf.toString('utf8');
    if (release) {
      text.split('\n').forEach((l, i) => {
        const at = `${target}:${path}:${i + 1}`;
        if (l.includes('YYYY-MM-DD')) problems.push(`${at}: the release date is still the placeholder YYYY-MM-DD`);
        const open = /\[\[.*?\]\]/.exec(l);
        if (open) problems.push(`${at}: ${open[0]} is a placeholder that nobody has filled`);
        // "(released" in any case, with or without what follows (a fill that left "(released)" or
        // wrote "(Released ...)" is still read); a version is the whole dotted number, not the tail
        // of a longer one (1.4.0.0 is not 4.0.0).
        for (const m of l.matchAll(/(?:(?<![.\d])(\d+\.\d+\.\d+) )?\(released\b\s*([^)]*)\)/gi)) {
          if (m[2] === 'YYYY-MM-DD') continue; // reported above
          if (!isCalendarDate(m[2])) problems.push(`${at}: "${m[2] === '' ? '(released)' : `(released ${m[2]})`}" is not a calendar date written YYYY-MM-DD`);
          else if (m[1] === version) ownDates.push(`${m[2]} at ${at}`);
        }
      });
    }
    checkDocument(`${target}:${path}`, text, name, version, peer, problems, notes,
      /^package\/changelog\.md$/i.test(path));
  }
  if (new Set(ownDates.map((d) => d.split(' ')[0])).size > 1) problems.push(`${target}: ${version} is given more than one release date: ${ownDates.join('; ')}`);
  console.log(`${name}@${version} (${target}): ${read} documents read`);
} else {
  if (repo) die('--repo is for a tarball; a repository root is read whole');
  if (release) die('--release is for a tarball');
  const runtime = versionOf(join(target, 'package.json'));
  const verifier = versionOf(join(target, 'independent-verifier', 'package.json'));
  if (!runtime || !verifier) die(`${target} lacks package.json or independent-verifier/package.json`);
  const sets = [
    [RUNTIME, runtime, verifier, ['README.md', 'CHANGELOG.md', 'SPEC.md', 'LIMITS.md', 'SECURITY.md', 'docs/USING.md', 'docs/CHECK-A-RELEASE.md']],
    [VERIFIER, verifier, runtime, ['independent-verifier/README.md', 'independent-verifier/CHANGELOG.md']],
  ];
  for (const [pkg, own, peer, docs] of sets) {
    for (const d of docs) {
      const p = join(target, d);
      if (!existsSync(p)) die(`${d} is missing; the document list in this script names it`);
      read++;
      checkDocument(d, readFileSync(p, 'utf8'), pkg, own, peer, problems, notes,
        d === 'CHANGELOG.md' || d === 'independent-verifier/CHANGELOG.md');
    }
  }
  console.log(`${RUNTIME}@${runtime} and ${VERIFIER}@${verifier} (${target}): ${read} documents read`);
}

if (read === 0) die('zero documents read; an empty read is not a pass');
for (const n of notes) console.log(`note: ${n}`);
if (problems.length) {
  console.error(`version coherence FAILED: ${problems.length} problem(s)`);
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
console.log('version coherence OK: every current-version literal agrees with package.json');
