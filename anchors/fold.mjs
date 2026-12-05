// Fold one manifest line to an anchor's root with its RFC 9162 inclusion proof (section 2.1.3.2).
// Usage: node anchors/fold.mjs <anchor folder> "<sha512 hex> <size> <path>"
// The proof is the entry in <folder>/inclusion.json with the same path; the root is read from
// <folder>/statement.txt, the file the time-stamp tokens cover. Exit 0 when the line folds to it.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [dir, line] = process.argv.slice(2);
if (!dir || !line || line.split(' ').length !== 3) { console.error('usage: fold.mjs <anchor folder> "<sha512> <size> <path>"'); process.exit(2); }
const H = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const root = /^rfc9162-sha256-root: ([0-9a-f]{64})$/m.exec(readFileSync(join(dir, 'statement.txt'), 'utf8'))[1];
const { tree_size: size, entries } = JSON.parse(readFileSync(join(dir, 'inclusion.json'), 'utf8'));
const entry = entries.find((e) => e.line.split(' ')[2] === line.split(' ')[2]);
if (!entry) { console.error(`no proof for ${line.split(' ')[2]}`); process.exit(1); }
let fn = entry.index, sn = size - 1, r = H(Buffer.from([0]), Buffer.from(line, 'utf8'));
for (const hex of entry.path) {
  const p = Buffer.from(hex, 'hex');
  if (sn === 0) { fn = -1; break; }
  if (fn % 2 === 1 || fn === sn) {
    r = H(Buffer.from([1]), p, r);
    if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
  } else r = H(Buffer.from([1]), r, p);
  fn >>= 1; sn >>= 1;
}
const ok = fn !== -1 && sn === 0 && r.toString('hex') === root;
console.log(`${ok ? 'OK' : 'FAILED'}: ${line.split(' ')[2]} ${ok ? 'folds to' : 'does not fold to'} ${root} (leaf ${entry.index} of ${size})`);
process.exit(ok ? 0 : 1);
