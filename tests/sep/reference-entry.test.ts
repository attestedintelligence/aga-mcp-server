/**
 * The JavaScript reference verifier runs its command line only when it is the script node was told
 * to run. It used to decide that by argv[1] ending in "verify-sep.mjs", so a script with such a name
 * that imported it had its output taken over and was exited (with no bundle argument: exit 2).
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REFERENCE = fileURLToPath(new URL('../../aga-receipt-spec/verify/verify-sep.mjs', import.meta.url));
const run = (script: string, ...args: string[]) =>
  spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 20_000 });

describe('verify-sep.mjs: command line only as the entry script', () => {
  it('control: run directly, it is the command line', () => {
    const r = run(REFERENCE, '--version');
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('the JavaScript reference verifier');
  });

  it('imported from a script whose name ends in verify-sep.mjs, it is a library', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aga-ref-entry-'));
    try {
      const importer = join(dir, 'my-verify-sep.mjs');
      writeFileSync(importer, `import { exitCodeFor } from ${JSON.stringify(pathToFileURL(REFERENCE).href)};\n`
        + `console.log('imported ' + typeof exitCodeFor);\n`);
      const r = run(importer);
      expect(r.status).toBe(0);
      expect(r.stdout.trim()).toBe('imported function');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
