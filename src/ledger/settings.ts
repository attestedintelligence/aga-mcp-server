/** The entries with which Claude Code starts the recorder, and a settings file for a project that has none. */
import { closeSync, mkdirSync, openSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** This program by the path with which it was started. Its real path can hold a version, and go when the package is updated. */
function programFile(): string {
  const own = fileURLToPath(new URL('./cli.js', import.meta.url));
  try { return realpathSync(process.argv[1]) === realpathSync(own) ? resolve(process.argv[1]) : own; } catch { return own; }
}

/** Without rules no call waits for the recorder. With rules a call is refused also when the recorder cannot answer. */
export function settingsFor(folder: string, rulesFile?: string): object {
  const program = { type: 'command', command: process.execPath };
  const args = [programFile(), 'hook', folder];
  const beforeCall = rulesFile === undefined
    ? { ...program, args, async: true }
    : { ...program, args: [...args, '--rules', rulesFile], timeout: 10, onFailure: 'block' };
  return {
    hooks: {
      PreToolUse: [{ matcher: '*', hooks: [beforeCall] }],
      SessionStart: [{ hooks: [{ ...program, args, timeout: 30, onFailure: 'continue' }] }],
    },
  };
}

/** Writes the local settings of the project in the folder `project`. If there are some already, it changes nothing. */
export function writeSettings(project: string, settings: object): { path: string; isNew: boolean } {
  const path = join(project, '.claude', 'settings.local.json');
  mkdirSync(dirname(path), { recursive: true });
  let fd: number;
  try { fd = openSync(path, 'wx'); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return { path, isNew: false };
    throw error;
  }
  let isWhole = false;
  try {
    writeFileSync(fd, `${JSON.stringify(settings, null, 2)}\n`);
    isWhole = true;
  } finally {
    closeSync(fd);
    // With half a file the runtime could read none of its settings.
    if (!isWhole) rmSync(path, { force: true });
  }
  return { path, isNew: true };
}
