/** Stands between the ledger and its files: writes down each call, and lets a test step in before one of them. */
import path from 'node:path';

type Fs = typeof import('node:fs');
export interface FileCall { what: 'open' | 'read' | 'write' | 'flush' | 'cut' | 'close' | 'rename'; name: string; flags?: string }

export const disk = {
  /** Such as "write 000001.jsonl" and "open 000001.jsonl a". A test may add lines of its own. */
  calls: [] as string[],
  /** Runs before the call. It can throw in its place, and for a write it can return how many bytes are taken. */
  step: null as null | ((call: FileCall) => number | void),
  reset(): void { this.calls = []; this.step = null; },
};

export const refusal = (code: string): Error => Object.assign(new Error(`planted ${code}`), { code });

/** For `vi.mock('node:fs', …)`, which gives the wrapped functions to the module under test and to nobody else. */
export function wrap(real: Fs): Fs {
  const names = new Map<number, string>();
  const act = (what: FileCall['what'], name: string, flags?: string): number | void => {
    disk.calls.push([what, name, ...(flags === undefined ? [] : [flags])].join(' '));
    return disk.step?.({ what, name, flags });
  };
  const nameOf = (fd: number): string => names.get(fd) ?? `file ${fd}`;
  return {
    ...real,
    openSync(file: string, flags: string, mode?: number) {
      const name = path.basename(file);
      act('open', name, flags);
      const fd = real.openSync(file, flags, mode);
      names.set(fd, name);
      return fd;
    },
    readSync(fd: number, bytes: Buffer, offset: number, length: number, position: number) {
      act('read', nameOf(fd));
      return real.readSync(fd, bytes, offset, length, position);
    },
    writeSync(fd: number, bytes: Buffer, offset: number) {
      const taken = act('write', nameOf(fd));
      return real.writeSync(fd, bytes, offset, typeof taken === 'number' ? taken : bytes.length - offset);
    },
    fsyncSync(fd: number) { act('flush', nameOf(fd)); real.fsyncSync(fd); },
    ftruncateSync(fd: number, length: number) { act('cut', nameOf(fd)); real.ftruncateSync(fd, length); },
    // It is closed also when a test makes this fail, or its folder could not be removed on Windows.
    closeSync(fd: number) { try { act('close', nameOf(fd)); } finally { real.closeSync(fd); } },
    renameSync(from: string, to: string) { act('rename', path.basename(to)); real.renameSync(from, to); },
  } as Fs;
}
