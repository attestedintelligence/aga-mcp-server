/**
 * Runtime lead PF-17 d (repository read, 2026-12-04): `aga-proxy stop` read the pid file with
 * parseInt, so "-1" became process.kill(-1), which on POSIX signals every process the user may
 * signal. Confirmed by reading only: running it would signal the test runner itself. The strict
 * parser that replaces parseInt is tested here.
 */
import { describe, it, expect } from 'vitest';
import { parsePidFile } from '../../src/proxy/pid.js';

describe('PF-17 d: the pid file is parsed strictly', () => {
  it('refuses anything but a positive decimal integer', () => {
    for (const bad of ['-1', '0', '', ' ', '12abc', '1e3', '0x10', '+5', '-0', '99999999999999999999']) {
      expect(parsePidFile(bad)).toBeNull();
    }
  });
  it('control: accepts a plain pid with surrounding whitespace', () => {
    expect(parsePidFile('4242\n')).toBe(4242);
    expect(parsePidFile(' 1 ')).toBe(1);
  });
});
