// The hash recorded for arguments that cannot be canonicalized. Its source string begins with U+0000,
// now written as the escape \0 instead of a raw NUL byte, so the source file is text again. The value
// must not change: it is pinned here, and recomputed from the bytes it is defined by.
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { UNCANONICALIZABLE_ARGS_HASH } from '../../src/sep/receipt.js';

describe('UNCANONICALIZABLE_ARGS_HASH', () => {
  it('keeps its value', () => {
    expect(UNCANONICALIZABLE_ARGS_HASH).toBe('92a685b128285ac14f4c2d3398d71e72184f1408d7069eea3cd2452e8c43f938');
  });
  it('is the SHA-256 of a zero byte followed by AGA:UNCANONICALIZABLE-ARGUMENTS', () => {
    const bytes = Buffer.concat([Buffer.from([0]), Buffer.from('AGA:UNCANONICALIZABLE-ARGUMENTS', 'utf8')]);
    expect(UNCANONICALIZABLE_ARGS_HASH).toBe(createHash('sha256').update(bytes).digest('hex'));
  });
  it('src/sep/receipt.ts holds no raw NUL byte', () => {
    const source = readFileSync(new URL('../../src/sep/receipt.ts', import.meta.url));
    expect(source.includes(0)).toBe(false);
  });
});
