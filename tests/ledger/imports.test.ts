/** What src/ledger/ stands on: Node.js itself and five modules of src/sep/. Every program that keeps a ledger loads all of it. */
import { readdirSync, readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

it('imports nothing else', () => {
  const folder = new URL('../../src/ledger/', import.meta.url);
  const imported = readdirSync(folder).flatMap((name) =>
    [...readFileSync(new URL(name, folder), 'utf8').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"]+)['"]/g)].map((match) => match[1]));
  expect(imported.length).toBeGreaterThan(10);
  expect(imported.filter((name) => !/^(node:[a-z_/]+|\.\/(error|lock|record)\.js|\.\.\/sep\/(canonical|checkpoint|crypto|merkle|receipt)\.js)$/.test(name))).toEqual([]);
});
