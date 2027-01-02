/** What src/ledger/ stands on: Node.js itself, seven modules of src/sep/ and two of src/proxy/, for exports and for what a runtime sends. */
import { readdirSync, readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

it('imports nothing else', () => {
  const folder = new URL('../../src/ledger/', import.meta.url);
  const imported = readdirSync(folder).flatMap((name) =>
    [...readFileSync(new URL(name, folder), 'utf8').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"]+)['"]/g)].map((match) => match[1]));
  expect(imported.length).toBeGreaterThan(10);
  expect(imported.filter((name) => !/^(node:[a-z_/]+|\.\/(arguments|commands|error|folder|hook|init|lock|record|rules|settings)\.js|\.\.\/sep\/(canonical|checkpoint|crypto|merkle|policy-ref|receipt|strict-json)\.js|\.\.\/proxy\/(export-file|strict-json)\.js)$/.test(name))).toEqual([]);
});
