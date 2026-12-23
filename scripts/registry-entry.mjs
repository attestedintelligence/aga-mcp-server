/**
 * This package's entry (server.json) in the official MCP registry: builds it, and compares it with
 * what npm and the registry hold.
 *
 *   node scripts/registry-entry.mjs build <server.json>
 *   node scripts/registry-entry.mjs plan <server.json> [--npm-required]
 *   node scripts/registry-entry.mjs readback <server.json>
 *   node scripts/registry-entry.mjs deprecated <version> <message>
 *
 * The text of the entry is config/mcp-registry-entry.json. The server name, the package name and both
 * versions come from package.json, and a version typed in the text is refused, so a release changes
 * the entry without an edit.
 * plan says what is left to do: "publish" (npm has the version, the registry does not), "listed" (the
 * registry already holds exactly this entry, active) or "not-on-npm". Different content under the same
 * version fails, because a published version cannot be changed. With --npm-required, so does an
 * unlisted version that npm does not have.
 * readback fails unless the registry holds exactly this entry, active. deprecated fails unless the
 * registry marks that version deprecated with that message.
 * Only public reads are made here. Signing in and publishing are left to the registry's own
 * publisher, in .github/workflows/registry.yml. Exits 1 on any failure, a usage error included.
 */
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';

const NPM = 'https://registry.npmjs.org';
const REGISTRY = 'https://registry.modelcontextprotocol.io/v0.1/servers';
const OFFICIAL = 'io.modelcontextprotocol.registry/official';
const USAGE = 'usage: registry-entry.mjs build <file> | plan <file> [--npm-required] | readback <file> | deprecated <version> <message>';

/** The entry: the text of the source, with the names and versions of package.json. */
export function buildEntry(source, pkg) {
  const typed = /"version":|\d+\.\d+\.\d+/.exec(JSON.stringify(source));
  if (typed) throw new Error(`the source has a version typed in it (${typed[0]}); versions come from package.json`);
  if (source.packages?.length !== 1) throw new Error('the source must describe one package');
  if ('name' in source || 'identifier' in source.packages[0]) throw new Error('the source has a name typed in it; names come from package.json');
  for (const field of ['name', 'mcpName', 'version']) {
    if (!pkg[field]) throw new Error(`package.json has no ${field}`);
  }
  const { registryType, ...details } = source.packages[0];
  return {
    $schema: source.$schema,
    name: pkg.mcpName,
    version: pkg.version,
    ...source,
    packages: [{ registryType, identifier: pkg.name, version: pkg.version, ...details }],
  };
}

/** One public read: the HTTP status, and the JSON body when the status is 200. */
async function read(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(20_000) });
  const text = await response.text();
  return { status: response.status, body: response.status === 200 ? JSON.parse(text) : null };
}

/** Whether npm has the entry's package at its version, naming the entry's server as the registry requires. */
async function onNpm(entry, get) {
  const { identifier, version } = entry.packages[0];
  const { status, body } = await get(`${NPM}/${encodeURIComponent(identifier)}/${encodeURIComponent(version)}`);
  if (status === 404) return false;
  if (status !== 200) throw new Error(`npm answered ${status} for ${identifier} ${version}`);
  if (body.name !== identifier || body.version !== version) throw new Error(`npm answered with ${body.name} ${body.version}, not ${identifier} ${version}`);
  if (body.mcpName !== entry.name) throw new Error(`${identifier} ${version} on npm names the server ${body.mcpName}, not ${entry.name}`);
  return true;
}

/** The registry's public record of one version, a deleted one included, or null when it has none. */
async function listing(name, version, get) {
  const { status, body } = await get(`${REGISTRY}/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}?include_deleted=true`);
  if (status === 404) return null;
  if (status !== 200) throw new Error(`the MCP registry answered ${status} for ${name} ${version}`);
  return { server: body.server, ...body._meta[OFFICIAL] };
}

/** Fails unless the record is exactly this entry, and active. The order of keys does not matter. */
function mustMatch(entry, record) {
  const keys = [...new Set([...Object.keys(entry), ...Object.keys(record.server)])];
  const different = keys.filter((key) => !isDeepStrictEqual(entry[key], record.server[key]));
  if (different.length > 0) {
    throw new Error(`the MCP registry holds ${entry.version} with different content (${different.join(', ')}); a published version cannot be changed, so other content needs a new version`);
  }
  if (record.status !== 'active') throw new Error(`the MCP registry lists ${entry.version} as ${record.status}, not active`);
}

/** What is left to do for the entry: 'publish', 'listed' or 'not-on-npm'. */
export async function plan(entry, { npmRequired = false, get = read } = {}) {
  const record = await listing(entry.name, entry.version, get);
  if (record) {
    mustMatch(entry, record);
    return 'listed';
  }
  if (await onNpm(entry, get)) return 'publish';
  if (npmRequired) throw new Error(`npm does not have ${entry.packages[0].identifier} ${entry.version}, so its entry is not published`);
  return 'not-on-npm';
}

/** Reads the registry until it holds the entry. A failed read is tried again; different content fails at once. */
export async function readBack(entry, { get = read, tries = 12, pause = 5_000 } = {}) {
  let last;
  for (let attempt = 1; attempt <= tries; attempt++) {
    if (attempt > 1) await sleep(pause);
    let record = null;
    try {
      record = await listing(entry.name, entry.version, get);
      last = 'the version is not listed';
    } catch (error) {
      last = error.message;
    }
    if (record) {
      mustMatch(entry, record);
      return record;
    }
  }
  throw new Error(`the MCP registry did not show ${entry.version} in ${tries} reads (${last}); look at it before any retry`);
}

/** Whether the registry marks the version deprecated with this message. */
export async function isDeprecated(name, version, message, get = read) {
  const record = await listing(name, version, get);
  return record?.status === 'deprecated' && record.statusMessage === message;
}

const load = (path) => JSON.parse(readFileSync(path, 'utf8'));
const fromRoot = (path) => load(new URL(`../${path}`, import.meta.url));

/** One line for the log and, in a workflow, for the run's summary page. */
function say(line) {
  console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${line}\n\n`);
}

async function main(argv) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: { 'npm-required': { type: 'boolean' } } });
  const [command, ...args] = positionals;
  if (args.length !== (command === 'deprecated' ? 2 : 1)) throw new Error(USAGE);
  if (command === 'build') {
    const entry = buildEntry(fromRoot('config/mcp-registry-entry.json'), fromRoot('package.json'));
    writeFileSync(args[0], `${JSON.stringify(entry, null, 2)}\n`);
    console.log(`built the entry of ${entry.name} ${entry.version}`);
  } else if (command === 'plan') {
    const entry = load(args[0]);
    const state = await plan(entry, { npmRequired: values['npm-required'] });
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `state=${state}\n`);
    const what = `${entry.packages[0].identifier} ${entry.version}`;
    say({
      publish: `npm has ${what} and the MCP registry does not list it. There is an entry to publish.`,
      listed: `The MCP registry already lists ${entry.version} with exactly this content. Nothing to publish.`,
      'not-on-npm': `npm does not have ${what} yet. Nothing is published. Run this workflow again after the npm release.`,
    }[state]);
  } else if (command === 'readback') {
    const entry = load(args[0]);
    const record = await readBack(entry);
    say(`The MCP registry lists ${entry.version} as active, with exactly this content (latest: ${record.isLatest ? 'yes' : 'no'}): ${REGISTRY}/${encodeURIComponent(entry.name)}/versions`);
  } else if (command === 'deprecated') {
    const [version, message] = args;
    if (await isDeprecated(fromRoot('package.json').mcpName, version, message)) {
      say(`The MCP registry marks ${version} deprecated: ${message}`);
    } else {
      console.log(`the MCP registry does not mark ${version} deprecated with this message`);
      process.exitCode = 1;
    }
  } else {
    throw new Error(USAGE);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    console.log(`::error::${error.message}${error.cause ? ` (${error.cause.message})` : ''}`);
    process.exitCode = 1;
  });
}
