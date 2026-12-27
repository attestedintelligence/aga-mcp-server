/**
 * This package's entry (server.json) in the official MCP registry: builds it, and compares it with
 * what npm and the registry hold.
 *
 *   node scripts/registry-entry.mjs build <server.json>
 *   node scripts/registry-entry.mjs plan <server.json> [--npm-required]
 *   node scripts/registry-entry.mjs readback <server.json>
 *   node scripts/registry-entry.mjs old <version> <message>
 *
 * The text of the entry is config/mcp-registry-entry.json. The server name, the package name and both
 * versions come from package.json, and a version typed in the text is refused, so a release changes
 * the entry without an edit.
 * plan says what is left to do: "publish" (the version is npm's latest and the registry does not have
 * it), "listed" (the registry already holds exactly this entry, active), "not-on-npm" or "not-latest"
 * (npm has the version, and another one is its latest: a release candidate, or a run that waited too
 * long). Different content under the same version fails, because a published version cannot be changed.
 * So does npm's latest if the registry lists it but not as its own latest: publishing would not mend it.
 * With --npm-required, a version that is not npm's latest fails too, listed or not, and which version
 * the registry calls its latest is left to readback, which waits for it.
 * readback fails unless the registry holds exactly this entry, active and as its latest version.
 * old says where a superseded version stands: "marked" (deprecated with that message), "active" (and
 * without a message) or "other".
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
const USAGE = 'usage: registry-entry.mjs build <file> | plan <file> [--npm-required] | readback <file> | old <version> <message>';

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

/** What npm holds of the entry's package at its version, which must name the entry's server as the registry requires, and npm's latest version. */
async function onNpm(entry, get) {
  const { identifier, version } = entry.packages[0];
  const at = async (which) => {
    const { status, body } = await get(`${NPM}/${encodeURIComponent(identifier)}/${encodeURIComponent(which)}`);
    if (status !== 200 && status !== 404) throw new Error(`npm answered ${status} for ${identifier} ${which}`);
    return body;
  };
  const body = await at(version);
  if (!body) return { state: 'not-on-npm' };
  if (body.name !== identifier || body.version !== version) throw new Error(`npm answered with ${body.name} ${body.version}, not ${identifier} ${version}`);
  if (body.mcpName !== entry.name) throw new Error(`${identifier} ${version} on npm names the server ${body.mcpName}, not ${entry.name}`);
  const latest = await at('latest');
  if (latest?.name !== identifier || !latest.version) throw new Error(`npm did not say which version of ${identifier} is its latest (it answered with ${latest?.name} ${latest?.version})`);
  return { state: latest.version === version ? 'latest' : 'not-latest', latest: latest.version };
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

/** What is left to do for the entry: 'publish', 'listed', 'not-on-npm' or 'not-latest', with npm's latest version. */
export async function plan(entry, { npmRequired = false, get = read } = {}) {
  const what = `${entry.packages[0].identifier} ${entry.version}`;
  const npm = await onNpm(entry, get);
  if (npmRequired && npm.state === 'not-on-npm') throw new Error(`npm does not have ${what}, so its entry is not published`);
  if (npmRequired && npm.state === 'not-latest') throw new Error(`npm's latest is ${npm.latest}, not ${what}, so its entry is not published`);
  const record = await listing(entry.name, entry.version, get);
  if (record) mustMatch(entry, record);
  if (record && !npmRequired && npm.state === 'latest' && record.isLatest !== true) {
    throw new Error(`the MCP registry lists ${entry.version}, which is npm's latest, but not as its own latest version; look at the versions it lists`);
  }
  return { state: record ? 'listed' : npm.state === 'latest' ? 'publish' : npm.state, latest: npm.latest };
}

/**
 * Reads the registry until it holds the entry as its latest version, with pauses that grow to half a
 * minute, under five minutes in all. A failed read is tried again; different content fails at once.
 */
export async function readBack(entry, { get = read, tries = 12, pause = 5_000, wait = sleep } = {}) {
  let last;
  for (let attempt = 1; attempt <= tries; attempt++) {
    if (attempt > 1) await wait(Math.min(pause * 2 ** (attempt - 2), 30_000));
    let record = null;
    try {
      record = await listing(entry.name, entry.version, get);
      last = 'the version is not listed';
    } catch (error) {
      last = error.message;
    }
    if (record) {
      mustMatch(entry, record);
      if (record.isLatest === true) return record;
      last = 'the version is listed, but not as the latest';
    }
  }
  throw new Error(`the MCP registry did not show ${entry.version} as its latest version in ${tries} reads (${last}); look at it before any retry`);
}

/** Where a superseded version stands: 'marked', 'active', or 'other', which is somebody's later word and is left alone. */
export async function oldVersion(name, version, message, get = read) {
  const record = await listing(name, version, get);
  if (record?.status === 'deprecated' && record.statusMessage === message) return 'marked';
  return record?.status === 'active' && !record.statusMessage ? 'active' : 'other';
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
  if (args.length !== (command === 'old' ? 2 : 1)) throw new Error(USAGE);
  if (command === 'build') {
    const entry = buildEntry(fromRoot('config/mcp-registry-entry.json'), fromRoot('package.json'));
    writeFileSync(args[0], `${JSON.stringify(entry, null, 2)}\n`);
    console.log(`built the entry of ${entry.name} ${entry.version}`);
  } else if (command === 'plan') {
    const entry = load(args[0]);
    const { state, latest } = await plan(entry, { npmRequired: values['npm-required'] });
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `state=${state}\n`);
    const what = `${entry.packages[0].identifier} ${entry.version}`;
    say({
      publish: `npm's latest is ${what} and the MCP registry does not list it. There is an entry to publish.`,
      listed: `The MCP registry already lists ${entry.version} with exactly this content. Nothing to publish.`,
      'not-on-npm': `npm does not have ${what} yet. Nothing is published. Run this workflow again once it is npm's latest.`,
      'not-latest': `npm has ${what}, and its latest is ${latest}. Nothing is published. Run this workflow again once ${entry.version} is npm's latest.`,
    }[state]);
  } else if (command === 'readback') {
    const entry = load(args[0]);
    await readBack(entry);
    say(`The MCP registry lists ${entry.version} as active and latest, with exactly this content: ${REGISTRY}/${encodeURIComponent(entry.name)}/versions`);
  } else if (command === 'old') {
    console.log(await oldVersion(fromRoot('package.json').mcpName, ...args));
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
