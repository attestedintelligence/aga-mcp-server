#!/usr/bin/env node
/**
 * AGA Governance Proxy - CLI Entry Point
 *
 * Usage:
 *   aga-proxy start --upstream "node server.js"     # stdio upstream
 *   aga-proxy start --upstream-url http://host:port  # HTTP upstream
 *   aga-proxy start --profile standard               # policy profile
 *   aga-proxy stop
 *   aga-proxy status
 *   aga-proxy export --output bundle.json
 *   aga-proxy verify bundle.json
 *
 * Copyright (c) 2026 Attested Intelligence Holdings LLC
 * SPDX-License-Identifier: MIT
 */

import { Command, InvalidArgumentError } from 'commander';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { GovernanceProxy } from './server.js';
import { parseUnambiguousJson } from './strict-json.js';
import { PROFILES, resolveProfile, auditOnlyWarningBanner } from './profiles.js';
import type { ToolPolicy } from './types.js';
import { parsePidFile } from './pid.js';
import {
  ProxyControlServer, DEFAULT_CONTROL_PORT,
  writeControlFile, removeControlFile, exportBundleToFile, ExportUnavailableError,
} from './control.js';

// Single-source the version from package.json (resolves from src/ via tsx and dist/proxy/ when published).
const PKG = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string };

const program = new Command();
let proxy: GovernanceProxy | null = null;
let control: ProxyControlServer | null = null;

function getDataDir(): string {
  return path.join(os.homedir(), '.aga-proxy');
}

function getPidFile(): string {
  return path.join(getDataDir(), 'proxy.pid');
}

program
  .name('aga-proxy')
  .description('AGA Governance Proxy - cryptographic runtime governance for MCP tool calls')
  .version(PKG.version);

// ── start ────────────────────────────────────────────────────

program
  .command('start')
  .description('Start the governance proxy')
  .option('-p, --port <port>', 'Proxy port', '18800')
  .option('--host <host>', 'Listener address; non-loopback exposure requires separate access controls', '127.0.0.1')
  .option('--control-port <port>', 'Loopback-only control port for out-of-process export/status (127.0.0.1)', String(DEFAULT_CONTROL_PORT))
  .option('--upstream <command>', 'Downstream MCP server command (stdio); split on whitespace, with no quoting, so no argument may contain a space')
  .option('--upstream-url <url>', 'Downstream MCP server URL (HTTP)')
  .option('--profile <name>', 'Policy profile: permissive, standard, restrictive', 'permissive')
  .option('--policy <path>', 'Custom policy JSON file')
  .option('--ephemeral', 'Deliberately use a throwaway signing key, ignoring AGA_GATEWAY_KEY / AGA_GATEWAY_KEY_FILE. Evidence stays integrity-verifiable but provenance cannot be pinned across restarts.')
  .action(startAction);

// Shared by `start` and `run` (identical option sets). `run` previously delegated by re-parsing
// argv through the start subcommand with 'start' left in the array, which commander rejects as a
// stray operand — `aga-proxy run` exited 1 on every invocation from 3.0.0 through 3.3.3 without
// ever reaching policy resolution. A shared action function cannot regress that way.
async function startAction(opts: { port: string; host: string; controlPort: string; upstream?: string; upstreamUrl?: string; profile: string; policy?: string; ephemeral?: boolean }) {
    const port = Number(opts.port);
    const controlPort = Number(opts.controlPort);
    if (![opts.port, opts.controlPort].every(v => /^\d+$/.test(v)) || ![port, controlPort].every(v => Number.isInteger(v) && v >= 0 && v <= 65535)) throw new Error('Ports must be decimal integers from 0 to 65535; zero allocates an available port');
    if (!opts.host.trim() || opts.host !== opts.host.trim()) throw new Error('Invalid listener address');
    let policy: ToolPolicy;

    if (opts.policy) {
      policy = parseUnambiguousJson(fs.readFileSync(opts.policy, 'utf-8')) as ToolPolicy;
    } else {
      // REL-04: an unrecognized profile name is a hard error, not a silent
      // fallback to 'permissive' (which is audit_only and denies nothing).
      const resolved = resolveProfile(opts.profile);
      if (!resolved) {
        console.error(
          `aga-proxy: unknown --profile '${opts.profile}'. Valid profiles: ${Object.keys(PROFILES).join(', ')}.\n` +
          `Refusing to start: silently falling back to 'permissive' would run in audit-only mode (no call denied).`,
        );
        process.exit(2);
      }
      policy = resolved;
    }

    // REL-04: audit_only permits everything — make that impossible to miss.
    if (policy.mode === 'audit_only') {
      console.error(auditOnlyWarningBanner(opts.policy ? `--policy ${opts.policy}` : `--profile ${opts.profile}`));
    }

    const upstream = opts.upstream ? parseUpstreamCommand(opts.upstream) : undefined;

    proxy = new GovernanceProxy({
      port,
      host: opts.host,
      policy,
      upstream,
      upstreamUrl: opts.upstreamUrl,
      // --ephemeral was accepted by the parser but never reached the proxy, so the flag did
      // nothing: an operator who asked for a throwaway key still got whichever key the
      // environment supplied, and an operator who set no key got one silently. A declared flag
      // that the entry point does not read is not a feature.
      ephemeral: opts.ephemeral === true,
    });

    proxy.on('started', ({ port: p }: { port: number }) => {
      console.log(`AGA Governance Proxy started on port ${p}`);
      console.log(`Policy mode: ${policy.mode}`);
      // The active signing identity, PUBLIC key only. An operator needs it BEFORE any bundle
      // exists: a verifier that reads the key out of the bundle it is checking proves nothing
      // about issuance, so this line is what makes an honest out-of-band pin possible. It was
      // added to GovernanceProxy in 3.5.0's tree as describeKey() and never called from here,
      // which left the shipped binary silent about its own key.
      console.log(`Signing ${proxy!.describeKey()}`);
      if (proxy!.keyIsEphemeral) {
        console.log('  This key is EPHEMERAL: it rotates on restart, so do not pin it. Set AGA_GATEWAY_KEY or AGA_GATEWAY_KEY_FILE to persist it (see docs/USING.md).');
      }
      if (opts.upstream) console.log(`Upstream (stdio): ${opts.upstream}`);
      if (opts.upstreamUrl) console.log(`Upstream (HTTP): ${opts.upstreamUrl}`);
    });

    proxy.on('error', (err: Error) => {
      console.error(`Proxy error: ${err.message}`);
    });

    // Ensure data dir exists
    const dataDir = getDataDir();
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

    await proxy.start();

    // Write PID file
    fs.writeFileSync(getPidFile(), String(process.pid));

    // Loopback-only control channel so a SEPARATE `aga-proxy export`/`status` invocation can reach
    // this process's live in-memory ledger. Bind failure (e.g. control port already in use) is
    // NON-FATAL: governance is the primary job and keeps running; only out-of-process export is
    // unavailable until the collision is resolved (pass a free --control-port).
    control = new ProxyControlServer(proxy);
    try {
      const bound = await control.start(controlPort);
      writeControlFile(dataDir, { host: bound.address, port: bound.port, pid: process.pid });
      console.log(`Control channel (loopback ${bound.address}:${bound.port}): a separate 'aga-proxy export' can reach this session's live ledger.`);
    } catch (err) {
      control = null;
      console.error(`[aga-proxy] Control channel not started on port ${controlPort} (${(err as Error).message}). Governance is unaffected; out-of-process export is disabled until you retry with a free --control-port.`);
    }

    // Graceful shutdown
    const shutdown = async () => {
      console.log('\nShutting down...');
      if (control) {
        await control.stop();
        control = null;
      }
      removeControlFile(dataDir);
      if (proxy) {
        await proxy.stop();
        try { fs.unlinkSync(getPidFile()); } catch { /* ok */ }
      }
      process.exit(0);
    };

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}

// ── run (foreground, alias for start) ────────────────────────

program
  .command('run')
  .description('Run proxy in foreground (same as start, Ctrl+C to stop)')
  .option('-p, --port <port>', 'Proxy port', '18800')
  .option('--host <host>', 'Listener address; non-loopback exposure requires separate access controls', '127.0.0.1')
  .option('--control-port <port>', 'Loopback-only control port (127.0.0.1)', String(DEFAULT_CONTROL_PORT))
  .option('--upstream <command>', 'Downstream MCP server command (stdio); split on whitespace, with no quoting, so no argument may contain a space')
  .option('--upstream-url <url>', 'Downstream MCP server URL (HTTP)')
  .option('--profile <name>', 'Policy profile', 'permissive')
  .option('--policy <path>', 'Custom policy JSON file')
  // `run` and `start` share one action, so they must share one option set — a flag missing here is
  // silently dropped by commander for `run` only, which is exactly the class of split this comment
  // block already warns about above.
  .option('--ephemeral', 'Deliberately use a throwaway signing key, ignoring AGA_GATEWAY_KEY / AGA_GATEWAY_KEY_FILE. Evidence stays integrity-verifiable but provenance cannot be pinned across restarts.')
  .action(startAction);

// ── stop ─────────────────────────────────────────────────────

program
  .command('stop')
  .description('Stop the running proxy')
  .action(async () => {
    const pidFile = getPidFile();
    let held: string;
    try {
      held = fs.readFileSync(pidFile, 'utf-8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      console.log('No running proxy found');
      return;
    }
    const pid = parsePidFile(held);
    if (pid === null) {
      console.log('The PID file does not hold a valid process id; nothing was signalled. Remove it by hand: ' + pidFile);
      process.exitCode = 1;
      return;
    }
    try {
      process.kill(pid, 'SIGTERM');
      console.log(`Sent SIGTERM to proxy (PID ${pid})`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ESRCH') {
        console.log(`Process ${pid} could not be signalled, and the PID file stays: ${(error as Error).message}`);
        process.exitCode = 1;
        return;
      }
      console.log('Proxy process not found, cleaning up PID file');
    }
    fs.rmSync(pidFile, { force: true }); // the proxy may have removed it first
  });

// ── status ───────────────────────────────────────────────────

program
  .command('status')
  .description('Show proxy status')
  .action(async () => {
    if (proxy) {
      console.log(JSON.stringify(proxy.getStatus(), null, 2));
    } else {
      let held: string;
      try {
        held = fs.readFileSync(getPidFile(), 'utf-8'); // as in stop: the proxy may remove it at any moment
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        console.log(JSON.stringify({ running: false }, null, 2));
        return;
      }
      const pid = parsePidFile(held);
      try {
        if (pid === null) throw new Error('invalid pid file');
        process.kill(pid, 0); // Check if alive
        console.log(JSON.stringify({ running: true, pid }, null, 2));
      } catch (error) {
        // As in stop: only ESRCH says that the process is gone. One that may not be signalled is there.
        const there = pid !== null && (error as NodeJS.ErrnoException).code !== 'ESRCH';
        console.log(JSON.stringify(there ? { running: true, pid } : { running: false, stale_pid: pid }, null, 2));
      }
    }
  });

// ── export ───────────────────────────────────────────────────

program
  .command('export')
  .description('Export the canonical SEP evidence bundle from the running proxy (in-process, or a live proxy over its loopback control channel)')
  .option('-o, --output <path>', 'Output file', 'evidence-bundle.json')
  .option('--force', 'Replace the output file if it already exists (default: refuse, never destroy an existing file)')
  .action(async (opts) => {
    // Two paths, one artifact: if this process IS the running proxy, export its ledger directly;
    // otherwise reach the live proxy over 127.0.0.1 using the control port it published in the data
    // dir. Never emit an empty bundle when no proxy is running — fail loudly instead.
    try {
      const res = await exportBundleToFile({ proxy, dataDir: getDataDir(), output: opts.output, force: opts.force === true });
      console.log(`Evidence bundle exported to ${res.output} (${res.receiptCount} receipts, via ${res.source})`);
    } catch (err) {
      if (err instanceof ExportUnavailableError) {
        console.error(err.message);
      } else {
        console.error(`Export failed: ${err instanceof Error ? err.message : String(err)}`);
      }
      process.exit(1);
    }
  });

// ── verify ───────────────────────────────────────────────────

/** Commander option parser for verify's --pin and --allow. Commander would take the next argument as
 *  the value even when it is another option, and would let a later value replace an earlier one; both
 *  are usage errors (exit 2) under VERIFICATION_RULE.md section 6, as in the other verifiers' CLIs.
 *  An argument that begins with "-" is an option, and no pin and no allow-list begins with "-", so
 *  refusing that prefix loses nothing. */
function onlyOnce(value: string, previous: string | undefined): string {
  if (value.startsWith('-')) throw new InvalidArgumentError('needs a value');
  if (previous !== undefined) throw new InvalidArgumentError('given more than once');
  return value;
}

program
  .command('verify <bundle>')
  .description('Verify an SEP evidence bundle offline under VERIFICATION_RULE.md (suites Ed25519-SHA256-JCS and ML-DSA-65+Ed25519-SHA256-JCS). Pass --pin <key> to also prove provenance against a key obtained independently.')
  .option('--pin <hex>', "expected signing key, obtained independently: the suite's full public key in lowercase hex (64 characters for Ed25519-SHA256-JCS, 3984 for ML-DSA-65+Ed25519-SHA256-JCS)", onlyOnce)
  .option('--allow <list>', 'accepted suites: legacy-ok (both, the default), hybrid-only, or comma-separated suite identifiers', onlyOnce)
  // VERIFICATION_RULE.md section 6: a usage error (no bundle, an unknown option, an option without
  // its value or given twice, a malformed --allow) is exit 2.
  .exitOverride((err) => { process.exit(err.exitCode === 0 ? 0 : 2); })
  .action(async (bundlePath, opts) => {
    // ONE canonical, sound verifier for the whole package (src/sep §6): recomputes every
    // leaf, rebuilds the Merkle root as a 0..N-1 bijection, validates the signed checkpoint,
    // and checks provenance only against the pinned key. (The previous proxy-local verifier,
    // which trusted each receipt's own embedded key and skipped the checkpoint, was removed.)
    // The bundle is verified as TEXT, so a repeated member name in any object is FAILED.
    const { verifySepBundleText, parseAllowList } = await import('../sep/index.js');
    const allow = parseAllowList(opts.allow ?? 'legacy-ok');
    if (allow === null) {
      console.error('Usage error: --allow must be legacy-ok, hybrid-only, or comma-separated suite identifiers');
      process.exit(2);
    }
    // Every FAILED verdict carries the metadata line (VERIFICATION_RULE.md section 6), an unreadable
    // file's too. Bytes that are not UTF-8 fail the reading clause (section 4), whose step is unambiguous_json.
    const noTrust = 'suite class: unknown; key trust: none; time evidence: signer clock; continuity: not applicable (the present format does not link checkpoints)';
    let bytes: Buffer;
    try {
      bytes = fs.readFileSync(bundlePath);
    } catch (e) {
      console.log(`FAILED: could not read the bundle (${e instanceof Error ? e.message : String(e)})`);
      console.log(noTrust);
      process.exit(1);
    }
    let raw: string;
    try {
      raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      console.log('FAIL  unambiguous_json');
      console.log('\nFAILED: the bundle is not UTF-8');
      console.log(noTrust);
      process.exit(1);
    }
    const result = verifySepBundleText(raw, opts.pin, { allow });
    for (const s of result.steps) console.log(`${s.ok ? 'PASS' : 'FAIL'}  ${s.name}`);
    console.log(`\n${result.summary}`);
    console.log(`suite class: ${result.suiteClass ?? 'unknown'}; key trust: ${result.keyTrust}; time evidence: signer clock; continuity: not applicable (the present format does not link checkpoints)`);
    if (opts.pin === undefined) console.log('(no --pin given: integrity only; use --pin <expected_public_key> with an independently obtained key)');
    // VERIFICATION_RULE.md section 6: VERIFIED 0, FAILED 1, UNSUPPORTED_PROFILE 3 (a suite or format
    // version this build does not implement; NOT a failure of the bundle's content), FAILED for policy 4.
    process.exit(result.verdict === 'VERIFIED' ? 0
      : result.verdict === 'UNSUPPORTED_PROFILE' ? 3
        : result.reason === 'policy' ? 4 : 1);
  });

// ── policy ───────────────────────────────────────────────────

const policyCmd = program.command('policy').description('Policy management');

policyCmd
  .command('show')
  .description('Show current policy')
  .action(() => {
    if (!proxy) {
      console.error('Proxy not running in this process.');
      process.exit(1);
    }
    console.log(JSON.stringify(proxy.getStatus(), null, 2));
  });

policyCmd
  .command('switch <profile>')
  .description('Switch policy profile')
  .action(async (profile) => {
    if (!proxy) {
      console.error('Proxy not running in this process.');
      process.exit(1);
    }
    // REL-04: own-property lookup, so `policy switch constructor` (etc.) resolves undefined and is
    // rejected, matching the `start --profile` guard rather than picking up an Object.prototype key.
    const newPolicy = resolveProfile(profile);
    if (!newPolicy) {
      console.error(`Unknown profile: ${profile}. Available: ${Object.keys(PROFILES).join(', ')}`);
      process.exit(1);
    }
    await proxy.switchPolicy(newPolicy);
    console.log(`Switched to ${profile} profile`);
  });

// ── helpers ──────────────────────────────────────────────────

function parseUpstreamCommand(cmd: string): { command: string; args: string[] } {
  const parts = cmd.split(/\s+/);
  return { command: parts[0], args: parts.slice(1) };
}

// ── main ─────────────────────────────────────────────────────

export { GovernanceProxy } from './server.js';
export { evaluate, resetRateLimits } from './evaluator.js';
export { PROFILES, PERMISSIVE, STANDARD, RESTRICTIVE } from './profiles.js';
export type { ToolPolicy, ToolConstraint, ToolCallDecision, ProxyConfig } from './types.js';

// The commands of this program (Commander adds "help").
const ROOT_COMMANDS: ReadonlySet<string> = new Set(['start', 'run', 'stop', 'status', 'export', 'verify', 'policy', 'help']);

/** VERIFICATION_RULE.md section 6 for `aga-proxy verify`, applied to the raw arguments before
 *  commander reads them, with the same contract as aga-verify, the JavaScript reference and both Go
 *  verifiers. Commander alone would differ: it treats --version and -V as program options anywhere,
 *  splits a cluster that begins with -V (-Vh) into the version flag, reads a lone "-" as a path, and
 *  lets its help command ignore what follows the command name; help or the version would then print
 *  and exit 0 with a bundle given. Here:
 *  - help verify followed by anything (help verify b.json) is a usage error; help, help verify and
 *    every other use of the help command (help policy switch) are left to Commander;
 *  - before "--", the only options are --pin <key>, --allow <list> (each also as --pin=<key> and
 *    --allow=<list>), and --help, -h or --version, the last three only when they are the one
 *    argument; anything else that begins with "-" (-V, a cluster such as -Vh, a lone "-") is an
 *    unknown option;
 *  - no option value begins with "-";
 *  - after "--" every argument is a bundle path.
 *  - an empty bundle path is a usage error;
 *  - unless the list begins with another of this program's commands, any argument before "verify"
 *    is refused: an option with a value, an unknown option or a command name included
 *    (--pin <key> verify b.json, --version --pubkey <key> verify b.json, -V start verify b.json,
 *    and also --version export -o verify, where "verify" is another command's value).
 *  An empty --pin value is a pin that is not a well-formed key (FAILED, exit 1, when the bundle's suite
 *  is implemented), as an empty --pubkey is in the other four verifiers; --pin= is an equals form.
 *  The equals form --pin=<key> stays accepted, as in earlier releases of this command, and --allow,
 *  new in this release, is accepted in the same form, --allow=<list> (the other four verifiers take
 *  neither equals form; that is a usage error there, never exit 0).
 *  Every refusal is a usage error, exit 2. Returns the refusal's message, or null; exported for tests. */
export function verifyArgumentsRefusal(argv: readonly string[]): string | null {
  // Commander's help command reads only the command name after it and would print that command's
  // help, exit 0, whatever followed: help verify b.json never reads b.json.
  if (argv[0] === 'help' && argv[1] === 'verify' && argv.length > 2) return 'help verify takes no further argument';
  // A list that begins with another command of this program belongs to that command (export -o
  // verify). Otherwise any argument before the word verify, a command name included, is refused.
  if (argv.length === 0 || (ROOT_COMMANDS.has(argv[0]) && argv[0] !== 'verify')) return null;
  const at = argv.indexOf('verify');
  if (at === -1) return null;
  if (at > 0) return 'unexpected argument before verify';
  const rest = argv.slice(1);
  const end = rest.indexOf('--');
  const options = end === -1 ? rest : rest.slice(0, end);
  for (let i = 0; i < options.length; i++) {
    const a = options[i];
    if (!a.startsWith('-')) {
      if (a === '') return 'an empty bundle path is a usage error';
      continue;
    }
    if (a === '--pin' || a === '--allow') {
      const value = options[++i];
      if (value === undefined) return `${a} needs a value`;
      if (value.startsWith('-')) return `${a} needs a value, and no option value begins with "-"`;
      continue;
    }
    const eq = /^(--pin|--allow)=(.*)$/s.exec(a);
    if (eq) {
      if (eq[2].startsWith('-')) return `${eq[1]} needs a value, and no option value begins with "-"`;
      continue;
    }
    if (a === '--help' || a === '-h' || a === '--version') {
      if (rest.length !== 1) return `${a} stands alone: with a bundle or another option it is a usage error`;
      continue;
    }
    return `unknown option: ${a}`;
  }
  if (end !== -1 && rest.slice(end + 1).includes('')) return 'an empty bundle path is a usage error';
  return null;
}

// Only parse CLI if run directly
const isDirectRun = process.argv[1]?.includes('proxy') || process.argv[1]?.includes('aga-proxy');
if (isDirectRun) {
  const refusal = verifyArgumentsRefusal(process.argv.slice(2));
  if (refusal !== null) {
    console.error(`error: ${refusal}`);
    process.exit(2);
  }
  program.parseAsync().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
