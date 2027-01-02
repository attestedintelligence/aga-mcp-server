#!/usr/bin/env node
/** The program behind the command `aga-ledger`. */
import { readFileSync, writeSync } from 'node:fs';
import { run, USAGE, type Say } from './commands.js';

/** A line has been shown once the system has taken it. If nobody reads any more, that is an error and not a crash. */
function to(stream: NodeJS.WriteStream): Say {
  stream.on('error', () => undefined);
  return (line) => new Promise((resolve, reject) => { stream.write(`${line}\n`, (error) => { if (error) reject(error); else resolve(); }); });
}

async function input(): Promise<Uint8Array> {
  const parts: Buffer[] = [];
  for await (const part of process.stdin) parts.push(part as Buffer);
  return Buffer.concat(parts);
}

const args = process.argv.slice(2), say = to(process.stdout), warn = to(process.stderr);
/** The recorder's exit code, once it has one. */
let answered: number | undefined;
if (args[0] === 'hook') {
  // The runtime reads the standard output as the recorder's answer. What a rule prints goes where errors go.
  Object.defineProperty(process, 'stdout', { value: process.stderr });
  // A rule, or what its file imports, can end this process, also with exit code 0. Before the answer that refuses the call,
  // and afterwards the answer stands.
  if (args.some((one) => one.startsWith('--rules'))) process.on('exit', () => {
    process.exitCode = answered ?? 2;
    if (answered !== undefined) return;
    try { writeSync(2, 'aga: refused, because the rules ended the recorder\n'); } catch { /* the exit code is the answer */ }
  });
}
// Only when nothing else is asked: with a command beside it, exit code 0 would look as if the command had run.
const alone = args.length === 1 ? args[0] : '';
if (alone === '--help' || alone === '-h') await say(USAGE);
else if (alone === '--version') await say((JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string }).version);
else process.exitCode = answered = await run(args, say, warn, input);
// Everything has been said by now. An input that does not end, or what a rules file has started, would keep the process.
setTimeout(() => { process.exit(); }, 100).unref();
