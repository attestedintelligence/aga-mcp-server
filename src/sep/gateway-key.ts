// Gateway signing-key resolution — the ONE place both binaries read the operator's key contract.
//
// Two of this package's three bins read it, `aga-mcp-server` and `aga-proxy`; `aga-ledger` has a key
// file of its own. Before this module only the MCP server
// honoured AGA_GATEWAY_KEY / AGA_GATEWAY_KEY_FILE; `aga-proxy` called generateSigner() unconditionally,
// so an operator who correctly set the variable and started the proxy was **silently ignored** — no
// effect and no warning, and their evidence bundles were unpinnable without them ever being told.
// That is worse than unsupported: silence defeats a correct configuration.
//
// Both binaries now call resolveGatewaySigner(). One contract, one implementation, one set of
// warnings. Do NOT introduce a second variable name for the proxy: one installable must not have two
// key contracts.
import { readFileSync } from 'node:fs';
import { generateSigner, seedFromHex, signerFromSeed, type SepSigner } from './crypto.js';

/** How the active signing key was obtained. `ephemeral` means provenance cannot be pinned. */
export type GatewayKeySource =
  | 'AGA_GATEWAY_KEY'
  | 'AGA_GATEWAY_KEY_FILE'
  | 'ephemeral'
  | 'ephemeral-requested';

export interface ResolvedGatewayKey {
  signer: SepSigner;
  /** Present only when the key was generated here; callers may persist it. Never logged. */
  seed?: Uint8Array;
  source: GatewayKeySource;
  /** True when the key rotates on restart, so a pinned verifier will fail after one. */
  ephemeral: boolean;
}

export interface ResolveGatewayKeyOptions {
  /** Caller explicitly asked for a throwaway key: skip the environment, warn once, no error. */
  forceEphemeral?: boolean;
  /** Label used in log lines, e.g. 'aga' or 'aga-proxy'. */
  logPrefix?: string;
  /**
   * Seed to use when no key is given, or an ephemeral one is asked for. The MCP server passes its portal keypair's secret so
   * the unconfigured case keeps the exact behaviour it has always had; the proxy passes nothing and
   * gets a fresh random key. Extracting the resolver must not silently change either binary — only
   * where the code lives.
   */
  fallbackSeed?: Uint8Array;
  /**
   * Where warnings go. MUST default to stderr: the MCP server speaks JSON-RPC on stdout and any
   * stray byte there corrupts the stream.
   */
  warn?: (message: string) => void;
}

const EPHEMERAL_NOTE =
  'it rotates on restart, so evidence-bundle provenance cannot be pinned across restarts. ' +
  'Set AGA_GATEWAY_KEY (64-hex 32-byte seed) or AGA_GATEWAY_KEY_FILE to persist it. See docs/USING.md.';

const UNUSABLE = {
  AGA_GATEWAY_KEY: 'AGA_GATEWAY_KEY is set, but it does not hold an Ed25519 seed, 64 hex characters.',
  AGA_GATEWAY_KEY_FILE: 'AGA_GATEWAY_KEY_FILE is set, but its file cannot be read or does not hold an Ed25519 seed, 64 hex characters.',
};

/** The signer of a key that was given, or an error that names the variable. */
function signerFrom(variable: keyof typeof UNUSABLE, read: () => string): SepSigner {
  try { return signerFromSeed(seedFromHex(read())); } catch {
    // The caught error is not passed on, because its text can hold the file's path.
    throw new Error(`${UNUSABLE[variable]} Correct it or unset it. With neither AGA_GATEWAY_KEY nor AGA_GATEWAY_KEY_FILE set, each start signs with a new key.`);
  }
}

/**
 * Resolve the gateway signing key from the operator's environment.
 *
 * Order: AGA_GATEWAY_KEY, then AGA_GATEWAY_KEY_FILE, then a fresh ephemeral key. A variable that holds
 * the empty string counts as not set, because some hosts pass an empty field on like that.
 *
 * A key that is given and cannot be used **throws**, and both programs end before they listen. Up to
 * 4.0.0 they warned and signed with a throwaway key: the records of that run could never be checked
 * against the key that the operator had handed out, and only a line on stderr said so. The second
 * variable is not tried after the first one failed.
 *
 * Never logs key material, and no error holds any: only the name of the variable.
 */
export function resolveGatewaySigner(options: ResolveGatewayKeyOptions = {}): ResolvedGatewayKey {
  const prefix = options.logPrefix ?? 'aga';
  const warn = options.warn ?? ((m: string) => console.error(m));

  // One ephemeral path, so fallbackSeed is honoured identically wherever we land here.
  const makeEphemeral = (source: GatewayKeySource): ResolvedGatewayKey => {
    if (options.fallbackSeed) {
      return { signer: signerFromSeed(options.fallbackSeed), source, ephemeral: true };
    }
    const { signer, seed } = generateSigner();
    return { signer, seed, source, ephemeral: true };
  };

  if (options.forceEphemeral) {
    warn(`[${prefix}] Using an EPHEMERAL gateway signing key by request (--ephemeral); ${EPHEMERAL_NOTE}`);
    return makeEphemeral('ephemeral-requested');
  }

  const envKey = process.env.AGA_GATEWAY_KEY;
  const keyFile = process.env.AGA_GATEWAY_KEY_FILE;
  if (envKey) {
    return { signer: signerFrom('AGA_GATEWAY_KEY', () => envKey), source: 'AGA_GATEWAY_KEY', ephemeral: false };
  }
  if (keyFile) {
    return { signer: signerFrom('AGA_GATEWAY_KEY_FILE', () => readFileSync(keyFile, 'utf8')), source: 'AGA_GATEWAY_KEY_FILE', ephemeral: false };
  }

  warn(`[${prefix}] Using an EPHEMERAL gateway signing key; ${EPHEMERAL_NOTE}`);
  return makeEphemeral('ephemeral');
}

/**
 * One line naming the active identity, for a startup banner.
 *
 * An operator needs the public key to pin it out of band, and a verifier that reads the key out of
 * the bundle it is checking proves nothing about issuance — so printing it here, before any bundle
 * exists, is what makes honest pinning possible.
 */
export function describeGatewayKey(resolved: ResolvedGatewayKey): string {
  const origin = resolved.ephemeral ? 'ephemeral, rotates on restart' : `persisted via ${resolved.source}`;
  return `gateway key ${resolved.signer.publicKeyHex} (${origin})`;
}
