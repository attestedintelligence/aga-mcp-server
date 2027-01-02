/**
 * AGA Governance Proxy - Types
 * Adapted from the internal AGA governance gateway's type definitions.
 *
 * Copyright (c) 2026 Attested Intelligence Holdings LLC
 * SPDX-License-Identifier: MIT
 */

export interface ToolConstraint {
  name: string;
  allowed: boolean;
  max_calls_per_minute?: number;
  path_prefix?: string;
  path_keys?: string[];
  denied_patterns?: string[];
}

export interface ToolPolicy {
  mode: 'allowlist' | 'denylist' | 'audit_only';
  constraints: Record<string, ToolConstraint>;
}

/**
 * What a receipt of the proxy gives as its `reason`. The set is fixed, so nothing that a client or a policy wrote can
 * stand in a signed reason: no path, no pattern, no method name.
 */
export type ReasonCode =
  // PERMITTED
  | 'audit_only' | 'tool_allowed' | 'tool_not_denied' | 'method_unchecked'
  // DENIED by the policy
  | 'tool_denied' | 'tool_not_listed' | 'tool_disallowed' | 'policy_unknown' | 'rate_exceeded'
  | 'path_invalid' | 'path_outside' | 'pattern_denied' | 'method_denied'
  // DENIED before the policy was asked
  | 'call_invalid' | 'arguments_unreadable' | 'notification_refused';

export interface ToolCallDecision {
  allowed: boolean;
  /** Goes into the receipt. */
  code: ReasonCode;
  /** The sentence for the client that made the call. It can quote an argument or the policy, and is not signed. */
  reason: string;
  tool_name: string;
  policy_mode: string;
}

export interface ProxyConfig {
  port: number;
  upstream: string;
  upstreamType: 'stdio' | 'http';
  policy: ToolPolicy;
  dataDir: string;
}

export const DEFAULT_PROXY_PORT = 18800;
export const DEFAULT_DATA_DIR = '.aga-proxy';
