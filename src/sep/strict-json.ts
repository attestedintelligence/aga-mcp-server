/**
 * Unambiguous JSON. Rejects input in which any object has two members with the same name (names are
 * compared after escape decoding, so "a" and "a" are one name), and input nested deeper than a
 * limit, before JSON.parse. JSON.parse, Go's encoding/json and Python's json keep the LAST of repeated
 * members while other readers keep the first, so a signed object with a repeated member can show two
 * readers two different values under one valid signature (VERIFICATION_RULE.md section 4, before
 * step 1). It also rejects a string or member name holding an unpaired surrogate (a lone \uD800-\uDFFF
 * escape): Go's encoding/json decodes one to U+FFFD, so the same text would read differently there.
 *
 * Inside this package, bundle verification (verifySepBundleText) and `aga-ledger open` call it, and pass no
 * node limit, because a large bundle legitimately has more than 100000 values; the proxy parses
 * policies and wire messages with its own copy, src/proxy/strict-json.ts.
 */
export interface StrictJsonLimits {
  /** Deepest nesting accepted. Default 1024. */
  maxDepth?: number;
  /** Most values accepted. Default 100000; Infinity for no limit. */
  maxNodes?: number;
}

const NUMBER_OR_LITERAL = /(?:null|true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
const WHITESPACE = /[\x20\t\r\n]/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

export function parseUnambiguousJson(raw: string, limits: StrictJsonLimits = {}): unknown {
  // Higher than the signed-argument canonicalization limit so attributable tool
  // requests still reach the existing DENIED-receipt path for excessive depth.
  const maxDepth = limits.maxDepth ?? 1024;
  const maxNodes = limits.maxNodes ?? 100000;
  let at = 0, nodes = 0;
  const fail = (): never => { throw new SyntaxError('Invalid or ambiguous JSON'); };
  const space = () => { while (at < raw.length && WHITESPACE.test(raw[at]!)) at++; };
  const string = (): string => {
    const start = at++;
    while (at < raw.length) {
      const c = raw[at++]!;
      if (c === '"') {
        const s = JSON.parse(raw.slice(start, at)) as string;
        return LONE_SURROGATE.test(s) ? fail() : s;
      }
      if (c === '\\') at++;
    }
    return fail();
  };
  const value = (depth: number): void => {
    if (depth > maxDepth || ++nodes > maxNodes) fail();
    space(); const c = raw[at];
    if (c === '"') { string(); return; }
    if (c === '{' || c === '[') {
      const object = c === '{', close = object ? '}' : ']';
      const names = new Set<string>(); at++; space();
      if (raw[at] === close) { at++; return; }
      for (;;) {
        space();
        if (object) {
          if (raw[at] !== '"') fail();
          const key = string(); if (names.has(key)) fail(); names.add(key);
          space(); if (raw[at++] !== ':') fail();
        }
        value(depth + 1); space();
        if (raw[at] === close) { at++; return; }
        if (raw[at++] !== ',') fail();
      }
    }
    NUMBER_OR_LITERAL.lastIndex = at;
    const match = NUMBER_OR_LITERAL.exec(raw);
    if (!match) fail(); else at += match[0].length;
  };
  value(0); space(); if (at !== raw.length) fail();
  return JSON.parse(raw) as unknown;
}
