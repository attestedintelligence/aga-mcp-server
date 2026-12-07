/**
 * Reject ambiguous member names and excessive nesting before JSON.parse.
 *
 * The proxy's own reader for wire messages, upstream replies and policy files, kept as in 3.6.7. It
 * does NOT refuse an unpaired surrogate escape, as src/sep/strict-json.ts (the bundle verifier's
 * reader) does: an upstream reply that cuts a string inside an emoji holds one, and refusing it here
 * would fail every call pending on a stdio upstream. Nothing parsed here is signed before it is checked: a receipt
 * holds the request's method, id and tool name, which the request checks in server.ts refuse (an
 * Invalid Request, or a DENIED receipt as UNKNOWN) when they hold one, an arguments hash, and a
 * reason that may quote an argument's value (evaluator.ts) only after the arguments hash has refused
 * arguments whose values hold one; canonicalize() refuses a lone surrogate in anything signed.
 */
export function parseUnambiguousJson(raw: string): unknown {
  let at = 0, nodes = 0;
  const fail = (): never => { throw new SyntaxError('Invalid or ambiguous JSON'); };
  const space = () => { while (at < raw.length && /[\x20\t\r\n]/.test(raw[at]!)) at++; };
  const string = (): string => {
    const start = at++;
    while (at < raw.length) {
      const c = raw[at++]!;
      if (c === '"') return JSON.parse(raw.slice(start, at)) as string;
      if (c === '\\') at++;
    }
    return fail();
  };
  const value = (depth: number): void => {
    // Higher than the signed-argument canonicalization limit so attributable tool
    // requests still reach the existing DENIED-receipt path for excessive depth.
    if (depth > 1024 || ++nodes > 100000) fail();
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
    const match = /^(?:null|true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(raw.slice(at));
    if (!match) fail(); else at += match[0].length;
  };
  value(0); space(); if (at !== raw.length) fail();
  return JSON.parse(raw) as unknown;
}
