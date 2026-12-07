/**
 * Canonical JSON for the AGA SEP profile (JCS-profile, sorted-key).
 *
 * Built by STRING CONCATENATION in lexicographic key order — BYTE-IDENTICAL to the normative
 * reference verifier (aga-receipt-spec/verify/verify-sep.mjs §canon) and to the Python/Go
 * stacks (all sort keys lexicographically). It deliberately does NOT route through
 * `JSON.stringify` of a rebuilt object: V8 re-orders integer-like keys NUMERICALLY (own-property
 * enumeration), so `{"22":..,"3":..}` would serialize as 3,22 here but 22,3 (lexicographic)
 * everywhere else — a cross-stack divergence on legitimate data (e.g. a port map in tool args).
 * Concatenation also keeps a "__proto__" key as an ordinary key (injective; no prototype-setter
 * pitfall). `JSON.stringify` is used only for the atomic pieces (keys, string/number/bool/null
 * leaves) so escaping matches JS exactly.
 *
 * Depth-bounded: input nested beyond MAX_CANON_DEPTH throws a CONTROLLED error well before a
 * stack overflow, so emit/verify can fail closed instead of crashing (anti-DoS).
 */
export const MAX_CANON_DEPTH = 100;

/**
 * Lone (unpaired) UTF-16 surrogate detector. A signed string carrying an unpaired surrogate is
 * invalid Unicode. Go's encoding/json does NOT reject a lone \uD800-\uDFFF escape (it decodes it to
 * U+FFFD), so the text parser (strict-json.ts) and both Go verifiers refuse the escape before
 * decoding (VERIFICATION_RULE.md section 4, before step 1). Rejecting it here as well (throw, caught
 * by the verifier's never-throw try/catch -> FAILED) covers a value handed in already parsed. Valid
 * surrogate PAIRS (astral chars / emoji) are unaffected.
 */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * RFC 8785 over the JSON data model only. A value JSON has no form for (undefined, a function, a
 * symbol, a bigint, NaN or an infinity) throws. 3.6.7 threw on a bigint too; for undefined, a
 * function or a symbol it wrote `undefined` text as a member and nothing as an array element (and
 * nothing for a hole), bytes no other stack derives from the written bundle, so a signature over
 * them could not be checked; it wrote NaN and an infinity as `null`, as the bundle's writer does,
 * and 4.0.0 refuses them in anything signed as well. The one exception is an object member whose
 * value is undefined, which is omitted, as JSON.stringify omits it when the object is written, so
 * the signed bytes match the written ones. The name of every member that is kept is held to the
 * same lone-surrogate check as a string value.
 */
export function canonicalize(obj: unknown): string {
  const rec = (o: unknown, depth: number): string => {
    if (depth > MAX_CANON_DEPTH) throw new Error(`canonicalize: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
    if (o === null || typeof o === 'boolean') return JSON.stringify(o);
    if (typeof o === 'string') {
      if (LONE_SURROGATE.test(o)) throw new Error('canonicalize: lone surrogate');
      return JSON.stringify(o);
    }
    if (typeof o === 'number') {
      if (!Number.isFinite(o)) throw new Error(`canonicalize: ${o} has no JSON form`);
      return JSON.stringify(o);
    }
    if (typeof o !== 'object') throw new Error(`canonicalize: a value of type ${typeof o} has no JSON form`);
    if (Array.isArray(o)) return '[' + Array.from(o, (v) => rec(v, depth + 1)).join(',') + ']'; // a hole is undefined: throws
    const m = o as Record<string, unknown>;
    return '{' + Object.keys(m).filter((k) => m[k] !== undefined).sort().map((k) => {
      if (LONE_SURROGATE.test(k)) throw new Error('canonicalize: lone surrogate in a member name');
      return JSON.stringify(k) + ':' + rec(m[k], depth + 1);
    }).join(',') + '}';
  };
  return rec(obj, 0);
}

/**
 * The form the arguments hash takes (receipt.ts, argumentsHash): 3.6.7's canonicalize, line for line.
 * No verifier recomputes an arguments hash, so none of canonicalize's 4.0.0 checks protects anything
 * there, and every input 3.6.7 hashed is hashed to the same bytes: a member name holding an unpaired
 * surrogate is written as JSON.stringify writes it; a number with no JSON form (JSON.parse reads 1e400
 * as Infinity) is written as null; an undefined, function or symbol member is written as `undefined`
 * text, and in an array as nothing, as is a hole; a function or a symbol at the top level gives no
 * text, so hashing it throws, as in 3.6.7 (argumentsHash returns '' for undefined arguments before
 * this is called). It throws where 3.6.7 threw, for example on an
 * unpaired surrogate in a string value, on nesting deeper than MAX_CANON_DEPTH, and on a bigint
 * (JSON.stringify's TypeError). Not exported from the package.
 */
export function canonicalizeArguments(obj: unknown): string {
  const rec = (o: unknown, depth: number): string => {
    if (depth > MAX_CANON_DEPTH) throw new Error(`canonicalize: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
    if (typeof o === 'string' && LONE_SURROGATE.test(o)) throw new Error('canonicalize: lone surrogate');
    if (o === null || typeof o !== 'object') return JSON.stringify(o);
    if (Array.isArray(o)) return '[' + o.map((v) => rec(v, depth + 1)).join(',') + ']';
    const m = o as Record<string, unknown>;
    return '{' + Object.keys(m).sort().map((k) => JSON.stringify(k) + ':' + rec(m[k], depth + 1)).join(',') + '}';
  };
  return rec(obj, 0);
}

/**
 * SEP escape hatch (emit-side only): refuses a raw number, a bigint or an object in a signed receipt
 * field, so the JCS-profile vs strict-RFC-8785 number-serialization gap can never diverge across
 * language stacks. It is the first of buildReceipt's checks: the member types that follow it
 * (receipt.ts, RECEIPT_MEMBER_TYPES; VERIFICATION_RULE.md section 3) narrow each member but the
 * signature further, and the verifiers held to VERIFICATION_RULE.md apply those member types too
 * (its section 8: the Python reference verifier is not held to the rule and does not).
 * Note: the signed checkpoint's `leaf_count` is a deliberate exception — it is a small non-negative
 * integer the reference verifier compares numerically (`cp.leaf_count === receipts.length`), and small
 * integers serialize identically under JSON.stringify and RFC-8785, so it carries no divergence risk.
 */
export function assertSignedReceiptFieldsAreStrings(obj: Record<string, unknown>, where = 'receipt'): void {
  for (const [k, v] of Object.entries(obj)) {
    if (v === null) continue;
    const t = typeof v;
    if (t === 'number' || t === 'bigint') {
      throw new Error(`SEP signed-field guard: ${where}.${k} is ${t}; buildReceipt writes no number or bigint in a signed receipt field (emit numbers as strings).`);
    }
    if (t === 'object') {
      throw new Error(`SEP signed-field guard: ${where}.${k} is an object; SEP ${where} fields must be flat scalars.`);
    }
  }
}
