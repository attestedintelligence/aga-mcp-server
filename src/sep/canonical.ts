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
 * symbol, a bigint, NaN or an infinity) throws: JSON.stringify would have written `undefined` text
 * or `null` here, bytes no other stack produces from the bundle, so a signature over them could not
 * be checked. The one exception is an object member whose value is undefined, which is omitted, as
 * JSON.stringify omits it when the object is written, so the signed bytes match the written ones.
 * A member name is held to the same lone-surrogate check as a string value.
 */
export function canonicalize(obj: unknown): string {
  return canonical(obj, true);
}

/**
 * The form the arguments hash takes (receipt.ts, argumentsHash): canonicalize's, with two exceptions
 * that are 3.6.7's form. A member name holding an unpaired surrogate is written as JSON.stringify
 * writes it instead of refused, and a number with no JSON form (JSON.parse reads 1e400 as Infinity)
 * is written as null instead of refused. No verifier recomputes an arguments hash, so neither check
 * protects anything there, and a tool call whose arguments hold either is hashed, evaluated and
 * recorded as in 3.6.7. For every value JSON.parse can return, it writes the bytes 3.6.7's
 * canonicalize wrote and throws where that threw. Not exported from the package.
 */
export function canonicalizeArguments(obj: unknown): string {
  return canonical(obj, false);
}

/** signed: canonicalize's checks. Otherwise the arguments form (see canonicalizeArguments). */
function canonical(obj: unknown, signed: boolean): string {
  const rec = (o: unknown, depth: number): string => {
    if (depth > MAX_CANON_DEPTH) throw new Error(`canonicalize: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
    if (o === null || typeof o === 'boolean') return JSON.stringify(o);
    if (typeof o === 'string') {
      if (LONE_SURROGATE.test(o)) throw new Error('canonicalize: lone surrogate');
      return JSON.stringify(o);
    }
    if (typeof o === 'number') {
      if (!Number.isFinite(o)) {
        if (!signed) return JSON.stringify(o); // 'null', as 3.6.7 wrote it
        throw new Error(`canonicalize: ${o} has no JSON form`);
      }
      return JSON.stringify(o);
    }
    if (typeof o !== 'object') throw new Error(`canonicalize: a value of type ${typeof o} has no JSON form`);
    if (Array.isArray(o)) return '[' + Array.from(o, (v) => rec(v, depth + 1)).join(',') + ']'; // a hole is undefined: throws
    const m = o as Record<string, unknown>;
    return '{' + Object.keys(m).filter((k) => m[k] !== undefined).sort().map((k) => {
      if (signed && LONE_SURROGATE.test(k)) throw new Error('canonicalize: lone surrogate in a member name');
      return JSON.stringify(k) + ':' + rec(m[k], depth + 1);
    }).join(',') + '}';
  };
  return rec(obj, 0);
}

/**
 * SEP escape hatch (emit-side only): every SIGNED RECEIPT field must be string | boolean | null,
 * never a raw number — so the JCS-profile vs strict-RFC-8785 number-serialization gap can never
 * diverge across language stacks. Verifiers do NOT apply this (they canonicalize whatever is present).
 * Note: the signed checkpoint's `leaf_count` is a deliberate exception — it is a small non-negative
 * integer the reference verifier compares numerically (`cp.leaf_count === receipts.length`), and small
 * integers serialize identically under JSON.stringify and RFC-8785, so it carries no divergence risk.
 */
export function assertSignedReceiptFieldsAreStrings(obj: Record<string, unknown>, where = 'receipt'): void {
  for (const [k, v] of Object.entries(obj)) {
    if (v === null) continue;
    const t = typeof v;
    if (t === 'number' || t === 'bigint') {
      throw new Error(`SEP signed-field guard: ${where}.${k} is ${t}; signed receipt fields must be string|boolean|null (emit numbers as strings).`);
    }
    if (t === 'object') {
      throw new Error(`SEP signed-field guard: ${where}.${k} is an object; SEP ${where} fields must be flat scalars.`);
    }
  }
}
