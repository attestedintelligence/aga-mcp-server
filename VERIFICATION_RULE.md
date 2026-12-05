# Verification rule: suites and format versions

Version 2, 2026-12-05. Normative for every verifier of AGA evidence bundles. Version 1 (2026-12-04) was not released; version 2 names the suite class of S2 `hybrid` and its allow-list shorthand `hybrid-only` (sections 4 and 6), and the other changes from version 1 are listed in CHANGELOG.md.

[`CANONICAL_CONSTRUCTION_v2.md`](aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md) defines how a bundle under one suite, `Ed25519-SHA256-JCS`, is built and checked. This document does not change it. It adds what that document leaves open: which suites exist, how a verifier decides which rules apply to a bundle, and what it reports when it cannot apply them. Where the two documents differ on a point this one covers, this one holds.

The key words MUST, MUST NOT and MAY are to be read as described in RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

## 1. Terms

- **Envelope**: the bundle's top-level object. Its members are not signed.
- **Suite**: the signature construction a bundle names in the envelope member `algorithm`. Each receipt and the checkpoint carry the same member inside what they sign.
- **Format version**: the envelope member `schema_version`. It names the members that the bundle's receipts and checkpoint have.
- **Pin**: a public key that the relying party obtained independently and gives the verifier, so that the verifier also checks who signed.
- **Allow-list**: the suites the relying party accepts.
- **Verdicts**: VERIFIED, FAILED and UNSUPPORTED_PROFILE. FAILED carries a reason; one reason, `policy`, has its own exit code (section 6).

## 2. Suites

| Id | Identifier | Status |
|---|---|---|
| S1 | `Ed25519-SHA256-JCS` | legacy, verify-only |
| S2 | `ML-DSA-65+Ed25519-SHA256-JCS` | frozen |

**S1** is the construction of `CANONICAL_CONSTRUCTION_v2.md`. *Verify-only* means that verifiers MUST keep accepting it without end, that no new construction is built on it, and that each product stops emitting it in the release that changes that product's emission default. Until that release, products still emit it; [`SECURITY.md`](SECURITY.md) says which do.

**S2** signs the same message bytes as S1 (the canonical form of the object without its `signature` member) with two algorithms:

- The signature is `len32(a) || a || len32(b) || b`, where `len32` is a 4-byte big-endian unsigned length, `a` is an ML-DSA-65 signature (FIPS 204, pure ML-DSA with an empty context string) of 3309 bytes, and `b` is an Ed25519 signature (RFC 8032) of 64 bytes over the same message.
- The public key is `len32(1952) || ML-DSA-65 public key || len32(32) || Ed25519 public key`, 1992 bytes.
- Both are written in lowercase hexadecimal: 6762 characters for a signature, 3984 for a key.
- A signature is valid only if both components verify. Lengths other than these, components in the other order, or trailing bytes are FAILED. The Ed25519 component's key follows section 5.

*Frozen* means that S2's signature construction and identifier never change and are never extended. A different construction gets a different identifier.

**Ed25519.** In either suite an Ed25519 signature `R || S` is valid only if `S` is less than the group order and the encoding of `[S]B - [k]A` equals the 32 bytes `R`, where `k` is SHA-512 of `R`, the public key and the message, reduced modulo the group order. This is the check of RFC 8032 section 5.1.7 without the multiplication by 8. The multiplied (cofactored) check also accepts a signature whose `R` has a component of small order, so a verifier that used it would pass a signature that the others fail.

**Well-formed identifiers.** A suite identifier is well-formed when it is a JSON string of 1 to 128 characters, each an ASCII letter, digit, `+`, `-`, `.` or `_`, the first being a letter or digit. Any other value is malformed: another JSON type, an empty or longer string, or any other character.

## 3. Format versions

The format version is read from the envelope member `schema_version`. Two values are registered, `"1.0"` and `"2.0"`. Both name the present format, in which:

- each receipt has exactly the fifteen members `CANONICAL_CONSTRUCTION_v2.md` lists: `receipt_id`, `receipt_version`, `algorithm`, `timestamp`, `request_id`, `method`, `tool_name`, `decision`, `reason`, `policy_reference`, `arguments_hash`, `previous_receipt_hash`, `gateway_id`, `public_key` and `signature`;
- the checkpoint has exactly the seven members `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`, and does not link to any earlier checkpoint;
- no member of a receipt or of the checkpoint is a JSON object or array. A nested value would be canonicalized by member-name order, where implementations have differed, and the format has no member that holds one.

There are two values for one format because emitters wrote different values for it: the reference gateway writes `1.0` and aga-mcp-server writes `2.0`.

A format version is well-formed when it is a JSON string of at most 16 characters made of one or more ASCII digits, a full stop and one or more ASCII digits. A receipt or checkpoint whose members are not exactly those of its format version is FAILED.

Each signed member has exactly one type, the one the emitter writes:

- `receipt_version` is the string `1.0`; `decision` is the string `PERMITTED` or `DENIED`;
- `request_id` is a string, an integer of magnitude at most 2^53 - 1, or null;
- `arguments_hash` and `previous_receipt_hash` are 64 lowercase hexadecimal characters or the empty string (the emitter writes the empty string for a call that carries no arguments, and as the first receipt's `previous_receipt_hash`);
- the checkpoint's `head_leaf_hash` and `merkle_root` are 64 lowercase hexadecimal characters, its `leaf_count` an integer of magnitude at most 2^53 - 1, and its `generated_at` a timestamp of the form the receipts' `timestamp` must have;
- every other receipt and checkpoint member is a string (`policy_reference` included).

A value of another type is FAILED at step 4. The checkpoint's `generated_at` is checked for its form only, not for its order against the receipts' timestamps.

The envelope has exactly the twelve members `schema_version`, `bundle_id`, `algorithm`, `generated_at`, `gateway_id`, `public_key`, `policy_reference`, `receipts`, `merkle_root`, `merkle_proofs`, `checkpoint` and `offline_capable`. It may also have three optional members, which the published Python emitter writes: `roughtime_attestations`, an array, and `batch_metadata` and `identity_metadata`, each an object or null. A verifier reads none of the three; they say nothing a verification shows. An envelope that lacks a required member, has an optional member of another type, or has any other member is FAILED, and this is checked at step 4 only, so that a bundle of a format version the verifier does not implement still gets UNSUPPORTED_PROFILE at step 2. The envelope's members are not signed: what they say is trusted only where step 4 compares it with signed members. A bundle whose `receipts` array is empty is FAILED at step 4.

## 4. The rule

**Reading the text.** Before step 1 a verifier reads the bundle text, and the bundle is FAILED unless that text is JSON (RFC 8259) encoded in UTF-8 in which:

- no object has two members with the same name, names being compared after their escapes are decoded, whichever value a parser would keep;
- no string or member name holds an unpaired surrogate, that is a `\uD800` to `\uDFFF` escape that is not one half of a high-low pair;
- nothing is nested deeper than 1024 levels, the top-level value being at level 0.

A text that fails one of these has no single reading, or none at all, from which steps 1 to 3 could take a suite, so it is FAILED whatever suite, format version or allow-list it names.

A byte order mark is not part of the text: a bundle whose first bytes are EF BB BF is FAILED, although RFC 8259 section 8.1 lets a parser ignore them, so that no verifier reads a bundle another refuses.

A verifier applies these steps in this order and stops at the first one that decides. Steps 1 to 3 read only the envelope's suite identifier, never one inside a receipt or the checkpoint.

1. **FAILED** if the envelope's suite identifier is malformed; if `schema_version` is absent or malformed; or if a pin is given that is not a well-formed public key of the envelope's suite (section 5), when the verifier implements that suite. The reason is `malformed`, except for a pin that is a well-formed key of another registered suite, whose reason is `policy`.
2. **UNSUPPORTED_PROFILE** if the envelope's suite, or the format version, is well-formed and the verifier does not implement it, whatever the allow-list says. This is a refusal that says nothing about the bundle's integrity: the verifier neither passes nor fails its content.
3. **FAILED, reason `policy`**, if the verifier implements the suite and the suite is not in the allow-list.
4. Otherwise, the checks of `CANONICAL_CONSTRUCTION_v2.md` section 6 under the suite's signature construction, and also:
   - **One suite.** Every `algorithm` member in the input (each receipt's and the checkpoint's) equals the envelope's; otherwise FAILED.
   - **Proof shapes.** Each element of `merkle_proofs` is an object with exactly the members `leaf_hash`, `leaf_index`, `siblings`, `directions` and `merkle_root`. `siblings` and `directions` are arrays of equal length, each sibling 64 lowercase hexadecimal characters and each direction the string `left` or `right`. In a one-receipt bundle both arrays are present and empty. Anything else is FAILED.
   - **No change of suite.** A bundle names one suite. Until this rule defines a key transition statement, any sequence of checkpoints that changes suite is FAILED.

**Allow-list.** The allow-list is an explicit list of suite identifiers. Two shorthands are defined: `legacy-ok` (S1 and S2) and `hybrid-only` (S2). On a command line it is the one value of `--allow`: a shorthand, or one or more suite identifiers joined by commas with nothing else between them, so an empty value, an empty element or a space is a usage error (section 6). The value `post-quantum`, a shorthand for S2 before this version of the rule, is a usage error although it has the form of a suite identifier: S2 is a composite of a classical and a post-quantum signature (section 2), not a post-quantum suite, and no option calls it one. A product's verifier defaults to `legacy-ok` until the release that changes that product's emission default, and to `hybrid-only` from that release.

## 5. Keys and pins

A well-formed public key is the suite's full public key in lowercase hexadecimal:

- **S1:** 64 characters whose y (the low 255 bits, little-endian) is less than 2^255 - 19, and which are not an encoding of a point of small order.
- **S2:** 3984 characters, the composite key of section 2, whose Ed25519 component meets the S1 condition and whose ML-DSA-65 component's `t1` is not all zero. An ML-DSA-65 public key is `rho` (32 bytes) followed by `t1` (1920 bytes). Under a key whose `t1` is all zero, a signature with `z` and the hint both zero verifies on any message and is computable from the key and the message alone (FIPS 204, Algorithm 8; vector `s2-degenerate-mldsa-key`), so that key is refused. This refuses one evident encoding; it is not a test of a key's strength. Other values of `t1` admit the same signature, for example `t1` all 0xff, or any `t1` in which each polynomial, multiplied by 2^13 and reduced to the centred range, has coefficients whose absolute values sum to at most 261888. No inspection of a key can tell a key whose secret is known to others from any other key. A pin is trusted because of where it was obtained, never because it meets this condition.

Whether the 64 characters decode to a point on the curve is not part of this check. No signature verifies under a key that is not a point, so a bundle checked against such a pin is never VERIFIED: it is FAILED at step 4 if it gets there (vectors `pin-not-on-curve` and `pin-not-on-curve-schema-unknown`). A key of mixed order (a point of the prime-order subgroup plus a component of small order) is not refused, because the check above does not test membership of that subgroup; under such a key only signatures that meet the cofactorless equation of section 2 verify, as under any other.

A pin is a well-formed public key of the envelope's suite. In this version a pin is the full key; it is never a short identifier. A well-formed pin that differs from the bundle's key is FAILED. A pin that is a well-formed public key of another registered suite is FAILED with reason `policy` (exit 4) at step 1: the relying party trusts a key of a suite the bundle is not signed under, which is a policy mismatch, not malformed input (vectors `s1-bundle-s2-pin` and `s2-bundle-s1-pin`).

## 6. Exit codes and output

| Exit | Meaning |
|---|---|
| 0 | VERIFIED |
| 1 | FAILED, any reason other than `policy` (malformed input and malformed pins included) |
| 2 | Usage error: no bundle given, more than one bundle given, an unknown option, an option given without its value or given more than once, an allow-list that is neither a defined shorthand nor a list of well-formed suite identifiers, the allow-list `post-quantum` (section 4), or a request for help or the version given with any other argument |
| 3 | UNSUPPORTED_PROFILE |
| 4 | FAILED, reason `policy`: a suite outside the allow-list, or a pin of another suite |

On a command line, exit 0 after a bundle means VERIFIED and nothing else. A request for help or the version (`--help`, `-h` or `--version`) given alone prints and exits 0; given with a bundle or any other argument it is a usage error. Any other argument that begins with `-` is an option, and no option value begins with `-`. The argument `--` ends the options: every argument after it is a bundle path, so a caller passing a path it does not control writes `-- <path>`.

Besides the verdict, a verifier reports each of these separately:

- **suite class**: classical for S1, hybrid for S2;
- **time evidence**: third-party, service-asserted or signer clock;
- **key trust**: pinned or none;
- **continuity**: checked or not checked, once a format version that links checkpoints is registered.

## 7. Test corpus

[`fixtures/negative/`](fixtures/negative/) holds vectors for the cases above, each with the options its runner passes and the verdict and exit code the rule expects from each verifier. They cover each condition of reading the text, including 1024 and 1025 levels; steps 1 to 4, and pairs of conditions that show their order (a malformed pin with an unregistered format version, an unregistered suite with a repeated member name, a malformed pin, an unregistered suite and a repeated member name each under an allow-list that excludes S1); each allow-list form; each usage error that can follow a bundle on the command line; the Ed25519 check above; and a wrong component in either half of an S2 signature, in a receipt and in the checkpoint. Two usage errors have no vector because the runner always passes exactly one bundle: no bundle, and more than one. For the same reason help or the version given alone, a single-dash option given alone, and `--` have no vector; each verifier's own command-line tests cover them, and [`fixtures/negative/cli-matrix.mjs`](fixtures/negative/cli-matrix.mjs) runs the five built command lines on help, version, clustered, unknown and valueless options around a tampered bundle and fails if any exits 0 or the five disagree. Continuity has none until a format version links checkpoints.

The predictions of what each verifier would return were filed before the corpus was first run, and the results of that first run are filed with it, before any verifier was changed. Vectors added after that run, marked `added` in `corpus.json`, carry no prediction.

## 8. What this rule does not cover

- **Member order.** Canonicalization orders members by UTF-16 code unit. In the present format every signed member name is one of the fixed ASCII names of section 3, and a signed object with any other member, or with a member whose value is an object or array, is FAILED (vectors `canon-nonascii-member-names`, `nested-reason-utf16-order` and `nested-reason-codepoint-order`), so ordering by code unit and by code point cannot give different bytes. A future format whose signed objects admit other member names needs a vector on which the two orders differ.
- **What S2 does not provide.** S2 signs the same message bytes with both algorithms and binds nothing else to them: no label, and an empty ML-DSA context string. Each component of an S2 signature is therefore a valid stand-alone Ed25519 or ML-DSA-65 signature on those bytes, and two signatures made separately on the same bytes under the two component keys form a valid S2 signature. Inside a bundle this does not let a signature move between suites: each receipt signs its suite identifier and its public key, the checkpoint signs its suite identifier, and every object must name the envelope's suite (section 4). It does mean that a component key of an S2 key must be used for nothing else, neither as an S1 key nor in another protocol; no verifier can detect such reuse. The checkpoint does not sign the public key; inside a bundle its root commits to the receipts, which do. If one of the two algorithms were broken and the other not, the signed content would stay protected, but new signature bytes for the same checkpoint could be made, so a bundle is identified by its signed content (its `merkle_root`), not by the bytes or hash of its file. A construction with these properties is a new suite with its own identifier (section 2).
- **Unicode normalization.** There is none. Verifiers check the exact bytes, so composed and decomposed forms of the same text are different text (vectors `canon-decomposed-valid` and `canon-composed-swap`).
- **Python.** The aga-governance package and the Python reference verifier are not yet held to this rule. The corpus reports what the Python reference returns, for information.
