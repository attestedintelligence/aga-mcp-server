# Verification rule: suites and format versions

Version 1, 2026-12-04. Normative for every verifier of AGA evidence bundles.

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

**Well-formed identifiers.** A suite identifier is well-formed when it is a JSON string of 1 to 128 characters, each an ASCII letter, digit, `+`, `-`, `.` or `_`, the first being a letter or digit. Any other value is malformed: another JSON type, an empty or longer string, or any other character.

## 3. Format versions

The format version is read from the envelope member `schema_version`. Two values are registered, `"1.0"` and `"2.0"`. Both name the present format, in which:

- each receipt has exactly the fifteen members `CANONICAL_CONSTRUCTION_v2.md` lists: `receipt_id`, `receipt_version`, `algorithm`, `timestamp`, `request_id`, `method`, `tool_name`, `decision`, `reason`, `policy_reference`, `arguments_hash`, `previous_receipt_hash`, `gateway_id`, `public_key` and `signature`;
- the checkpoint has exactly the seven members `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`, and does not link to any earlier checkpoint.

There are two values for one format because emitters wrote different values for it: the reference gateway writes `1.0` and aga-mcp-server writes `2.0`.

A format version is well-formed when it is a JSON string of at most 16 characters made of one or more ASCII digits, a full stop and one or more ASCII digits. A receipt or checkpoint whose members are not exactly those of its format version is FAILED.

## 4. The rule

A verifier applies these steps in this order and stops at the first one that decides. Steps 1 to 3 read only the envelope's suite identifier, never one inside a receipt or the checkpoint.

1. **FAILED** if the envelope's suite identifier is malformed; if `schema_version` is absent or malformed; or if a pin is given that is not a well-formed public key of the envelope's suite (section 5), when the verifier implements that suite.
2. **UNSUPPORTED_PROFILE** if the envelope's suite, or the format version, is well-formed and the verifier does not implement it, whatever the allow-list says. This is a refusal that says nothing about the bundle's integrity: the verifier neither passes nor fails its content.
3. **FAILED, reason `policy`**, if the verifier implements the suite and the suite is not in the allow-list.
4. Otherwise, the checks of `CANONICAL_CONSTRUCTION_v2.md` section 6 under the suite's signature construction, and also:
   - **One suite.** Every `algorithm` member in the input (each receipt's and the checkpoint's) equals the envelope's; otherwise FAILED.
   - **Repeated member names.** Bundle text in which any object has two members with the same name is FAILED, whichever value a parser would keep.
   - **Proof shapes.** Each element of `merkle_proofs` is an object with exactly the members `leaf_hash`, `leaf_index`, `siblings`, `directions` and `merkle_root`. `siblings` and `directions` are arrays of equal length, each sibling 64 lowercase hexadecimal characters and each direction the string `left` or `right`. In a one-receipt bundle both arrays are present and empty. Anything else is FAILED.
   - **No change of suite.** A bundle names one suite. Until this rule defines a key transition statement, any sequence of checkpoints that changes suite is FAILED.

**Allow-list.** The allow-list is an explicit list of suite identifiers. Two shorthands are defined: `legacy-ok` (S1 and S2) and `post-quantum` (S2). A product's verifier defaults to `legacy-ok` until the release that changes that product's emission default, and to `post-quantum` from that release.

## 5. Keys and pins

A well-formed public key is the suite's full public key in lowercase hexadecimal:

- **S1:** 64 characters encoding a point with canonical y (less than 2^255 - 19), which is not of small order.
- **S2:** 3984 characters, the composite key of section 2, whose Ed25519 component meets the S1 condition.

A pin is a well-formed public key of the envelope's suite. In this version a pin is the full key; it is never a short identifier. A well-formed pin that differs from the bundle's key is FAILED.

## 6. Exit codes and output

| Exit | Meaning |
|---|---|
| 0 | VERIFIED |
| 1 | FAILED, any reason other than `policy` (malformed input and malformed pins included) |
| 2 | Usage error: no bundle given, more than one bundle given, an unknown option, an option given without its value or given more than once, or an allow-list that is neither a defined shorthand nor a list of well-formed suite identifiers |
| 3 | UNSUPPORTED_PROFILE |
| 4 | FAILED, reason `policy` |

Besides the verdict, a verifier reports each of these separately:

- **suite class**: classical for S1, post-quantum for S2;
- **time evidence**: third-party, service-asserted or signer clock;
- **key trust**: pinned or none;
- **continuity**: checked or not checked, once a format version that links checkpoints is registered.

## 7. Test corpus

[`fixtures/negative/`](fixtures/negative/) holds a vector for each case above, with the verdict and exit code the rule expects from each verifier. The predictions of what each verifier would return were filed before the corpus was first run, and the results of that first run are filed with it, before any verifier was changed.

## 8. What this rule does not cover

- **Member order.** Canonicalization orders members by UTF-16 code unit. In the present format every signed member name is one of the fixed ASCII names of section 3, and a signed object with any other member is FAILED by its member set (vector `canon-nonascii-member-names`), so ordering by code unit and by code point cannot give different bytes. A future format whose signed objects admit other member names needs a vector on which the two orders differ.
- **Unicode normalization.** There is none. Verifiers check the exact bytes, so composed and decomposed forms of the same text are different text (vectors `canon-decomposed-valid` and `canon-composed-swap`).
- **Python.** The aga-governance package and the Python reference verifier are not yet held to this rule. The corpus reports what the Python reference returns, for information.
