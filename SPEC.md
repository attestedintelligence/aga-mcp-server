# AGA evidence bundle: specification

Version 1.1.

An evidence bundle is a JSON file that records decisions about the tool calls of a software agent. Each receipt in it is the signed record of one answer about a call, PERMITTED or DENIED. The receipts are linked by hashes, placed under a hash tree, and closed by a signed summary, the checkpoint. A verifier checks the file offline. AGA stands for Attested Governance Artifacts. The format is one author's own work, and they publish it as a reference.

This is the only specification of the format in this repository. A verifier can be written from it alone. It describes the format that aga-mcp-server writes and checks from version 4.0.0 and aga-verify checks from version 3.0.0. Those versions leave the condition on `R` in section 2 to Node.js; aga-mcp-server 4.1.0 and aga-verify 3.0.1 check it themselves. Section 3.8 describes receipts that aga-mcp-server writes from version 4.1.0. If this text and an expected result of the test corpus (section 7) differ, the expected result holds and the text is in error. Where no vector decides, this text holds.

What sections 2 to 6 say of a bundle and of a verifier is required, with or without the word MUST, which is used as in RFC 2119 and RFC 8174. This document is licensed under [Apache-2.0](aga-receipt-spec/LICENSE).

## 1. Terms

- **Envelope**: the bundle's top-level JSON object. Its members are not signed.
- **Gateway**: the program that signs.
- **Suite**: the signature construction, named in the member `algorithm`.
- **Pin**: a public key that the relying party obtained independently and gives the verifier, so that the verifier also checks that this key signed. Who holds the key is for the relying party to know.
- **Verdict**: VERIFIED, FAILED or UNSUPPORTED_PROFILE. FAILED has a reason: `malformed`, `policy` or `verification`.
- **Hex**: lowercase hexadecimal, two characters for each byte, in byte order. "64 hex" means exactly 64 characters from `0-9a-f`; uppercase is never accepted. Every hash is SHA-256 (FIPS 180-4), written as 64 hex, except the `arguments_hash` of section 3.8, which is an HMAC-SHA-256 written the same way.
- **Integer**: a JSON number, read as the IEEE 754 double nearest to its text (of two equally near, the one whose last bit is 0), that has no fraction and lies from -9007199254740991 to 9007199254740991 (2^53 - 1). So `2`, `2.0` and `2e0` are the integer 2, and `1.5`, `9007199254740992` and `1e400` are not integers.

## 2. Suites

S1 is `Ed25519-SHA256-JCS`, of class `classical`. S2 is `ML-DSA-65+Ed25519-SHA256-JCS`, of class `hybrid`. In both, the signed message is the canonical form (section 3.2) of the object without its `signature` member. The message is not hashed before it is signed: `SHA256` in the identifiers names the hash of leaves and tree nodes.

**S1.** The public key is an Ed25519 key (RFC 8032) of 32 bytes, 64 hex. The signature is 64 bytes. One that is not 128 hex, or that is all `0` characters, is invalid.

**S2.** ML-DSA-65 (FIPS 204) and Ed25519 sign the same message. With `len32(n)` the number n as 4 bytes, big-endian:

- the public key is `len32(1952) || ML-DSA-65 public key || len32(32) || Ed25519 public key`: 1992 bytes, 3984 hex;
- the signature is `len32(3309) || a || len32(64) || b`, where `a` is the ML-DSA-65 signature and `b` the Ed25519 signature: 3381 bytes, 6762 hex.

An S2 signature of this form is valid if and only if both components are. `a` is checked with ML-DSA.Verify (FIPS 204, Algorithm 3) under an empty context string, which refuses a hint not encoded as Algorithm 21 requires. `b` is checked as an S1 signature under the Ed25519 component of the key. Another length, another prefix value, another order or a trailing byte is invalid.

**Ed25519, in both suites.** Let the signature be `R || S`, 32 bytes each, and `A` the 32 key bytes. It is valid if and only if:

- the key is well-formed (section 5) and decodes to a point of the curve (RFC 8032 section 5.1.3);
- `R` is not one of the ten encodings of points of small order that section 5 lists;
- `S`, read as a little-endian number, is less than the group order L = 2^252 + 27742317777372353535851937790883648493;
- the 32-byte encoding of `[S]B - [k]A` equals `R` byte for byte, where `k` is SHA-512 of `R || A || message`, read as a little-endian number and reduced modulo L.

This is the check of RFC 8032 section 5.1.7 without the multiplication by 8, which would accept signatures refused here, and with the condition on `R` added. A signer that follows RFC 8032 does not produce such an `R`. Where the other conditions hold with one, the signature gives the private key away, and Ed25519 libraries differ on whether to accept it, so a verifier MUST make this check itself.

A suite identifier is **well-formed** when it is a JSON string of 1 to 128 characters, each an ASCII letter, an ASCII digit, `+`, `-`, `.` or `_`, the first an ASCII letter or an ASCII digit. Any other value is malformed, another JSON type included.

## 3. The format

[`evidence-bundle.schema.json`](aga-receipt-spec/schema/evidence-bundle.schema.json) states the members below and their forms as a JSON Schema. Where it differs from this section, this section holds.

### 3.1 Format versions

The envelope member `schema_version` is the format version. Two values are registered, `"1.0"` and `"2.0"`. Both name the one format of this document. There are two because aga-mcp-server writes `2.0` and the reference gateway that `SECURITY.md` names writes `1.0`. A verifier treats them alike.

A format version is well-formed when it is a JSON string of at most 16 characters: one or more ASCII digits, a full stop, one or more ASCII digits.

### 3.2 Canonical form

Receipts and checkpoints are canonicalized with the JSON Canonicalization Scheme (JCS) of RFC 8785, encoded in UTF-8. No member of a receipt or a checkpoint is an object or an array, so for them the rules of RFC 8785 section 3.2 come to this:

- The form is `{`, the members, `}`. A member is its name as a string, `:`, and its value. Members are separated by `,`. There is no whitespace.
- Members are sorted by name, by UTF-16 code units (RFC 8785 section 3.2.3). All names here are fixed ASCII names, for which sorting by code unit, by code point and by byte gives the same order.
- A string is written between quotation marks. U+0008, U+0009, U+000A, U+000C and U+000D are written `\b`, `\t`, `\n`, `\f` and `\r`. Every other character below U+0020 is written `\u` followed by four lowercase hexadecimal digits. The quotation mark and the backslash are written `\"` and `\\`. Every other character, U+007F, U+2028 and U+2029 included, is written as it is.
- An integer is written in decimal digits, after `-` if it is negative, whatever its spelling in the text: `2.0` and `2e0` are written `2`, and negative zero is written `0`.
- Null is written `null`.

No Unicode normalization is applied: composed and decomposed forms of the same text are different text.

`canon(x)` below is this form of `x` as UTF-8 bytes.

### 3.3 The receipt

A receipt is a JSON object with exactly fifteen members. Nine are strings: `receipt_id`, the gateway's identifier for the receipt, which no verifier compares with the others; `algorithm`, the suite identifier; `method`, the protocol method of the request, for example `tools/call`, or the value section 3.8 gives it; `tool_name`, the tool that was called; `reason`, the gateway's reason; `policy_reference`, the gateway's reference to the policy it applied; `gateway_id`, the gateway's name for itself; and `public_key` and `signature`, the suite's public key and signature in hex, the signature over `canon` of the other fourteen members. `algorithm`, `public_key` and `signature` have the forms that sections 2 and 5 give; the other six of these may be empty.

The other six have fixed forms:

- `receipt_version` is the string `1.0`.
- `decision` is the string `PERMITTED` or `DENIED`.
- `timestamp` is a timestamp: when the gateway recorded the decision, by its own clock, or the time of the receipt before if that clock is behind it.
- `request_id` is a string, an integer or null: the identifier of the request that was decided. It gives no order.
- `previous_receipt_hash` is 64 hex or the empty string (section 3.4).
- `arguments_hash` is 64 hex or the empty string. In a receipt whose `gateway_id` has the form `aga-ledger/1/n` it is the value section 3.8 defines; every other name that begins with `aga-ledger/` stays reserved. In every other receipt it is the SHA-256 of the RFC 8785 form of the arguments that were hashed, or the empty string when none were. No verifier recomputes it and no verdict depends on it; `LIMITS.md` says what each program hashes and where one departs from this.

A **timestamp** is a string of exactly 24 ASCII characters, `YYYY-MM-DDTHH:MM:SS.sssZ`, in UTC, with the digits `0` to `9` and capital `T` and `Z`. The year is any four digits, `0000` included. The month is 01 to 12. The day is 01 to the last day of the month; February has 29 days only when the year is divisible by 4 and not by 100, or by 400. The hour is 00 to 23, the minute and the second 00 to 59. Timestamps are ordered by comparing their strings character by character.

### 3.4 Leaf hash and chain

The leaf hash of a receipt is the SHA-256 of `canon` of the whole receipt, `signature` included, while the signature covers the receipt without it.

The first receipt's `previous_receipt_hash` is the empty string. Every later receipt's is the leaf hash of the receipt before it in the `receipts` array.

### 3.5 The tree and its proofs

The tree is built over the leaf hashes in the order of the receipts.

- A node is `SHA-256(left || right)`, where `left` and `right` are the 32 raw bytes of the two hashes, not their hex text. Leaves and nodes carry no prefix: a leaf hashes more than 64 bytes and a node exactly 64, so the input of one is never the input of the other.
- The leaves are the first level. Pair the entries of a level from the left: 0 with 1, 2 with 3, and so on. Each pair gives one node of the next level. A last entry without a partner moves to the next level unchanged; it is not paired with itself. Repeat until one entry is left, the root. With one receipt the root is its leaf hash.

The proof of the leaf at index i is built so. Start at the first level with position p = i. At each level except the last: if p is odd, add the entry at p - 1 with direction `left`; otherwise, if an entry exists at p + 1, add it with direction `right`; otherwise add nothing. Then halve p, rounding down.

A proof is a JSON object with exactly the members `leaf_hash`, `leaf_index` (an integer as section 1 defines one, with the value i), `siblings` (an array of strings, each 64 hex), `directions` (an array of the strings `left` and `right`, as long as `siblings`) and `merkle_root`. With one receipt both arrays are present and empty.

### 3.6 The checkpoint

The checkpoint is a JSON object with exactly seven members:

- `algorithm`, `gateway_id` and `signature` are strings. The signature is in hex, over `canon` of the other six members.
- `generated_at` is a timestamp: when the bundle was made, by the gateway's clock.
- `head_leaf_hash` is 64 hex: the leaf hash of the last receipt.
- `leaf_count` is an integer: the number of receipts.
- `merkle_root` is 64 hex: the root of the tree.

The checkpoint does not sign the public key. Its `merkle_root` commits to the receipts, which do.

### 3.7 The envelope

The envelope has these twelve members: `schema_version`; `bundle_id`, the gateway's identifier for the bundle; `algorithm`; `generated_at`; `gateway_id`; `public_key`; `policy_reference`; `receipts`, an array of one or more receipts in the order they were signed; `merkle_root`; `merkle_proofs`, an array with one proof for each receipt, in any order (`leaf_index` says which receipt a proof is for); `checkpoint`; and `offline_capable`, for which aga-mcp-server writes `true`. `bundle_id`, `policy_reference` and `offline_capable` must be present and may have any value.

It may also have three optional members, which the Python package aga-governance writes: `roughtime_attestations`, an array, and `batch_metadata` and `identity_metadata`, each an object or null. A verifier checks their types and reads nothing in them.

### 3.8 Receipts of a ledger

A `gateway_id` of the form `aga-ledger/1/n`, with n a record number, counted from 1, in decimal digits without a leading zero, names a record of the ledger: the gateway that `openLedger` and `aga-ledger` of aga-mcp-server are. Another gateway MUST NOT use a `gateway_id` that begins with `aga-ledger/`. A verifier treats these receipts like any others.

**`arguments_hash`** is not the SHA-256 of the arguments. It is one of three values:

- the empty string: the call had no arguments;
- `92a685b128285ac14f4c2d3398d71e72184f1408d7069eea3cd2452e8c43f938`, the SHA-256 of one zero byte followed by the ASCII text `AGA:UNCANONICALIZABLE-ARGUMENTS`: the arguments could not be read;
- otherwise 64 hex computed as follows, with HMAC-SHA-256 as in RFC 2104:

```
secret           32 secret bytes that the ledger keeps
id               the receipt's receipt_id, as UTF-8
arguments_text   the arguments in the form of RFC 8785, as UTF-8, with nothing after
call_key         HMAC-SHA-256 with key secret over the 22 ASCII bytes
                 "aga-ledger/1 arguments", one zero byte, and id
arguments_hash   HMAC-SHA-256 with the 32 bytes of call_key as key over arguments_text, in hex
```

The ledger reads arguments as a JSON value whose numbers are IEEE 754 doubles, so an integer beyond 2^53 is recorded as the nearest double. Arguments cannot be read when a value lies deeper than level 100 (the arguments themselves are level 0), when a string or a member name holds an unpaired surrogate, when a number is not finite, or when a program passes anything but null, booleans, numbers, strings, and arrays and plain objects of these (a date or an instance of a class is not read; a member without a value is left out).

**Opening one call.** The holder of `secret` can give a reader an object with `receipt_id`, `arguments_key` (`call_key` as 64 hex) and `arguments` (`arguments_text` as a string). `aga-ledger open` adds `record`, the record's number. The reader:

1. verifies the bundle with a pin;
2. finds exactly one receipt with that `receipt_id`, and, if `record` is given, checks that it is the n of the `gateway_id`;
3. checks that `arguments_key` is 64 hex, and that `arguments` is the RFC 8785 form of the JSON value it holds, read as section 4 reads text, so that no member name appears twice, but no deeper than level 100;
4. computes HMAC-SHA-256 over `arguments` as UTF-8 with the 32 bytes that `arguments_key` gives as key, and compares the result with the receipt's `arguments_hash`. With OpenSSL, for a file that holds exactly those bytes and no line end after them: `openssl dgst -sha256 -mac HMAC -macopt hexkey:<arguments_key> <file>`.

If all four hold, these are the arguments that were hashed for that receipt. `call_key` opens no other receipt and does not give `secret`. An opened call shows what was hashed, not what the tool did with it.

**The other members.**

- `method` is `tools/call` in a receipt from `guard`, which calls the tool itself and does not call it after DENIED: the answer was enforced. It is `hook/PreToolUse` in a receipt from `aga-ledger hook`, which answered an agent runtime about a tool call: the answer was given, and the runtime may still have refused a permitted call, run a denied one, or run the call with other arguments. A receipt with `hook/PreToolUse` and the reason `not_judged` may have been signed after the tool began.
- `reason` is `allowed` (PERMITTED: the project's rules were asked and none refused); `not_judged` (PERMITTED: no rule was asked, and the receipt means only that the call was written down); `rule_failed` (DENIED: a rule failed or could not be loaded); `arguments_unreadable` (DENIED); or the name of the rule that refused, which the project chose: a lowercase letter, then up to 63 lowercase letters, digits or underscores, and none of the four names before.
- `policy_reference` is the SHA-256 of the RFC 8785 form of an object with the member `emitter`, the string `aga-ledger/1`; the member `rules`, an array of the rule names in order of their code units, or null if they could not be loaded; and, when the rules came from a file, the member `rules_file_sha256`, the SHA-256 of that file's bytes in hex, or null if it could not be read. It covers the names of the rules and the bytes of that one file, not what a rule does.
- `request_id` is null or the runtime's identifier for the call. `tool_name` is the tool's name as the caller gave it.

**Example.** With `secret` `6bdd13cc68d0a45b08cdbbbbd0ff12116da23d713ab4e57d42226d24ba7eb0bc`, the `receipt_id` `rcpt-00000000-0000-4000-8000-000000000000` and the arguments `{"path":"notes.txt"}`, 20 bytes: `call_key` is `c6405cf666f58deb80f204cd6beb778835e8cf856ef10037104b8628596324d3` and `arguments_hash` is `a82ee930a0d770d88334d754e2e3e49d5e3208bdaedb967b51ae950d231ba482`.

## 4. Verification

A verifier takes the bundle's bytes, an optional pin and an allow-list. It reads the text, then applies steps 1 to 4 and stops at the first that decides.

**Reading the text.** The bundle is FAILED, reason `malformed`, unless:

- the bytes are UTF-8 (RFC 3629: no overlong forms, no encoded surrogates) and do not begin with the byte order mark EF BB BF;
- the text is one JSON value (RFC 8259) with only JSON whitespace around it;
- no object has two members with the same name, names being compared after their escapes are decoded;
- no string or member name holds an unpaired surrogate, that is a `\uD800` to `\uDFFF` escape that is not half of a high-low pair;
- no value lies deeper than level 1024. The top-level value is at level 0; a member value or an array element is one level below its container.

This holds for the whole text, also where no later check reads. A number is not refused here for its size or precision: `1e400` is well-formed text, and section 1 decides where an integer is required.

Of the bundle, only the envelope's `algorithm` and `schema_version` decide steps 1 to 3. A top-level value that is not an object has neither.

1. **FAILED.** Checked in this order: `algorithm` is absent or not a well-formed suite identifier (reason `malformed`); `schema_version` is absent or not a well-formed format version (`malformed`); a pin is given, the verifier implements the envelope's suite, and the pin is not a well-formed public key of that suite (section 5). In the last case the reason is `policy` if the pin is a well-formed public key of the other suite, and `malformed` otherwise.
2. **UNSUPPORTED_PROFILE** if the verifier does not implement the envelope's suite, or if `schema_version` is not `1.0` or `2.0`, whatever the allow-list says. This says nothing about the bundle's content.
3. **FAILED, reason `policy`,** if the suite is not in the allow-list.
4. Otherwise the seven checks below. The bundle is **VERIFIED** if every check holds and **FAILED**, reason `verification`, if any does not; their order does not matter. N is the number of receipts, K the envelope's `public_key`, and `leaf(r)` the leaf hash of section 3.4, which the verifier MUST compute itself.

   1. **Structure.** The envelope has its twelve members, no member outside section 3.7, and each optional member of its type. K is a well-formed public key of the suite (section 5). `receipts` is an array of at least one element and `merkle_proofs` an array of the same length. Every receipt is an object with exactly the fifteen members of section 3.3, each with a value that section 3.3 allows: its type and, where one is given, its form. A member named `__proto__` is an extra member like any other. The `algorithm` of every receipt and of the checkpoint equals the envelope's.
   2. **Receipt signatures.** Every receipt's `signature` is valid under K over `canon` of the receipt without `signature` (section 2).
   3. **Chain and order.** The first `previous_receipt_hash` is the empty string, and each later one equals `leaf` of the receipt before it. No `timestamp` is earlier than the one before it; equal ones are accepted.
   4. **Tree.** Every proof has the shape of section 3.5. The `leaf_index` values of the N proofs are the integers 0 to N - 1, each exactly once. For the proof with index i: `leaf_hash` equals `leaf` of receipt i; `siblings` and `directions` are exactly the lists that section 3.5 gives for i, in order; and `merkle_root` equals R, the root that section 3.5 gives for the N leaves. Walking to some root is not enough: an added level, a last entry paired with itself or exchanged sides is FAILED even when the checkpoint signs that root.
   5. **Checkpoint.** `checkpoint` is an object with exactly the seven members of section 3.6, each with a value that section 3.6 allows. Its `signature` is valid under K over `canon` of the checkpoint without `signature`. Its `merkle_root` equals R, its `leaf_count` equals N, and its `head_leaf_hash` equals `leaf` of the last receipt.
   6. **Envelope consistency.** Every receipt's `public_key` equals K. The `gateway_id` of every receipt and of the checkpoint equals the envelope's. The envelope's `generated_at` equals the checkpoint's, and its `merkle_root` equals R.
   7. **Pin.** If a pin is given, K equals the pin.

Values are compared as JSON values: `null`, `false` or `0` is not the empty string, and uppercase hex equals nothing a verifier computes. The checkpoint's `generated_at` is not compared with the receipts' timestamps.

**Allow-list.** The allow-list is a list of suite identifiers, with two shorthands: `legacy-ok` (S1 and S2), the default, and `hybrid-only` (S2). On a command line it is the one value of `--allow`. If the whole value is `legacy-ok` or `hybrid-only`, it is that shorthand. Otherwise it is one or more well-formed suite identifiers joined by commas and nothing else. An identifier that names no suite is admitted and has no effect; inside a list the shorthands and `post-quantum` are such identifiers. An empty value, an empty element or a space is a usage error (section 6). So is the whole value `post-quantum`, although it has the form of a suite identifier.

A file that cannot be read, and any input that a verifier cannot process, is FAILED with exit 1, never a crash or another exit code. This text sets no time limit: set one yourself when you check files from strangers. Whether the reason is `malformed` or `verification` is left open.

## 5. Keys and pins

A well-formed public key is the suite's full public key in hex.

- **S1:** 64 hex. Read the 32 bytes as a little-endian number and clear bit 255, the highest bit of the last byte: the result is less than 2^255 - 19. The key is not one of the ten encodings of points of small order. Under such a key anyone can compute a signature, and not every Ed25519 library refuses it, so a verifier MUST make this check itself:

  ```
  0000000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000000000000000000000000000000000000000080
  0100000000000000000000000000000000000000000000000000000000000000
  0100000000000000000000000000000000000000000000000000000000000080
  ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
  ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
  26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
  c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
  26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
  c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
  ```

- **S2:** 3984 hex that decode to the composite key of section 2 with exactly its two length prefixes. The Ed25519 component meets the S1 condition. The ML-DSA-65 component is `rho` (32 bytes) followed by `t1` (1920 bytes), and `t1` is not all zero: under a key whose `t1` is all zero, anyone can compute an ML-DSA-65 signature. This refuses one evident encoding and is not a test of a key's strength: other values of `t1`, for example every byte `ff`, admit such a signature too and are well-formed.

No other test is applied. A key that is not a point of the curve can be well-formed: no signature is valid under it, so as K it fails check 2 and as a pin check 7. A key of mixed order, a point of the prime-order subgroup plus a point of small order, is not refused either: under it, as under any key, a signature is valid only if it meets the conditions of section 2.

A pin is the full key, never a short identifier. It is trusted because of where it was obtained, not because of its form. A verifier that does not implement S2 still recognizes a well-formed S2 key at step 1.

## 6. Exit codes and output

- 0: VERIFIED. Help or the version, asked for alone, also exits 0.
- 1: FAILED, reason `malformed` or `verification`.
- 2: usage error.
- 3: UNSUPPORTED_PROFILE.
- 4: FAILED, reason `policy`: a suite outside the allow-list, or a pin of the other suite.

A command-line verifier takes one bundle path, a pin option with one value (`--pubkey` in aga-verify and the reference verifiers, `--pin` in `aga-proxy verify`), and `--allow` with one value, in any order. `--help`, `-h` and `--version` print and exit 0 when given alone. `--` ends the options: every argument after it is a bundle path. A caller that does not control the path writes `-- <path>`; otherwise a path such as `--help` is read as an option, and the exit is 0 although nothing was verified.

An argument that begins with `-` is an option, and no option value begins with `-`. A usage error, decided before the bundle is read, is: no bundle, an empty bundle path, or more than one bundle; an option the verifier does not define; an option without its value, or given more than once; an `--allow` value that section 4 does not admit; or `--help`, `-h` or `--version` with any other argument. An empty pin value is a pin, and no well-formed key. `aga-proxy verify` alone also takes `--pin=` and `--allow=` joined to their values, and aga-verify alone takes `--sample`, which verifies the bundle packaged with it in place of a path.

Besides the verdict a verifier reports the suite class and the key trust, which is `pinned` only when the verdict is VERIFIED and a pin was given, and `none` otherwise. aga-verify and the reference verifiers print one line that begins with `OVERALL: ` and the verdict, and `aga-proxy verify` one line that begins with the verdict; a note may follow on that line. All five print one line that begins `suite class: C; key trust: T; time evidence: signer clock; continuity: not applicable`, where T is the key trust and C is `classical` or `hybrid`, the class of the suite that the envelope names, whatever the verdict, or `unknown` if the file could not be read, or the text breaks a rule of "Reading the text" in section 4 or names neither S1 nor S2. These lines go to standard output. A usage error has no verdict: it prints neither line, and its message goes to standard error.

## 7. Conformance

[`fixtures/negative/`](fixtures/negative/) holds 154 vectors: 21 must verify, 116 must fail (6 of them with exit 4), 6 are unsupported profiles and 11 are usage errors. For a vector `id`, the bundle is `vectors/id.json` and the pin, or null for none, is the entry `id` of `vectors/pins.json`. [`corpus.json`](fixtures/negative/corpus.json) gives the options in `args`, if any, and the expected result in `expected`, the same for each verifier listed, written `VERDICT/exit`, or `USAGE/2` for a usage error.

A verifier is run with the bundle path, then the pin option and the pin if there is one, then the `args`. It conforms to this version when it follows this text and its verdict and exit code equal the expected ones on all 154. The vectors do not reach every rule: none has content after the JSON value, a top-level value that is not an object, an empty pin, an admitted `--allow` list of several identifiers, no bundle or more than one, or `--`; of the ten encodings in section 5 they use one, the identity, as a key and as the `R` of a signature; and no bundle that must verify has two receipts with equal timestamps. Some of these cases are in `fixtures/negative/cli-matrix.mjs` and in older sets of parsed bundles, which hold as well: `fixtures/cross-stack/vectors.json`, `fixtures/cross-stack/vectors-v2.json` and `aga-receipt-spec/vectors/aga_evidence_bundle_vectors.json`. A verifier that does not implement S2 is held to `without_node_mldsa` on the 19 vectors that give it.

Five verifiers in this repository are held to this specification as far as the vectors test it: `aga-proxy verify` of aga-mcp-server, aga-verify, and the JavaScript reference and the two Go references under `aga-receipt-spec/verify/`. The Python reference verifier there is not. A sixth, `fixtures/negative/cleanroom/verify.mjs`, was written from this text and the inputs of the vectors, before its writer had seen another verifier or an expected result, to test the text.

No outside party has reviewed the format or the verifiers.

## 8. What a verified bundle shows, and what is not covered

VERIFIED shows that every receipt in the bundle and the checkpoint were signed with the secret key that belongs to K, and that, as long as the suite's algorithms and SHA-256 hold, nobody without that key has changed, added, removed or reordered a receipt since. With a pin it also shows that K is the key the relying party obtained independently. Without a pin it shows only that the bundle is consistent under the key it carries; anyone can make such a bundle with a key of their own.

VERIFIED does not show:

- that every decision was recorded: a gateway can leave a call out, or stop recording, and the bundle still verifies;
- that it is the latest or the only bundle of its gateway: an earlier export still verifies, and a holder of the key can sign another history;
- that the times are right: they come from the signer's clock;
- that a decision was right or followed a policy: no verifier compares `policy_reference` with a policy or decides a call again;
- that a call was carried out or blocked as its receipt says, or was carried out only once;
- what the envelope's `schema_version`, `bundle_id`, `policy_reference`, `offline_capable` and optional members say: no signature covers them and no check compares them with a signed member, so anyone can change them to other accepted values and the bundle still verifies;
- who holds the key, whether it was copied, or what the arguments were.

Not provided: a link from one checkpoint to the next, a statement that moves an identity to another key, revocation of a key, a check of third-party time evidence. Until such a statement is defined, a program that is given checkpoints as the sequence of one gateway MUST answer FAILED where the suite changes. An equal `gateway_id` does not show that two checkpoints are of one gateway: it is only a name.

**What S2 does not provide.** S2 is this repository's own construction, not a published standard. It signs the same bytes with both algorithms and binds nothing else to them: no label, and an empty ML-DSA context string. RFC 10073 combines the same two algorithms, for X.509 public key infrastructure, with a label and a hash of the message; S2 does not follow it and does not interoperate with it. Each component is a valid signature of its own, so a component key must be used for nothing else; no verifier can detect such reuse. If one algorithm were broken, the signed content would stay protected, but new signature bytes for it could be made. So compare two bundles by `merkle_root`, not by the bytes or the hash of their files. It stands for the list of receipts: two exports of the same list have the same root, and each its own signed time.

## 9. Limits

- A receipt or checkpoint that holds a number that is not an integer is never VERIFIED. RFC 8785 has a canonical form for such a number; the refusal is a limit of this format, not another canonical form.
- Negative zero is accepted as the integer 0, although RFC 8785 erratum 7920 recommends refusing it. Unicode noncharacters are accepted and written as they are, although I-JSON (RFC 7493) excludes them.
- No limit is set on the number of receipts or on the length of a string.

## 10. Versions and stability

This specification is version 1.1. It adds section 3.8 to version 1.0, says some things more clearly and changes no verdict: a verifier written to version 1.0 is a verifier of version 1.1. The `schema_version` values `1.0` and `2.0` both name its format.

Within version 1 the text may be corrected, vectors added, and the meaning of members that no verdict depends on described, as section 3.8 does, but every bundle keeps the verdict that version 1.0 gives it. There is one exception: a bundle that is VERIFIED although the first paragraph of section 8 does not hold for it. A later text of version 1 refuses such a bundle, with a vector and a security advisory. Any other change of a verdict needs a new major version of this specification and a new `schema_version` value or suite identifier, which a version 1 verifier answers with UNSUPPORTED_PROFILE. The two suite identifiers keep their constructions, and verifiers keep accepting S1 under `legacy-ok` without end. The default allow-list is a setting of a program, not of the format: a program's default becomes `hybrid-only` in the release in which that program begins to sign with S2 by default. A caller that needs a fixed list passes `--allow`. A later version keeps `1.0` and `2.0` with the meaning given here, so its verifiers still read version 1.0 bundles.

This text replaces [`VERIFICATION_RULE.md`](VERIFICATION_RULE.md), which source comments and `corpus.json` cite, also as version 2 of the rule. Sections 1 to 8 keep its numbers; what has moved is said there.

## 11. Worked example

The values are those of the vector `merkle-three-receipts-valid` in `fixtures/negative/vectors/`: suite S1, three receipts, expected VERIFIED with the pin `ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c`.

The signed message of the first receipt is these 428 bytes:

```
{"algorithm":"Ed25519-SHA256-JCS","arguments_hash":"","decision":"PERMITTED","gateway_id":"negative-corpus-gw","method":"tools/call","policy_reference":"","previous_receipt_hash":"","public_key":"ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c","reason":"negative-corpus-0","receipt_id":"neg-0000","receipt_version":"1.0","request_id":"n0","timestamp":"2026-12-04T00:00:00.000Z","tool_name":"measure_integrity"}
```

Its leaf is the SHA-256 of the same text with the member `"signature":"5c0cc420...3ad81b03",` (the 128 hex in full) inserted before `"timestamp"`, 571 bytes in all.

```
leaf 0   6bf0307ed81a78dade2cf0d061a95e6a7e05fc7f24e14807c4f64e9b30bdf911
leaf 1   0badca902b47425123f5961173e164eb303545d3fc9a69d2d99dd9908fade006
leaf 2   fb4d64bc3249b6afbef2ad80c2902869f5ddd7f7883702d07f7aeb6be06d8bf7
node A   d6f8c2fa444bf73c457eb3aff76bfccc70dadd903cd4863e8ad0e98f075e444d   SHA-256(leaf 0 || leaf 1), 64 raw bytes
root     7a1ace6e847b8996733a01071a6dc6657d22ecdf967519c519b4e5bf77015433   SHA-256(node A || leaf 2)
```

The second receipt's `previous_receipt_hash` is leaf 0 and the third's is leaf 1. Leaf 2 has no partner on the first level, so it moves up unchanged and is paired with node A. The proofs are:

```
index 0   siblings leaf 1, leaf 2   directions right, right
index 1   siblings leaf 0, leaf 2   directions left, right
index 2   siblings node A           directions left
```

The signed message of the checkpoint is these 290 bytes:

```
{"algorithm":"Ed25519-SHA256-JCS","gateway_id":"negative-corpus-gw","generated_at":"2026-12-04T00:00:09.000Z","head_leaf_hash":"fb4d64bc3249b6afbef2ad80c2902869f5ddd7f7883702d07f7aeb6be06d8bf7","leaf_count":3,"merkle_root":"7a1ace6e847b8996733a01071a6dc6657d22ecdf967519c519b4e5bf77015433"}
```
