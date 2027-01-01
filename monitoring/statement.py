"""The lines of the statement in SECURITY.md that a clone cannot decide.

monitoring/check.py runs these on a schedule beside its own checks. Each is named
by the identifier of its line, and CLAIMS.md gives that name in the line's
section, so scripts/check_claims.py fails when a line loses its check. A check
takes the pins and a function that fetches a public address, and returns the
detail to report or raises: any exception is a failed check.

They need the standard library, the openssl command and, for S6 and S7, node.
monitoring/self_test.py shows, offline, that wrong input fails them.
"""
import base64
import datetime as dt
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import textwrap
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TODAY = dt.datetime.now(dt.timezone.utc).date()
CLASSICAL = "Ed25519-SHA256-JCS"
COMPOSITE = "ML-DSA-65+Ed25519-SHA256-JCS"
NPM = "https://registry.npmjs.org/"
SLSA = "https://slsa.dev/provenance/v1"
PUBLISH = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
IN_TOTO = "application/vnd.in-toto+json"
STATEMENTS = ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
# What stands before the 65-byte point in the DER form of a P-256 public key.
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
# Vectors of the negative corpus and the one step each fails. The two valid ones fail none. In each of
# the others one signature is the only fault: a receipt's, the checkpoint's.
SIGNATURE_VECTORS = (("s1-valid-pinned", None), ("s1-one-receipt", None),
                     ("s1-receipt-signature-flipped", "receipt_signatures"), ("s2-relabel-s1-ed-half-checkpoint", "signed_checkpoint"))


def need(condition, why):
    if not condition:
        raise ValueError(why)


def allowed(pin):
    """The pin and, through its last day, the one it replaces: a release and its undo then need one merge."""
    old = pin.get("outgoing")
    return [pin, old] if old and TODAY <= dt.date.fromisoformat(old["until"]) else [pin]


# Signatures, checked with openssl. Each carries a control that must fail.

def pem(der):
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"


def openssl(args, data=None):
    return subprocess.run(["openssl"] + args, input=data, capture_output=True)


def is_p256(der):
    return len(der) == len(P256) + 65 and der.startswith(P256)


def sigstore_key(der):
    """The P-256 key of a certificate that names Sigstore as its issuer. The chain to Sigstore's root is not checked."""
    issuer = openssl(["x509", "-inform", "DER", "-noout", "-issuer", "-nameopt", "RFC2253"], der)
    key = openssl(["x509", "-inform", "DER", "-noout", "-pubkey"], der)
    need(issuer.returncode == key.returncode == 0, "the certificate does not parse")
    # RFC 2253 puts a comma between the parts of a name and a backslash before one inside a part.
    named = issuer.stdout.decode().strip()
    need("O=sigstore.dev" in re.split(r"(?<!\\),", named.removeprefix("issuer=")), f"not a certificate from Sigstore: {named}")
    need(is_p256(base64.b64decode("".join(key.stdout.decode().splitlines()[1:-1]))), "the certificate's key is not P-256")
    return key.stdout.decode()


def pae(payload_type, body):
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def checked(kind, key, data, sig, what):
    args = {
        "ecdsa": ["dgst", "-sha256", "-verify", "@key.pem", "-signature", "@sig", "@data"],
        "ed25519": ["pkeyutl", "-verify", "-pubin", "-inkey", "@key.pem", "-rawin", "-in", "@data", "-sigfile", "@sig"],
    }[kind]

    def verifies(message):
        with tempfile.TemporaryDirectory() as d:
            for name, value in (("key.pem", key.encode()), ("data", message), ("sig", sig)):
                with open(d + "/" + name, "wb") as f:
                    f.write(value)
            return openssl([a.replace("@", d + "/") for a in args]).returncode == 0

    need(verifies(data), what + ": the signature does not verify")
    need(not verifies(data + b"x"), what + ": control: changed data still verifies")


# npm

def packages():
    """The name and version of each npm package, as this repository's two package.json files give them."""
    for path in ("package.json", "independent-verifier/package.json"):
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            p = json.load(f)
        yield p["name"], p["version"]


def manifest(fetch, name):
    m = json.loads(fetch(NPM + name.replace("/", "%2f") + "/latest"))
    need(m["name"] == name, f"npm answers for {m['name']} when asked for {name}")
    return m


def order(version):
    """The order of Semantic Versioning: X.Y.Z-pre comes before X.Y.Z, and in pre a number sorts by
    its value and before a word, and fewer fields come first. What follows a + does not count."""
    core, _, pre = version.partition("+")[0].partition("-")
    fields = [(0, int(f), "") if f.isdigit() else (1, 0, f) for f in pre.split(".")]
    return [int(n) for n in core.split(".")], not pre, fields


def npm_latest(pins, fetch):
    """A version that is on main but not yet npm's latest is a release in progress; the reverse is a failure."""
    said = []
    for name, here in packages():
        latest = manifest(fetch, name)["version"]
        need(order(latest) <= order(here), f"npm's latest {name} is {latest}, newer than the {here} this repository names")
        said.append(f"{name} {latest}" + ("" if latest == here else f" (this repository names {here}, not npm's latest yet)"))
    return ", ".join(said)


def registry_key(pins, fetch):
    """The key npm publishes under the pinned name. The name is the key's SSH fingerprint, so it pins the key itself."""
    found = [k for k in json.loads(fetch(NPM + "-/npm/v1/keys"))["keys"] if k["keyid"] == pins["npm_registry_key"]]
    need(len(found) == 1, f"npm publishes {len(found)} keys named {pins['npm_registry_key']}")
    need(found[0]["keytype"] == found[0]["scheme"] == "ecdsa-sha2-nistp256" and found[0]["expires"] is None, f"npm's key changed: {found[0]}")
    der = base64.b64decode(found[0]["key"])
    need(is_p256(der), "npm's key is not P-256")
    fields = (b"ecdsa-sha2-nistp256", b"nistp256", der[-65:])
    digest = hashlib.sha256(b"".join(len(f).to_bytes(4, "big") + f for f in fields)).digest()
    name = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
    need(name == pins["npm_registry_key"], f"the key npm publishes as {pins['npm_registry_key']} is {name}")
    return pem(der)


def npm_signatures(pins, fetch):
    key, said = registry_key(pins, fetch), []
    for name, _ in packages():
        m = manifest(fetch, name)
        tarball = m["dist"]["tarball"]
        need(tarball.startswith(f"{NPM}{name}/-/"), f"{name}: the tarball is at {tarball}")
        computed = "sha512-" + base64.b64encode(hashlib.sha512(fetch(tarball)).digest()).decode()
        need(computed == m["dist"]["integrity"], f"{name}: the tarball's hash is {computed}, npm lists {m['dist']['integrity']}")
        found = m["dist"]["signatures"]
        need(found and all(s["keyid"] == pins["npm_registry_key"] for s in found), f"{name}: signatures {found}")
        message = f"{m['name']}@{m['version']}:{m['dist']['integrity']}".encode()
        for s in found:
            checked("ecdsa", key, message, base64.b64decode(s["sig"]), name)
        said.append(f"{name} {m['version']}: {len(found)}")
    return "tarballs that match their hash, and registry signatures that verify: " + ", ".join(said)


def npm_attestations(pins, fetch):
    said = []
    for name, _ in packages():
        m = manifest(fetch, name)
        package = f"{m['name'].replace('@', '%40')}@{m['version']}"
        url = f"{NPM}-/npm/v1/attestations/{m['name'].replace('/', '%2f')}@{m['version']}"
        attached = json.loads(fetch(url))["attestations"]
        kinds = sorted(a["predicateType"] for a in attached)
        need(kinds == sorted([SLSA, PUBLISH]), f"{package} carries {kinds}")
        found = {a["predicateType"]: a["bundle"] for a in attached}
        integrity = m["dist"]["integrity"]
        need(integrity.startswith("sha512-"), integrity)
        digest = base64.b64decode(integrity[len("sha512-"):]).hex()
        need(found[PUBLISH]["verificationMaterial"]["publicKey"]["hint"] == pins["npm_registry_key"], f"{package}: another key signed the publish attestation")
        keys = {
            SLSA: sigstore_key(base64.b64decode(found[SLSA]["verificationMaterial"]["certificate"]["rawBytes"])),
            PUBLISH: registry_key(pins, fetch),
        }
        for kind, bundle in found.items():
            envelope = bundle["dsseEnvelope"]
            body = base64.b64decode(envelope["payload"])
            signed = json.loads(body)
            need(envelope["payloadType"] == IN_TOTO and signed["_type"] in STATEMENTS,
                 f"{kind} is a {envelope['payloadType']} of type {signed['_type']}")
            need(isinstance(signed.get("predicate"), dict), f"{kind}: the signed predicate is not an object")
            need(signed["predicateType"] == kind, f"{kind} is the label of a signed {signed['predicateType']}")
            subject = signed["subject"]
            need(subject == [{"name": "pkg:npm/" + package, "digest": {"sha512": digest}}], f"{kind} names {subject}")
            need(len(envelope["signatures"]) == 1, f"{kind} carries {len(envelope['signatures'])} signatures")
            checked("ecdsa", keys[kind], pae(envelope["payloadType"], body), base64.b64decode(envelope["signatures"][0]["sig"]), f"{package} {kind}")
        said.append(f"{name} {m['version']}")
    return "provenance and publish attestation name the tarball and verify: " + ", ".join(said)


# aga-governance on PyPI

def sdk(fetch):
    return json.loads(fetch("https://pypi.org/pypi/aga-governance/json"))


def sdk_source(fetch):
    """The version of the current release, and the text of each .py file in its source archive."""
    project = sdk(fetch)
    version = project["info"]["version"]
    archive = [u for u in project["urls"] if u["packagetype"] == "sdist"]
    need(len(archive) == 1, f"aga-governance {version} has {len(archive)} source archives")
    body = fetch(archive[0]["url"])
    need(hashlib.sha256(body).hexdigest() == archive[0]["digests"]["sha256"], "the source archive differs from the hash PyPI lists")
    top = f"aga_governance-{version}/src/aga/"
    with tarfile.open(fileobj=io.BytesIO(body)) as t:
        return version, {m.name[len(top):]: t.extractfile(m).read().decode() for m in t
                         if m.isfile() and m.name.startswith(top) and m.name.endswith(".py")}


def holds(source, path, *texts):
    for text in texts:
        need(text in source[path], f"{path} does not hold: {text}")


def sdk_signs(pins, fetch):
    version, source = sdk_source(fetch)
    holds(source, "receipt/model.py", f'ALGORITHM = "{CLASSICAL}"\n')
    holds(source, "receipt/generator.py", "algorithm=ALGORITHM,")
    holds(source, "crypto/ed25519.py", "from nacl.signing import SigningKey, VerifyKey\n")
    signing = sorted(path for path, text in source.items() if ".sign(" in text)
    need(signing == ["crypto/ed25519.py"], f"files that sign: {signing}")
    libraries = {m.group(0) for text in source.values() for m in re.finditer(r"^(?:from|import) (?:nacl|cryptography|ecdsa|Crypto)[a-z.]*", text, re.M)}
    need(libraries == {"from nacl.exceptions", "from nacl.signing"}, f"signing libraries: {sorted(libraries)}")
    return f"aga-governance {version} signs in one file, with PyNaCl's Ed25519"


def sdk_verifies(pins, fetch):
    version, source = sdk_source(fetch)
    holds(source, "bundle/verify.py", f'SUPPORTED_ALGORITHMS = ["{CLASSICAL}"]\n',
          'if bundle.get("algorithm") not in SUPPORTED_ALGORITHMS:', f'if receipt.get("algorithm") != "{CLASSICAL}":')
    return f"aga-governance {version} accepts {CLASSICAL} only"


def pypi_attestations(pins, fetch):
    project = sdk(fetch)
    version = project["info"]["version"]
    files = {u["filename"]: u["digests"]["sha256"] for u in project["urls"]}
    need(len(files) == 2, f"aga-governance {version} has {len(files)} files")
    for name, digest in files.items():
        url = f"https://pypi.org/integrity/aga-governance/{version}/{name}/provenance"
        bundles = json.loads(fetch(url, "application/vnd.pypi.integrity.v1+json"))["attestation_bundles"]
        found = [a for b in bundles for a in b["attestations"]]
        need(found, f"{name} carries no attestation")
        for a in found:
            body = base64.b64decode(a["envelope"]["statement"])
            subject = json.loads(body)["subject"]
            need(subject == [{"name": name, "digest": {"sha256": digest}}], f"{name}: the attestation names {subject}")
            key = sigstore_key(base64.b64decode(a["verification_material"]["certificate"]))
            checked("ecdsa", key, pae(IN_TOTO, body), base64.b64decode(a["envelope"]["signature"]), name)
    return f"the attestations of both files of aga-governance {version} verify"


# The services

def profiles(bundle):
    return {bundle["algorithm"], bundle["checkpoint"]["algorithm"]} | {r["algorithm"] for r in bundle["receipts"]}


def reference_verifier(raw, key):
    """The exit code of this repository's JavaScript reference verifier (VERIFICATION_RULE.md, section 6), and what it prints."""
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/bundle.json", "wb") as f:
            f.write(raw)
        verifier = os.path.join(ROOT, "aga-receipt-spec", "verify", "verify-sep.mjs")
        run = subprocess.run(["node", verifier, d + "/bundle.json", "--pubkey", key], capture_output=True, encoding="utf-8")
        return run.returncode, run.stdout


def corpus_vector(name):
    """A bundle of the negative corpus and the pin the corpus runs it with."""
    folder = os.path.join(ROOT, "fixtures", "negative", "vectors")
    with open(os.path.join(folder, name + ".json"), "rb") as f, open(os.path.join(folder, "pins.json"), encoding="utf-8") as p:
        return f.read(), json.load(p)[name]


def accepts_only_unchanged(raw, key, what):
    """The reference verifier accepts this bundle under the key, in these bytes and written another way.
    Controls: it refuses the bundle under another key and with one receipt changed, and, since a changed
    receipt also breaks the Merkle proof, it refuses the vectors in which only a signature is wrong.
    A crash and an unreadable file exit 1 too, so a refusal counts only with its verdict and the step
    it is for: the changed receipt fails that step among others, each other control fails it alone."""
    b = json.loads(raw)
    rewritten = json.dumps(b, indent=1).encode()
    b["receipts"][0]["reason"] += "."
    changed = json.dumps(b).encode()
    _, other = corpus_vector("s1-valid-pinned")
    for text, pin, step, case in (
        (raw, key, None, what + " under its pinned key"),
        (rewritten, key, None, what + " written another way"),
        (raw, other, "gateway_key_match", what + " under another key"),
        (changed, key, "receipt_signatures", what + " with one receipt changed"),
        *((*corpus_vector(name), step, "the corpus vector " + name) for name, step in SIGNATURE_VECTORS),
    ):
        code, output = reference_verifier(text, pin)
        want, verdict = (1, "FAILED") if step else (0, "VERIFIED")
        need(code == want, f"the reference verifier exits {code}, not {want}, on {case}")
        verdicts = re.findall(r"^OVERALL: (\w+)", output, re.M)
        need(verdicts == [verdict], f"the reference verifier exits {code} with the verdict {verdicts}, not {verdict}, on {case}")
        failed = re.findall(r"^  FAIL  (\w+)$", output, re.M)
        need(failed == ([step] if step else []) or (text is changed and step in failed),
             f"the reference verifier fails the steps {failed}, not {step}, on {case}")


def gateway_bundle(pins, fetch):
    pin = pins["gateway"]
    raw = fetch(pin["bundle_url"])
    b, health = json.loads(raw), json.loads(fetch(pin["url"]))
    need(profiles(b) == {CLASSICAL}, f"profiles: {sorted(profiles(b))}")
    need(b["gateway_id"] == b["checkpoint"]["gateway_id"] == health["gateway_id"] == pin["gateway_id"], "the gateway's name differs from the pin")
    need(b["public_key"] == health["public_key"] == pin["public_key"], "the gateway's key differs from the pin")
    need("signature" in b["checkpoint"] and all("signature" in r for r in b["receipts"]), "a receipt or the checkpoint is unsigned")
    need(not [k for k in b if "sig" in k], f"the envelope's members: {sorted(b)}")
    accepts_only_unchanged(raw, pin["public_key"], "the gateway's bundle")
    return f"{len(b['receipts'])} receipts and the checkpoint verify under the pinned key; a changed receipt does not"


def after(page, mark):
    need(mark in page, f"the page no longer holds: {mark}")
    return page.split(mark, 1)[1]


def embedded(page):
    """The bundle in the script of /boundary: the text as the page writes it, and what it says."""
    text = after(page, "const BUNDLE  = ")
    b, end = json.JSONDecoder().raw_decode(text)
    return text[:end], b


def site_samples(pins, fetch):
    """Reads the labels and the keys. It does not verify the signatures."""
    sample = json.loads(fetch(pins["site"] + "/sample-bundle.json"))
    need(json.loads(fetch(pins["site"] + "/api/demo-bundle")) == sample, "the two addresses serve different bundles")
    page = fetch(pins["site"] + "/boundary").decode()
    _, boundary = embedded(page)
    need(after(page, 'const PINNED_KEY = "').startswith(boundary["public_key"] + '"'), "/boundary pins a key that is not its bundle's")
    need((sample["gateway_id"], boundary["gateway_id"]) == (pins["gateway"]["gateway_id"], "aga-proxy"), "a sample names another gateway")
    for where, b in (("the static sample", sample), ("/boundary", boundary)):
        need(profiles(b) == {CLASSICAL}, f"{where}: profiles {sorted(profiles(b))}")
        need(b["public_key"] != pins["gateway"]["public_key"], f"{where} is signed under the gateway's key")
    return f"both name {CLASSICAL} and keys that are not the gateway's (signatures not verified here)"


def site_sample_verifies(pins, fetch):
    """Both addresses, each in the bytes it serves: two texts can parse to one bundle and the verifier refuse one of them."""
    for path in ("/sample-bundle.json", "/api/demo-bundle"):
        accepts_only_unchanged(fetch(pins["site"] + path), pins["sample_key"], "the static sample at " + path)
    return "the static sample verifies under its pinned key at both addresses; a changed receipt does not"


def boundary_verifies(pins, fetch):
    text, _ = embedded(fetch(pins["site"] + "/boundary").decode())
    accepts_only_unchanged(text.encode(), pins["boundary_key"], "the bundle on /boundary")
    return "the recorded run on /boundary verifies under its pinned key; a changed receipt does not"


def sample_record(pins, fetch):
    return json.loads(zipfile.ZipFile(io.BytesIO(fetch(pins["sample_record"]))).read("bundle.json"))


def says(pins, fetch, ident):
    """The address of the page that says each text pinned for it or, through its last day, of the one it replaces."""
    missing = []
    for pin in allowed(pins["sentences"][ident]):
        page, texts = fetch(pin["url"]).decode(), pin["text"]
        lost = [f"{pin['url']} no longer says: {t}" for t in ([texts] if isinstance(texts, str) else texts) if t not in page]
        if not lost:
            return pin["url"]
        missing += lost
    raise ValueError("; ".join(missing))


def seal_record(pins, fetch):
    record, found = sample_record(pins, fetch), set()

    def walk(value):
        if isinstance(value, dict):
            if "algorithm" in value:
                found.add(value["algorithm"])
            value = list(value.values())
        if isinstance(value, list):
            for v in value:
                walk(v)

    walk(record)
    need(record["profile"] == "vb-seal/1" and "schema_version" not in record, "the sample record's format changed")
    need(found == {COMPOSITE}, f"profiles: {sorted(found)}")
    page = says(pins, fetch, "S9")
    return f"the sample record is vb-seal/1, every algorithm in it is {COMPOSITE}, and {page} says how a record is signed"


def canon(value):
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k) + ":" + canon(value[k]) for k in sorted(value)) + "}"
    need(isinstance(value, str), f"unexpected {type(value).__name__}")
    return json.dumps(value)


def time_attestation(pins, fetch):
    (key,) = pins["time_keys"]["keys"]
    (receipt,) = sample_record(pins, fetch)["receipts"]
    u = receipt["timestamps"]["universal"]
    need(u["kid"] == key["kid"], f"the attestation names the key {u['kid']}")
    commit = hashlib.sha256(canon({"subject": receipt["subject"], "nonce": u["nonce"]}).encode()).hexdigest()
    need(commit == u["commit"], "the commitment does not match the sealed subject")
    ed25519 = pem(bytes.fromhex("302a300506032b6570032100" + key["public_key_hex"]))
    message = canon({"kid": u["kid"], "value": u["value"], "commit": u["commit"]}).encode()
    checked("ed25519", ed25519, message, bytes.fromhex(u["sig"]), "time attestation")
    says(pins, fetch, "S10")
    return f"the sample record's attestation verifies under {key['kid']}, and the standard page says what it is"


def checkpoint_today(pins, fetch):
    written = json.loads(fetch(pins["gateway"]["bundle_url"]))["schema_version"]
    need(written == "1.0", f"the reference gateway writes schema_version {written}")
    version, source = sdk_source(fetch)
    need("schema_version" not in source["bundle/verify.py"], f"aga-governance {version}'s verifier names schema_version")
    # The whole assignment with both its brackets, so that an eighth member does not pass.
    holds(source, "bundle/verify.py", "if not _has_exact_keys(cp, _CHECKPOINT_FIELDS):",
          "    return len(o) == len(fields) and all(f in o for f in fields)\n",
          "\n_CHECKPOINT_FIELDS = (\n"
          '    "algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",\n'
          ")\n")
    return f"the gateway writes 1.0; aga-governance {version} reads no schema_version and takes exactly seven checkpoint members"


CHECKS = [
    ("S1 npm's latest versions", npm_latest),
    ("S6 the reference gateway's bundle", gateway_bundle),
    ("S7 the website's sample bundles", site_samples),
    ("S7 the website's static sample verifies", site_sample_verifies),
    ("S7 the recorded run on /boundary verifies", boundary_verifies),
    ("S8 aga-governance signs with Ed25519 only", sdk_signs),
    ("S9 VerifyBundle's sample record", seal_record),
    ("S10 VerifyBundle's time attestation", time_attestation),
    ("S13 aga-governance's verifier", sdk_verifies),
    ("S15 npm's registry signatures", npm_signatures),
    ("S16 npm's attestations", npm_attestations),
    ("S17 PyPI's attestations", pypi_attestations),
    ("S24 what the gateway and aga-governance do today", checkpoint_today),
]
