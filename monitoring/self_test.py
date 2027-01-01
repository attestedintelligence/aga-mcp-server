"""Show, offline, that the monitor's statement checks pass on right input and fail on wrong input.

    python3 monitoring/self_test.py

Every address is answered from a table of made-up pages, with one thing wrong at
a time. The npm pages of S15 and S16 are signed here, with openssl and keys made
for the run. S6, S7 (both of its bundles), S10 and S17 check signatures too, and
their made-up pages carry none: each of those has its control inside the check,
changed data that must not verify, in every run. The controls of the check of
/boundary, which S6 and the static sample share, are tried here with stand-ins
for the reference verifier. Last, check.py must run every registered check, and fail when one fails.
"""
import base64
import contextlib
import datetime as dt
import hashlib
import http.client
import io
import json
import ssl
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from unittest import mock

import check
import statement as st

PINS = {"gateway": {"gateway_id": "aga-demo-001", "public_key": "aa", "bundle_url": "gateway"},
        "site": "site", "sample_key": "bb", "boundary_key": "cc", "sample_record": "record", "sentences": {"S9": {"url": "home", "text": "signed in your browser"}}}
SDK = {
    "receipt/model.py": 'ALGORITHM = "Ed25519-SHA256-JCS"\n',
    "receipt/generator.py": "Receipt(algorithm=ALGORITHM, tool=tool)\n",
    "crypto/ed25519.py": "from nacl.exceptions import BadSignatureError\nfrom nacl.signing import SigningKey, VerifyKey\nkey.sign(message)\n",
    "bundle/verify.py": 'SUPPORTED_ALGORITHMS = ["Ed25519-SHA256-JCS"]\n'
                        "_CHECKPOINT_FIELDS = (\n"
                        '    "algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",\n'
                        ")\n\n"
                        "def _has_exact_keys(o, fields) -> bool:\n"
                        "    return len(o) == len(fields) and all(f in o for f in fields)\n"
                        'if bundle.get("algorithm") not in SUPPORTED_ALGORITHMS:\n'
                        'if receipt.get("algorithm") != "Ed25519-SHA256-JCS":\n'
                        "if not _has_exact_keys(cp, _CHECKPOINT_FIELDS):\n",
}


def bundle(key, gateway="aga-demo-001", profile=st.CLASSICAL, version="1.0"):
    return json.dumps({"schema_version": version, "algorithm": profile, "gateway_id": gateway, "public_key": key,
                       "receipts": [{"algorithm": profile, "reason": "allowed"}], "checkpoint": {"algorithm": profile}})


def recorded(profile=st.CLASSICAL):
    """The bundle of /boundary as that page writes it, spaced in its own way."""
    return bundle("cc", "aga-proxy", profile).replace(": ", ":")


def boundary(profile=st.CLASSICAL):
    return 'const PINNED_KEY = "cc";\nconst BUNDLE  = ' + recorded(profile) + ";"


def record(profile=st.COMPOSITE):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("bundle.json", json.dumps({"profile": "vb-seal/1", "algorithm": profile, "receipts": [{"algorithm": st.COMPOSITE}]}))
    return out.getvalue()


def archive(changes=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for path, text in {**SDK, **(changes or {})}.items():
            info = tarfile.TarInfo("aga_governance-1.2.3/src/aga/" + path)
            info.size = len(text)
            t.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def web(npm=None, sdist=None, **changes):
    """What each address answers: the right pages, except for the changes given."""
    sdist = sdist or archive()
    pages = {"gateway": bundle("aa"), "site/sample-bundle.json": bundle("bb"), "site/api/demo-bundle": bundle("bb"), "site/boundary": boundary(),
             "record": record(), "home": "Each record is signed in your browser.", "archive": sdist,
             "https://pypi.org/pypi/aga-governance/json": json.dumps({"info": {"version": "1.2.3"}, "urls": [
                 {"packagetype": "sdist", "url": "archive", "digests": {"sha256": hashlib.sha256(sdist).hexdigest()}}]})}
    for name, here in st.packages():
        pages[st.NPM + name.replace("/", "%2f") + "/latest"] = json.dumps({"name": name, "version": npm or here})
    pages.update(changes)
    return lambda url, accept=None: pages[url] if isinstance(pages[url], bytes) else pages[url].encode()


def tool(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def made_keys(d):
    """Files in d: two P-256 keys, a certificate whose issuer is Sigstore by name, and one of which only the subject is."""
    with open(d + "/config", "w", encoding="utf-8") as f:
        f.write("[req]\ndistinguished_name = name\n[name]\n")
    for name in ("npm", "sigstore"):
        tool("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{d}/{name}.pem")
    for cert, issuer, subject in (("right", "/O=sigstore.dev/CN=stand-in", "/CN=leaf"), ("wrong", "/O=other/CN=stand-in", "/O=sigstore.dev/CN=leaf")):
        tool("req", "-x509", "-new", "-config", d + "/config", "-key", d + "/npm.pem", "-subj", issuer, "-out", f"{d}/{cert}-ca.pem")
        tool("req", "-new", "-config", d + "/config", "-key", d + "/sigstore.pem", "-subj", subject, "-out", d + "/request.pem")
        tool("x509", "-req", "-in", d + "/request.pem", "-CA", f"{d}/{cert}-ca.pem", "-CAkey", d + "/npm.pem", "-set_serial", "1",
             "-outform", "DER", "-out", f"{d}/{cert}.der")


def registry(d, wrong=None):
    """npm's answers about both packages, signed with the keys in d, except for the one thing `wrong` names.
    Returns the pins and the answers."""
    def b64(value):
        return base64.b64encode(value).decode()

    def sign(key, message):
        return b64(tool("dgst", "-sha256", "-sign", f"{d}/{key}.pem", data=message))

    def public(key):
        return tool("ec", "-in", f"{d}/{key}.pem", "-pubout", "-outform", "DER")

    point = public("npm")[-65:]
    fields = b"\0\0\0\x13ecdsa-sha2-nistp256" + b"\0\0\0\x08nistp256" + b"\0\0\0\x41" + point
    keyid = "SHA256:" + b64(hashlib.sha256(fields).digest()).rstrip("=")
    npm = "sigstore" if wrong == "key" else "npm"
    with open(f"{d}/{'wrong' if wrong == 'issuer' else 'right'}.der", "rb") as f:
        certificate = b64(f.read())
    pages = {st.NPM + "-/npm/v1/keys": {"keys": [{"keyid": keyid, "keytype": "ecdsa-sha2-nistp256", "scheme": "ecdsa-sha2-nistp256",
                                                  "expires": None, "key": b64(public(npm))}]}}
    for name, version in st.packages():
        says = "other" if wrong == "name" else name
        tarball = f"{'https://planted.example/' if wrong == 'address' else st.NPM}{name}/-/x.tgz"
        digest = hashlib.sha512(b"tarball").digest()
        integrity = "sha512-" + b64(digest)
        pages[st.NPM + name.replace("/", "%2f") + "/latest"] = {"name": says, "version": version, "dist": {
            "tarball": tarball, "integrity": integrity, "signatures": [{"keyid": keyid, "sig": sign(npm, f"{says}@{version}:{integrity}".encode())}]}}
        pages[tarball] = b"changed" if wrong == "tarball" else b"tarball"

        def attestation(kind, key, material):
            # npm writes its publish attestation as v0.1 and the provenance as v1.
            written = "https://in-toto.io/Statement/" + ("v0.1" if kind == st.PUBLISH else "v1")
            statement = json.dumps({
                "_type": {"type": "https://planted.example/", "version": written + "9"}.get(wrong, written),
                "predicateType": "https://planted.example/" if wrong == "predicate" else kind,
                "predicate": [] if wrong == "object" else {},
                "subject": [{"name": f"pkg:npm/{name.replace('@', '%40')}@{version}", "digest": {"sha512": digest.hex()}}]}).encode()
            payload = "text/plain" if wrong == "payload" else "application/vnd.in-toto+json"
            return {"predicateType": kind, "bundle": {"verificationMaterial": material, "dsseEnvelope": {
                "payload": b64(statement), "payloadType": payload, "signatures": [{"sig": sign(key, st.pae(payload, statement))}]}}}

        both = [attestation(st.SLSA, "sigstore", {"certificate": {"rawBytes": certificate}}), attestation(st.PUBLISH, npm, {"publicKey": {"hint": keyid}})]
        pages[f"{st.NPM}-/npm/v1/attestations/{name.replace('/', '%2f')}@{version}"] = {"attestations": both + both[:1] if wrong == "twice" else both}
    return ({**PINS, "npm_registry_key": keyid},
            lambda url, accept=None: pages[url] if isinstance(pages[url], bytes) else json.dumps(pages[url]).encode())


def monitored(broken=None):
    """What check.py's main returns when only the check named `broken` fails, and the statement's checks it ran.
    Every check that asks another server is a stand-in here."""
    ran = []

    def stand_in(name):
        def run(pins, fetch):
            ran.append(name)
            st.need(name != broken, "planted")
            return "stand-in"
        return name, run

    outside = {name: lambda *args: (True, "stand-in") for name in
               ("home_page", "verifier", "time_keys", "gateway", "tls", "domain", "security_txt", "pending_publish")}
    with (mock.patch.multiple(check, results=[], **outside), mock.patch.object(st, "CHECKS", [stand_in(name) for name, _ in st.CHECKS]),
          mock.patch.dict(check.os.environ, {"FORCE_FAILURE": ""}), contextlib.redirect_stdout(io.StringIO())):
        return check.main([]), ran


def outcome(fn, *args):
    try:
        fn(*args)
    except Exception as e:
        return f"{type(e).__name__}: {e}"
    return "passed"


def printed(steps):
    """The exit code and the output of the reference verifier when these steps fail, in the form it prints them."""
    lines = ["  PASS  structural"] + ["  FAIL  " + step for step in steps]
    return (1 if steps else 0), "\n".join(lines + ["OVERALL: FAILED" if steps else "OVERALL: VERIFIED (provenance verified)", "suite class: classical"]) + "\n"


def judged(verifier, pinned="cc", answer=printed, fn=st.boundary_verifies, **changes):
    """What the check of /boundary, or fn, makes of a verifier that fails these steps and answers this way."""
    with mock.patch.object(st, "reference_verifier", lambda raw, key: answer(verifier(raw, key))):
        return outcome(fn, {**PINS, "boundary_key": pinned}, web(**changes))


def lost(why="planted"):
    return ConnectionResetError(why)


def refused(code):
    return urllib.error.HTTPError("https://planted.example/", code, "planted", {}, None)


def bad_certificate():
    return ssl.SSLCertVerificationError(1, "expired")


def gh_says(words):
    return subprocess.CalledProcessError(1, "gh", stderr=words)


def page():
    reply = io.BytesIO(b"page")
    reply.status = 200
    return reply


def half_a_page():
    reply = mock.MagicMock()
    reply.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"")
    return reply


def certificate(day):
    """A connection whose certificate ends on this day."""
    connection = mock.MagicMock()
    connection.__enter__.return_value.getpeercert.return_value = {"notAfter": f"{day} 00:00:00 {check.NOW.year + 1} GMT"}
    return connection


def asked(fn, *answers, age=0):
    """What fn makes of these answers in turn, and the seconds it waited before it asked again. A ConnectionError meets it
    at the connection, any other answer at the handshake; age is how many seconds the run has gone on already."""
    left, waits = list(answers), []

    def ask(*_, **__):
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def connect(*_, **__):
        return ask() if isinstance(left[0], ConnectionError) else mock.MagicMock()

    started = check.time.monotonic() - age
    with (mock.patch.object(check.socket, "create_connection", connect), mock.patch.object(check.ssl, "create_default_context") as context,
          mock.patch.object(check.subprocess, "run", ask), mock.patch.object(check.urllib.request, "urlopen", ask),
          mock.patch.object(check.time, "sleep", waits.append), mock.patch.object(check, "STARTED", started)):
        context.return_value.wrap_socket = ask
        check.get.cache_clear()
        return outcome(lambda: st.need(fn()[0], "the check fails")), waits


def reported(fn, age=0):
    """What check.py's report and its log say about a check, in a run that has gone on for this many seconds."""
    with (mock.patch.object(check, "results", []) as results, contextlib.redirect_stdout(io.StringIO()) as log,
          mock.patch.object(check, "STARTED", check.time.monotonic() - age)):
        check.check("planted", fn)
        return results[0][2], log.getvalue()


def on(day):
    """The monitor's clock at this day."""
    return mock.patch.object(st, "TODAY", dt.date.fromisoformat(day))


def verifier_on(day, body, shown=None):
    """What the check of the offline verifier makes of this file on this day, when the page displays its hash or that of `shown`."""
    new, old, served, displayed = (hashlib.sha256(text).hexdigest() for text in (b"new", b"old", body, shown or body))
    pin = {"url": "file", "sha256": new, "outgoing": {"sha256": old, "until": "2027-01-20"}, "displayed_on": ["page"]}
    with on(day), mock.patch.object(check, "get", lambda url: (200, {"file": body, "page": displayed.encode()}[url])):
        return str(check.verifier(pin)).replace(served, "SERVED")


def sentences_on(day, home, about):
    """What the check of S9 reports about these two pages on this day, when two texts on about replace the one on home."""
    pin = {"url": "about", "text": ["a new key", "signed twice"], "outgoing": {**PINS["sentences"]["S9"], "until": "2027-01-20"}}
    with on(day):
        try:
            return st.seal_record({**PINS, "sentences": {"S9": pin}}, web(home=home, about=about))
        except Exception as e:
            return f"{type(e).__name__}: {e}"


def main():
    a_release = [version for _, version in st.packages()][0]
    results = [(f"right pages, {fn.__name__}", outcome(fn, PINS, web()), "passed") for fn in
               (st.npm_latest, st.site_samples, st.sdk_signs, st.sdk_verifies, st.seal_record, st.checkpoint_today)]
    results.append(("npm's latest is older than package.json: a release in progress", outcome(st.npm_latest, PINS, web(npm="0.0.1")), "passed"))
    # Each wrong page, and words the check must fail with, so that it fails for that reason.
    results += [(planted, outcome(fn, PINS, pages), words) for planted, fn, pages, words in (
        ("npm's latest is newer than package.json", st.npm_latest, web(npm="999.0.0"), "newer than the " + a_release),
        ("the two sample addresses differ", st.site_samples, web(**{"site/api/demo-bundle": bundle("dd")}), "different bundles"),
        ("the gateway's key signs a sample", st.site_samples, web(**dict.fromkeys(("site/api/demo-bundle", "site/sample-bundle.json"), bundle("aa"))), "the gateway's key"),
        ("/boundary names another profile", st.site_samples, web(**{"site/boundary": boundary(st.COMPOSITE)}), "/boundary: profiles"),
        ("/boundary no longer holds its bundle", st.site_samples, web(**{"site/boundary": "<html></html>"}), "no longer holds"),
        ("the SDK signs in a second file", st.sdk_signs, web(sdist=archive({"session.py": "key.sign(x)\n"})), "files that sign"),
        ("the SDK signs with another library", st.sdk_signs, web(sdist=archive({"session.py": "import ecdsa\n"})), "signing libraries"),
        ("the SDK accepts a second profile", st.sdk_verifies, web(sdist=archive({"bundle/verify.py": 'SUPPORTED_ALGORITHMS = ["Ed25519-SHA256-JCS", "X"]\n'})), "does not hold"),
        ("the source archive differs from its hash", st.sdk_signs, web(archive=b"other"), "differs from the hash"),
        ("the sample record names another profile", st.seal_record, web(record=record(st.CLASSICAL)), "profiles"),
        ("the home page's sentence is gone", st.seal_record, web(home="Welcome."), "no longer says"),
        ("the gateway writes another schema_version", st.checkpoint_today, web(gateway=bundle("aa", version="2.0")), "schema_version 2.0"),
        ("the SDK's verifier reads schema_version", st.checkpoint_today, web(sdist=archive({"bundle/verify.py": "schema_version"})), "names schema_version"),
        ("the SDK's verifier takes an eighth checkpoint member", st.checkpoint_today, web(sdist=archive({"bundle/verify.py":
            SDK["bundle/verify.py"].replace('"signature",\n', '"signature",\n    "sequence",\n')})), "does not hold"),
        ("the SDK's verifier does not count the members", st.checkpoint_today, web(sdist=archive({"bundle/verify.py":
            SDK["bundle/verify.py"].replace("len(o) == len(fields) and ", "")})), "does not hold"),
    )]

    valid = [(json.loads(recorded()), "cc"), (json.loads(bundle("bb")), "bb")] + [(json.loads(raw), key) for raw, key in map(st.corpus_vector, ("s1-valid-pinned", "s1-one-receipt"))]
    receipt_wrong, checkpoint_wrong = map(st.corpus_vector, ("s1-receipt-signature-flipped", "s2-relabel-s1-ed-half-checkpoint"))

    # Each of these gives the steps a verifier fails; none means that it accepts the bundle.
    def right(raw, key):
        if (raw, key) in (receipt_wrong, checkpoint_wrong):
            return ["receipt_signatures" if (raw, key) == receipt_wrong else "signed_checkpoint"]
        b = json.loads(raw)
        if b not in [good for good, _ in valid]:
            return ["receipt_signatures", "merkle_and_bijection"]
        return [] if (b, key) in valid else ["gateway_key_match"]

    def same_text(raw, key):
        return [] if (raw, key) == (recorded().encode(), "cc") else ["receipt_signatures"]

    def no_repeats(raw, key):
        """As right, but it refuses a repeated member, which json.loads takes in silence."""
        repeated = []
        json.loads(raw, object_pairs_hook=lambda pairs: repeated.append(len(dict(pairs)) != len(pairs)) or dict(pairs))
        return ["unambiguous_json"] if any(repeated) else right(raw, key)

    def any_key(raw, key):
        return [step for step in right(raw, key) if step != "gateway_key_match"]

    def any_reason(raw, key):
        b = json.loads(raw)
        b["receipts"][0]["reason"] = b["receipts"][0]["reason"].rstrip(".")
        return right(raw, key) and right(json.dumps(b), key)

    def instead(steps, code, output):
        """Answers as the right verifier does, but with this where it fails these steps, or any when none are given."""
        return lambda failed: (code, output) if failed and failed == (steps or failed) else printed(failed)

    results += [
        ("a verifier that accepts what the valid bundles say, however it is written", judged(right), "passed"),
        ("a verifier that accepts the text of /boundary only", judged(same_text), "exits 1, not 0, on the bundle on /boundary written another way"),
        ("both addresses of the static sample verify", judged(no_repeats, fn=st.site_sample_verifies), "passed"),
        ("the static sample under another key", judged(no_repeats, fn=st.site_sample_verifies, **{"site/sample-bundle.json": recorded()}),
         "exits 1, not 0, on the static sample at /sample-bundle.json under its pinned key"),
        ("a member repeated at the sample's second address", judged(no_repeats, fn=st.site_sample_verifies, **{
            "site/api/demo-bundle": bundle("bb").replace('{"schema_version"', '{"public_key": "dd", "schema_version"', 1)}),
         "exits 1, not 0, on the static sample at /api/demo-bundle under its pinned key"),
        ("a verifier that ignores the pinned key", judged(any_key), "exits 0, not 1, on the bundle on /boundary under another key"),
        ("a verifier that accepts a changed receipt", judged(any_reason), "exits 0, not 1, on the bundle on /boundary with one receipt changed"),
        ("a verifier that does not check a receipt's signature", judged(lambda raw, key: [] if (raw, key) == receipt_wrong else right(raw, key)),
         "exits 0, not 1, on the corpus vector s1-receipt-signature-flipped"),
        ("a verifier that does not check the checkpoint's signature", judged(lambda raw, key: [] if (raw, key) == checkpoint_wrong else right(raw, key)),
         "exits 0, not 1, on the corpus vector s2-relabel-s1-ed-half-checkpoint"),
        ("a verifier that refuses the corpus's valid vectors", judged(lambda raw, key: right(raw, key) or ([] if key == "cc" else ["gateway_key_match"])),
         "exits 1, not 0, on the corpus vector s1-valid-pinned"),
        ("another key is pinned for /boundary", judged(right, pinned="dd"), "exits 1, not 0, on the bundle on /boundary under its pinned key"),
        ("a verifier that cannot read what it refuses", judged(right, answer=instead(None, 1, "OVERALL: FAILED (could not read the bundle)\n")),
         "fails the steps [], not gateway_key_match, on the bundle on /boundary under another key"),
        ("a verifier that names the step and no verdict", judged(right, answer=instead(None, 1, "  FAIL  gateway_key_match\n")),
         "with the verdict [], not FAILED, on the bundle on /boundary under another key"),
        ("a verifier that reports its own crash", judged(right, answer=instead(["receipt_signatures"], *printed(["verifier_exception"]))),
         "fails the steps ['verifier_exception'], not receipt_signatures, on the corpus vector s1-receipt-signature-flipped"),
        ("a verifier that refuses a changed receipt for its Merkle proof alone",
         judged(right, answer=instead(["receipt_signatures", "merkle_and_bijection"], *printed(["merkle_and_bijection"]))),
         "fails the steps ['merkle_and_bijection'], not receipt_signatures, on the bundle on /boundary with one receipt changed"),
        ("a verifier that fails a second step on a wrong signature",
         judged(right, answer=instead(["signed_checkpoint"], *printed(["merkle_and_bijection", "signed_checkpoint"]))),
         "fails the steps ['merkle_and_bijection', 'signed_checkpoint'], not signed_checkpoint, on the corpus vector s2-relabel-s1-ed-half-checkpoint"),
    ]
    results += [("a verifier that merely exits 1 on " + case, judged(right, answer=instead(steps, 1, "")), "with the verdict [], not FAILED, on " + case) for case, steps in (
        ("the bundle on /boundary under another key", ["gateway_key_match"]),
        ("the bundle on /boundary with one receipt changed", ["receipt_signatures", "merkle_and_bijection"]),
        ("the corpus vector s1-receipt-signature-flipped", ["receipt_signatures"]),
        ("the corpus vector s2-relabel-s1-ed-half-checkpoint", ["signed_checkpoint"]),
    )]

    with tempfile.TemporaryDirectory() as d:
        made_keys(d)
        results += [(f"npm's pages: {wrong or 'right'}, {fn.__name__}", outcome(fn, *registry(d, wrong)), words) for wrong, fn, words in (
            (None, st.npm_signatures, "passed"),
            (None, st.npm_attestations, "passed"),
            ("key", st.npm_signatures, "the key npm publishes as"),
            ("name", st.npm_signatures, "npm answers for other"),
            ("address", st.npm_signatures, "the tarball is at"),
            ("tarball", st.npm_signatures, "the tarball's hash is"),
            ("twice", st.npm_attestations, "carries"),
            ("predicate", st.npm_attestations, "is the label of a signed"),
            ("payload", st.npm_attestations, "is a text/plain"),
            ("type", st.npm_attestations, "of type https://planted.example/"),
            ("version", st.npm_attestations, "of type https://in-toto.io/Statement/v"),
            ("object", st.npm_attestations, "predicate is not an object"),
            ("issuer", st.npm_attestations, "not a certificate from Sigstore"),
        )]

    def a_page():
        return check.get("https://planted.example/")[0] == 200, ""

    def a_host():
        return check.tls("planted.example", 1)

    def publish():
        return check.pending_publish("publish")

    def gh_lists(runs):
        return mock.Mock(stdout=json.dumps({"workflow_runs": runs}))

    def waits_for(environment):
        return mock.Mock(stdout=json.dumps([{"environment": {"name": environment}}]))

    a_run = {"id": 1, "name": "planted", "head_branch": "main", "html_url": "https://planted.example/"}
    names = [name for name, _ in st.CHECKS]
    results.append(("check.py runs every registered check", str(monitored() == (0, names)), "True"))
    results += [(f"check.py fails when this check fails: {name}", str(monitored(name) == (1, names)), "True") for name in names]
    ordered = ["4.1.0-1", "4.1.0-rc", "4.1.0-rc.2", "4.1.0-rc.10", "4.1.0-rc.beta", "4.1.0", "4.10.0"]
    built = {"4.1.0+build.1": "4.1.0", "4.1.0+build-1": "4.1.0", "4.1.0-rc.2+build.1": "4.1.0-rc.2"}
    results += [
        ("build metadata does not count in the order", outcome(lambda: st.need(all(st.order(a) == st.order(b) for a, b in built.items()), "it counts")), "passed"),
        ("npm's latest carries build metadata", outcome(st.npm_latest, PINS, web(npm="999.0.0+build.1")), "newer than the " + a_release),
        ("versions sort as Semantic Versioning says", str(sorted(reversed(ordered), key=st.order) == ordered), "True"),
        ("the monitor's day is today's", str(st.TODAY == check.NOW.date()), "True"),
        ("the new verifier on the old one's last day", verifier_on("2027-01-20", b"new"), "(True, 'sha256 SERVED equals the pin and is displayed on page')"),
        ("the new verifier one day later", verifier_on("2027-01-21", b"new"), "(True, 'sha256 SERVED equals the pin and is displayed on page')"),
        ("the replaced verifier on its last day", verifier_on("2027-01-20", b"old"), "(True, 'sha256 SERVED equals the outgoing pin and is displayed on page')"),
        ("the replaced verifier one day later", verifier_on("2027-01-21", b"old"), "(False, 'served sha256 SERVED differs from the pin"),
        ("a third verifier on the last day", verifier_on("2027-01-20", b"other"), "(False, 'served sha256 SERVED differs from the pin"),
        ("the replaced verifier beside the new one's hash", verifier_on("2027-01-20", b"old", b"new"), "(False, 'page does not display the served hash')"),
        ("the replaced sentence on its last day", sentences_on("2027-01-20", "signed in your browser", ""), "and home says how a record is signed"),
        ("the replaced sentence one day later", sentences_on("2027-01-21", "signed in your browser", ""), "ValueError: about no longer says: a new key"),
        ("the new sentences on the last day", sentences_on("2027-01-20", "", "a new key, signed twice"), "and about says how a record is signed"),
        ("the new sentences one day later", sentences_on("2027-01-21", "", "a new key, signed twice"), "and about says how a record is signed"),
        ("the first of the new sentences is missing", sentences_on("2027-01-21", "", "signed twice"), "ValueError: about no longer says: a new key"),
        ("the second of the new sentences is missing", sentences_on("2027-01-21", "", "a new key"), "ValueError: about no longer says: signed twice"),
        ("the sentences on each other's page", sentences_on("2027-01-20", "a new key, signed twice", "signed in your browser"),
         "ValueError: about no longer says: a new key; about no longer says: signed twice; home no longer says: signed in your browser"),
        ("two 503 answers, then the page", str(asked(a_page, refused(503), refused(503), page())), "('passed', [5, 20])"),
        ("a 429 and half a page, then the page", str(asked(a_page, refused(429), half_a_page(), page())), "('passed', [5, 20])"),
        ("three 503 answers", str(asked(a_page, *[refused(503)] * 3)), "HTTP Error 503: planted', [5, 20])"),
        ("a 404 answer is not asked again", str(asked(a_page, refused(404), page())), "HTTP Error 404: planted', [])"),
        ("a page behind a bad certificate is not asked again", str(asked(a_page, urllib.error.URLError(bad_certificate()), page())), "expired>', [])"),
        ("two lost pages in a run of 90 seconds, then the page", str(asked(a_page, lost(), lost(), page(), age=90)), "('passed', [5, 20])"),
        ("two lost pages in a run of 110 seconds", str(asked(a_page, lost(), lost(), page(), age=110)), "ConnectionResetError: planted', [5])"),
        ("the run's clock starts with the run", str(0 <= check.time.monotonic() - check.STARTED < 600), "True"),
        ("two lost connections, then the certificate", str(asked(a_host, lost(), TimeoutError(), certificate("Dec 31"))), "('passed', [5, 20])"),
        ("three lost connections to a certificate's host", str(asked(a_host, TimeoutError(), lost(), lost())), "ConnectionResetError: planted', [5, 20])"),
        ("a bad certificate, then a good one", str(asked(a_host, bad_certificate(), certificate("Dec 31"))), "SSLCertVerificationError: expired', [])"),
        ("a TLS alert, then a good certificate", str(asked(a_host, ssl.SSLError(1, "alert"), certificate("Dec 31"))), "SSLError: alert', [])"),
        ("a certificate that ends too soon", str(asked(lambda: check.tls("planted.example", 800), certificate("Dec 31"))), "the check fails', [])"),
        ("two failed gh calls, then no waiting run", str(asked(publish, gh_says("gh: planted (HTTP 429)"), subprocess.TimeoutExpired("gh", 60), gh_lists([]))), "('passed', [5, 20])"),
        ("three failed gh calls", str(asked(publish, *[gh_says("lost")] * 3)), "exit status 1.\", [5, 20])"),
        ("a refusal by gh is not asked again", str(asked(publish, gh_says("gh: planted (HTTP 403)"), gh_lists([]))), "exit status 1.\", [])"),
        ("a refusal by gh without brackets", str(asked(publish, gh_says("gh: HTTP 403"), gh_lists([]))), "exit status 1.\", [])"),
        ("GitHub's bad certificate, then a good one", str(asked(publish, gh_says("tls: failed to verify certificate: x509: planted"), gh_lists([]))), "exit status 1.\", [])"),
        ("a run that waits for the environment", str(asked(publish, gh_lists([a_run]), waits_for("publish"))), "the check fails', [])"),
        ("a run that waits for another one, after a lost call", str(asked(publish, gh_lists([a_run]), gh_says("lost"), waits_for("other"))), "('passed', [5])"),
        ("gh's own words are in the log, not in the report", str(["planted words" in where for where in reported(mock.Mock(side_effect=gh_says("planted words")))]), "[False, True]"),
        ("a check after 19 minutes", reported(lambda: (True, "planted"), 1140)[0], "planted"),
        ("a check after 21 minutes", reported(lambda: (True, "planted"), 1260)[0], "TimeoutError: not asked, the run has used up its time"),
    ]
    wrong = [f"self-test FAIL: {planted}: wanted {words!r}, got {got!r}" for planted, got, words in results if words not in got]
    print("\n".join(wrong + [f"self-test: {len(results) - len(wrong)} of {len(results)} cases behave as expected"]))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
