"""Show, offline, that the monitor's statement checks pass on right input and fail on wrong input.

    python3 monitoring/self_test.py

Every address is answered from a table of made-up pages, with one thing wrong at
a time. S6, S7 (the run on /boundary), S10, S15, S16 and S17 check signatures,
which made-up pages do not carry: each of those has its control inside the check,
changed data that must not verify, in every run. The control of the check of
/boundary is itself tried here, with stand-ins for the reference verifier.
"""
import hashlib
import io
import json
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile

import check
import statement as st

PINS = {"gateway": {"gateway_id": "aga-demo-001", "public_key": "aa", "bundle_url": "gateway"},
        "site": "site", "boundary_key": "cc", "sample_record": "record", "sentences": {"S9": {"url": "home", "text": "signed in your browser"}}}
SDK = {
    "receipt/model.py": 'ALGORITHM = "Ed25519-SHA256-JCS"\n',
    "receipt/generator.py": "Receipt(algorithm=ALGORITHM, tool=tool)\n",
    "crypto/ed25519.py": "from nacl.exceptions import BadSignatureError\nfrom nacl.signing import SigningKey, VerifyKey\nkey.sign(message)\n",
    "bundle/verify.py": 'SUPPORTED_ALGORITHMS = ["Ed25519-SHA256-JCS"]\n'
                        '"algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",\n'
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
        pages[st.NPM + name.replace("/", "%2f") + "/latest"] = json.dumps({"version": npm or here})
    pages.update(changes)
    return lambda url, accept=None: pages[url] if isinstance(pages[url], bytes) else pages[url].encode()


def outcome(fn, *args):
    try:
        fn(*args)
    except Exception as e:
        return f"{type(e).__name__}: {e}"
    return "passed"


def judged(verifier, pinned="cc"):
    """What the check of /boundary makes of a verifier that answers this way."""
    real, st.verifier_exit = st.verifier_exit, verifier
    try:
        return outcome(st.boundary_verifies, {**PINS, "boundary_key": pinned}, web())
    finally:
        st.verifier_exit = real


def answered(*codes):
    """What check.get makes of these answers in turn, and how many of them it took."""
    left = list(codes)

    def urlopen(request, timeout):
        code = left.pop(0)
        if code != 200:
            raise urllib.error.HTTPError(request.full_url, code, "planted", {}, None)
        reply = io.BytesIO(b"page")
        reply.status = code
        return reply

    urllib.request.urlopen, check.time.sleep = urlopen, lambda seconds: None
    return outcome(check.get, f"https://planted.example/{codes}"), len(codes) - len(left)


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
    )]

    def same_text(raw, key):
        return 0 if (raw, key) == (recorded().encode(), "cc") else 1

    def same_data(raw, key):
        return 0 if (json.loads(raw), key) == (json.loads(recorded()), "cc") else 1

    results += [
        ("a verifier that accepts the text of /boundary only", judged(same_text), "passed"),
        ("a verifier that accepts what /boundary says, however it is written", judged(same_data), "passed"),
        ("another key is pinned for /boundary", judged(same_data, pinned="dd"), "exits 1 on the bundle on /boundary under its pinned key"),
        ("a verifier that accepts a changed receipt", judged(lambda raw, key: 0), "control: the reference verifier exits 0"),
        ("a candidate sorts before its release", str(st.order("4.1.0-rc.1") < st.order("4.1.0") < st.order("4.10.0")), "True"),
        ("two 503 answers, then the page", str(answered(503, 503, 200)), "('passed', 3)"),
        ("three 503 answers", str(answered(503, 503, 503)), "HTTP Error 503: planted', 3)"),
        ("a 404 answer is not asked again", str(answered(404, 200)), "HTTP Error 404: planted', 1)"),
    ]
    wrong = [f"self-test FAIL: {planted}: wanted {words!r}, got {got!r}" for planted, got, words in results if words not in got]
    print("\n".join(wrong + [f"self-test: {len(results) - len(wrong)} of {len(results)} cases behave as expected"]))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
