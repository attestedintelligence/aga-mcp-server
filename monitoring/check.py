"""Check the public surfaces against monitoring/pins.json, and the lines of the
statement in SECURITY.md that a clone cannot decide (monitoring/statement.py).

Standard library only, plus the gh CLI for the one GitHub question (runs waiting
on the publish environment), and openssl and node for the statement. Prints one
line per check, writes a Markdown report, and exits 1 if any check fails.

    python3 monitoring/check.py --report monitor-report.md [--force-failure]

--force-failure (or FORCE_FAILURE=1) adds one deliberate failure, to test that a
failure reaches the owner.
"""
import datetime as dt
import functools
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

import statement

UA = "aga-surface-monitor (+https://github.com/attestedintelligence/aga-mcp-server)"
NOW = dt.datetime.now(dt.timezone.utc)
STARTED = time.monotonic()
HERE = os.path.dirname(os.path.abspath(__file__))
results = []


def final(e):
    """Whether this error is an answer: a certificate that does not verify, a TLS alert, or a 4xx other than 429, from a page or from gh."""
    said = str(getattr(e, "stderr", None) or "")
    status = re.search(r"\bHTTP (\d{3})\b", said)
    code = int(status[1]) if status else getattr(e, "code", 0)
    if 400 <= code < 500 and code != 429 or "x509: " in said:
        return True
    return any(type(x) in (ssl.SSLError, ssl.SSLCertVerificationError) for x in (e, getattr(e, "reason", None)))


def again(ask):
    """What ask() answers. After an error that is no answer it asks again, 5 and then 20 seconds later, but only in the run's
    first two minutes: in a long outage the job would be stopped before it writes its report, and no issue would open."""
    for wait in (5, 20, None):
        try:
            return ask()
        except (OSError, http.client.HTTPException, subprocess.SubprocessError) as e:
            if wait is None or final(e) or time.monotonic() - STARTED + wait > 120:
                raise
            time.sleep(wait)


@functools.lru_cache(maxsize=None)
def get(url, accept=None):
    """What a page answers. The same call is answered once in a run; an error is not kept."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, **({"Accept": accept} if accept else {})})

    def ask():
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    return again(ask)


def days_until(when):
    return (when - NOW).total_seconds() / 86400


def check(name, fn):
    try:
        if time.monotonic() - STARTED > 1200:  # the job is stopped after 1800 seconds, and then writes no report
            raise TimeoutError("not asked, the run has used up its time")
        ok, detail = fn()
    except Exception as e:  # any error is a failed check, never a skipped one
        ok, detail = False, f"{type(e).__name__}: {e}"
        if getattr(e, "stderr", None):  # gh's own words: for the run's log only, not for the public report
            print("gh says:", " ".join(str(e.stderr).split())[:300])
    results.append((name, ok, detail))
    print(f"{'OK  ' if ok else 'FAIL'} {name}: {detail}", flush=True)


def home_page(url, marker):
    status, body = get(url)
    found = marker.encode() in body
    return status == 200 and found, f"HTTP {status}, {len(body)} bytes, marker {'present' if found else 'MISSING'}"


def verifier(pin):
    status, body = get(pin["url"])
    served = hashlib.sha256(body).hexdigest()
    problems = [] if status == 200 else [f"HTTP {status}"]
    if served not in [p["sha256"] for p in statement.allowed(pin)]:
        problems.append(f"served sha256 {served} differs from the pin {pin['sha256']}")
    for page in pin["displayed_on"]:
        if served.encode() not in get(page)[1]:
            problems.append(f"{page} does not display the served hash")
    which = "pin" if served == pin["sha256"] else "outgoing pin"
    return not problems, "; ".join(problems) or f"sha256 {served} equals the {which} and is displayed on {', '.join(pin['displayed_on'])}"


def time_keys(url, want):
    status, body = get(url)
    keys = json.loads(body).get("keys")
    ok = status == 200 and keys == want
    return ok, f"HTTP {status}, {len(keys or [])} key(s): " + ", ".join(f"{k.get('kid')} {k.get('alg')} {str(k.get('public_key_hex'))[:16]}..." for k in keys or [])


def gateway(pin):
    status, body = get(pin["url"])
    h = json.loads(body)
    ok = status == 200 and h.get("status") == "ok" and h.get("gateway_id") == pin["gateway_id"] and h.get("public_key") == pin["public_key"]
    return ok, f"HTTP {status}, status {h.get('status')}, gateway_id {h.get('gateway_id')}, public key {'equals' if h.get('public_key') == pin['public_key'] else 'DIFFERS FROM'} the pin"


def tls(host, min_days):
    ctx = ssl.create_default_context()

    def ask():
        with socket.create_connection((host, 443), timeout=30) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                return s.getpeercert()
    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(again(ask)["notAfter"]), dt.timezone.utc)
    left = days_until(expires)
    return left >= min_days, f"certificate valid to {expires:%Y-%m-%d}, {left:.0f} days left (minimum {min_days})"


def domain(name, base, min_days):
    status, body = get(base + name)
    events = {e.get("eventAction"): e.get("eventDate") for e in json.loads(body).get("events", [])}
    expires = dt.datetime.fromisoformat(events["expiration"].replace("Z", "+00:00"))
    left = days_until(expires)
    return left >= min_days, f"registration expires {expires:%Y-%m-%d}, {left:.0f} days left (minimum {min_days})"


def security_txt(url, min_days):
    status, body = get(url)
    fields = {}
    for line in body.decode("utf-8", "replace").splitlines():
        if ":" in line and not line.startswith("#"):
            k, v = line.split(":", 1)
            fields.setdefault(k.strip().lower(), v.strip())
    expires = dt.datetime.fromisoformat(fields["expires"].replace("Z", "+00:00"))
    left = days_until(expires)
    return status == 200 and left >= min_days, f"HTTP {status}, Expires {expires:%Y-%m-%d}, {left:.0f} days left (minimum {min_days})"


def pending_publish(env):
    repo = os.environ.get("GITHUB_REPOSITORY", "attestedintelligence/aga-mcp-server")

    def gh(path):
        return json.loads(again(lambda: subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True, timeout=60).stdout))

    waiting = gh(f"repos/{repo}/actions/runs?status=waiting&per_page=100").get("workflow_runs", [])
    hits = []
    for run in waiting:
        names = {d["environment"]["name"] for d in gh(f"repos/{repo}/actions/runs/{run['id']}/pending_deployments")}
        if env in names:
            hits.append(f"run {run['id']} ({run['name']}, {run['head_branch']}) {run['html_url']}")
    return not hits, ("waiting on " + env + ": " + "; ".join(hits)) if hits else f"no run is waiting on {env} ({len(waiting)} waiting runs in all)"


def main(argv):
    pins = json.load(open(os.path.join(HERE, "pins.json"), encoding="utf-8"))
    report = argv[argv.index("--report") + 1] if "--report" in argv else None
    for p in pins["home_pages"]:
        check(f"home page {p['url']}", lambda p=p: home_page(p["url"], p["marker"]))
    check("offline verifier hash", lambda: verifier(pins["verifier"]))
    for u in pins["time_keys"]["urls"]:
        check(f"time-key set {u}", lambda u=u: time_keys(u, pins["time_keys"]["keys"]))
    check("gateway health", lambda: gateway(pins["gateway"]))
    for h in pins["tls_hosts"]:
        check(f"TLS {h}", lambda h=h: tls(h, pins["tls_min_days"]))
    for d in pins["domains"]:
        check(f"domain {d}", lambda d=d: domain(d, pins["rdap_base"], pins["domain_min_days"]))
    for u in pins["security_txt"]:
        check(f"security.txt {u}", lambda u=u: security_txt(u, pins["security_txt_min_days"]))
    check(f"pending deployments to {pins['publish_environment']}", lambda: pending_publish(pins["publish_environment"]))
    for name, fn in statement.CHECKS:
        check(name, lambda fn=fn: (True, fn(pins, lambda url, accept=None: get(url, accept)[1])))
    if "--force-failure" in argv or os.environ.get("FORCE_FAILURE") == "1":
        check("forced failure", lambda: (False, "a deliberate failure, to test that an alert reaches the owner"))
    failed = [r for r in results if not r[1]]
    fingerprint = hashlib.sha256("\n".join(sorted(n for n, _, _ in failed)).encode()).hexdigest()[:16]
    if report:
        with open(report, "w", encoding="utf-8") as f:
            f.write(f"{len(failed)} of {len(results)} checks failed at {NOW:%Y-%m-%d %H:%M} UTC.\n\n")
            for name, ok, detail in results:
                f.write(f"- {'OK' if ok else '**FAIL**'} {name}: {detail}\n")
            f.write(f"\nfailing-set: {fingerprint}\n")
    print(f"summary: {len(results) - len(failed)} of {len(results)} checks passed; failing-set {fingerprint}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
