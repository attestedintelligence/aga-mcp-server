#!/usr/bin/env python3
"""Check the dated statement in SECURITY.md against CLAIMS.md, then run its commands.

1. Every line of the statement (between the statement markers) is one sentence
   that ends in an identifier such as [S3]; headings are allowed, nothing else.
2. CLAIMS.md has a section for every identifier and for no other, and each
   section quotes its line exactly.
3. The Setup block runs once, then each section's command runs with bash in its
   own subshell with errexit, nounset and pipefail. A command passes when it
   exits 0. Each result is recorded so that `requires` can read it, and the
   commands run in the statement's order.

Usage:
    python3 scripts/check_claims.py              # check, then run every command
    python3 scripts/check_claims.py --self-test  # each defect above must be caught
    python3 scripts/check_claims.py --procedure ANCHOR-YOUR-RECORDS.md
        # run that file's "sh step" blocks in order, in a new directory holding
        # independent-verifier/example-bundle.json as record.json
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

BEGIN = "<!-- statement:begin -->"
END = "<!-- statement:end -->"
LINE = re.compile(r"^- (.+) \[(S\d+)\]$")
SECTION = re.compile(r"^## (\S+)\s*$")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Defect(Exception):
    pass


def statement(text):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise Defect("the statement markers must each appear exactly once")
    body = text.split(BEGIN, 1)[1].split(END, 1)[0]
    lines = {}
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE.match(line)
        if not m:
            raise Defect(f"a statement line has no identifier: {line[:90]}")
        sentence, ident = m.groups()
        bare = re.sub(r"`[^`]*`|<[^>]*>", "", sentence)
        if not bare.endswith(".") or re.search(r"[.!?]\s", bare[:-1]):
            raise Defect(f"{ident} is not exactly one sentence")
        if ident in lines:
            raise Defect(f"{ident} appears twice in the statement")
        lines[ident] = sentence
    if not lines:
        raise Defect("the statement has no lines")
    return lines


def fenced(lines, info):
    blocks, current = [], None
    for line in lines:
        if current is None:
            if line.strip() == "```" + info:
                current = []
        elif line.strip() == "```":
            blocks.append("\n".join(current))
            current = None
        else:
            current.append(line)
    if current is not None:
        raise Defect(f"an unclosed ```{info} block")
    return blocks


def claims(text):
    sections, current = {}, None
    for line in text.splitlines():
        m = SECTION.match(line)
        if m:
            current = m.group(1)
            if current in sections:
                raise Defect(f"section {current} appears twice in CLAIMS.md")
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    parsed = {}
    for name, body in sections.items():
        quote = next((line[2:] for line in body if line.startswith("> ")), None)
        blocks = fenced(body, "sh")
        parsed[name] = (quote, blocks[0] if blocks else None)
    return parsed


def plan(security_text, claims_text):
    lines = statement(security_text)
    sections = claims(claims_text)
    if not (sections.get("Setup") or (None, None))[1]:
        raise Defect("CLAIMS.md needs a Setup section with an sh block")
    ids = {k for k in sections if k != "Setup"}
    missing = [i for i in lines if i not in ids]
    extra = sorted(ids - set(lines))
    if missing:
        raise Defect("CLAIMS.md has no section for " + ", ".join(missing))
    if extra:
        raise Defect("CLAIMS.md has sections the statement does not: " + ", ".join(extra))
    for ident, sentence in lines.items():
        quote, block = sections[ident]
        if quote != sentence:
            raise Defect(f"{ident}: the quote in CLAIMS.md differs from the line in SECURITY.md")
        if not block:
            raise Defect(f"{ident}: the section has no sh block")
    return sections["Setup"][1], [(i, sections[i][1]) for i in lines]


def run(setup, rows, cwd, capture=False):
    parts = ["set -eu -o pipefail", setup, ': "${W:?the setup must set W}"', "set +e", "FAILED=0"]
    for ident, block in rows:
        parts.append(
            "(\nset -eu -o pipefail\n" + block + "\n) > \"$W/log." + ident + "\" 2>&1\n"
            "if [ $? -eq 0 ]; then echo pass > \"$W/status/" + ident + "\"; echo \"PASS " + ident + "\"\n"
            "else echo fail > \"$W/status/" + ident + "\"; echo \"FAIL " + ident + "\"; "
            "tail -n 25 \"$W/log." + ident + "\" | sed 's/^/    /'; FAILED=1; fi"
        )
    parts.append('exit "$FAILED"')
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as f:
        f.write("\n".join(parts) + "\n")
        path = f.name
    try:
        r = subprocess.run(["bash", path], cwd=cwd, capture_output=capture, text=True)
    finally:
        os.unlink(path)
    return r.returncode, (r.stdout if capture else "")


SELF_SETUP = (
    'W="$(mktemp -d)"\nmkdir -p "$W/status"\n'
    'requires() { for s in "$@"; do [ "$(cat "$W/status/$s" 2>/dev/null)" = pass ] || return 1; done; }'
)


def doc(lines):
    return "intro\n" + BEGIN + "\n### Heading\n" + "\n".join(lines) + "\n" + END + "\n"


def claims_doc(rows, setup=SELF_SETUP):
    out = ["# Claims", "", "## Setup", "", "```sh", setup, "```"]
    for ident, quote, cmd in rows:
        out += ["", "## " + ident, "", "> " + quote, "", "```sh", cmd, "```"]
    return "\n".join(out) + "\n"


def self_test():
    sec = doc(["- Alpha holds. [S1]", "- Beta follows from `a.b` and <https://x.example/y.z>. [S2]"])
    good = [("S1", "Alpha holds.", "true"), ("S2", "Beta follows from `a.b` and <https://x.example/y.z>.", "requires S1")]
    expect_defect = {
        "a line without an identifier": (doc(["- Alpha holds. [S1]", "- Gamma has none."]), claims_doc(good[:1])),
        "two sentences on one line": (doc(["- One. Two. [S1]"]), claims_doc([("S1", "One. Two.", "true")])),
        "a quote that differs": (sec, claims_doc([good[0], ("S2", "Beta follows.", "true")])),
        "a missing section": (sec, claims_doc(good[:1])),
        "an extra section": (doc(["- Alpha holds. [S1]"]), claims_doc(good)),
        "a duplicate identifier": (doc(["- Alpha holds. [S1]", "- Again holds. [S1]"]), claims_doc(good[:1])),
    }
    failures = 0
    for name, (s, c) in expect_defect.items():
        try:
            plan(s, c)
            print(f"self-test FAIL: {name} was not caught")
            failures += 1
        except Defect:
            pass
    expect_rc = {
        "the good pair passes": (good, 0, ["PASS S1", "PASS S2"]),
        "a failing command fails": ([("S1", "Alpha holds.", "false"), good[1]], 1, ["FAIL S1", "FAIL S2"]),
        "a failure before a success still fails": ([("S1", "Alpha holds.", "false\ntrue"), good[1]], 1, ["FAIL S1"]),
        "a failure inside a pipe fails": ([("S1", "Alpha holds.", "false | cat"), good[1]], 1, ["FAIL S1"]),
        "an unset variable fails": ([("S1", "Alpha holds.", 'echo "$NOT_SET_ANYWHERE"'), good[1]], 1, ["FAIL S1"]),
    }
    for name, (rows, want_rc, want_lines) in expect_rc.items():
        setup, planned = plan(sec, claims_doc(rows))
        rc, out = run(setup, planned, ROOT, capture=True)
        if rc != want_rc or any(w not in out.splitlines() for w in want_lines):
            print(f"self-test FAIL: {name} (exit {rc}; output {out.splitlines()})")
            failures += 1
    total = len(expect_defect) + len(expect_rc)
    if failures:
        print(f"self-test: {failures} of {total} cases misbehaved")
        return 1
    print(f"self-test: all {total} cases behave as expected")
    return 0


def procedure(path):
    with open(path, encoding="utf-8") as f:
        blocks = fenced(f.read().splitlines(), "sh step")
    if not blocks:
        raise Defect(f"{path} has no sh step blocks")
    work = tempfile.mkdtemp()
    shutil.copy(os.path.join(ROOT, "independent-verifier", "example-bundle.json"), os.path.join(work, "record.json"))
    for name in ("check_block_attestations.py", "ots-requirements.txt"):
        shutil.copy(os.path.join(ROOT, "anchors", name), work)
    script = "set -eux -o pipefail\n" + "\n".join(blocks) + "\n"
    rc = subprocess.run(["bash", "-c", script], cwd=work).returncode
    print(f"procedure {os.path.basename(path)}: {'PASS' if rc == 0 else 'FAIL'} ({len(blocks)} step blocks, exit {rc})")
    return rc


def main(argv):
    try:
        if argv[:1] == ["--self-test"]:
            return self_test()
        if argv[:1] == ["--procedure"] and len(argv) == 2:
            return procedure(argv[1])
        if argv:
            print(__doc__)
            return 2
        with open(os.path.join(ROOT, "SECURITY.md"), encoding="utf-8") as f:
            security_text = f.read()
        with open(os.path.join(ROOT, "CLAIMS.md"), encoding="utf-8") as f:
            claims_text = f.read()
        setup, rows = plan(security_text, claims_text)
        print(f"statement: {len(rows)} lines, each with its section in CLAIMS.md")
        rc, _ = run(setup, rows, ROOT)
        print("claims: " + ("every command passes" if rc == 0 else "at least one command FAILED"))
        return rc
    except Defect as e:
        print(f"DEFECT: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
