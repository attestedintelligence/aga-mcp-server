#!/usr/bin/env python3
"""Check the dated statement in SECURITY.md against CLAIMS.md, then run its commands.

1. Every line of the statement (between the statement markers) is one sentence
   that ends in an identifier such as [S3]; headings are allowed, nothing else.
2. CLAIMS.md has a section for every identifier and for no other, and each
   section quotes its line exactly. For what a clone of this repository decides
   it has one sh block; for the rest it names a scheduled check, which must be
   in the file it gives (in its CHECKS list, when that file is a Python one,
   which must set CHECKS once). A section has one, the other or both.
3. Neither the statement nor CLAIMS.md types a release number: package.json and
   independent-verifier/package.json hold the only ones.
4. No block names a tool or an address that reaches outside the clone (a first
   check, on the words OUTSIDE lists), or uses a construct that lets a failing
   command pass unnoticed: an && list, || without an explicit failure or
   `rc=$?` on its right, a bare negation, `set +e` and the like, an early
   `exit 0` or `return`, or `export` or `local` of a command substitution.
5. The Setup block runs once, then each section's command runs with bash in its
   own subshell with errexit, nounset, pipefail and inherit_errexit. A command
   passes when it exits 0. Each result is recorded so that `requires` can read
   it, and the commands run in the statement's order.

Usage:
    python3 scripts/check_claims.py              # check, then run every command
    python3 scripts/check_claims.py --check      # check only (1 to 4)
    python3 scripts/check_claims.py --self-test  # each defect above must be caught
    python3 scripts/check_claims.py --procedure ANCHOR-YOUR-RECORDS.md
        # lint, then run that file's "sh step" blocks in order, in a new
        # directory holding independent-verifier/example-bundle.json as record.json
"""
import ast
import json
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
HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")
QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
STRICT = "set -eu -o pipefail\nshopt -s inherit_errexit"
SWALLOWS = (
    (re.compile(r"\bset\s+\+[a-z]*[eu]|\bset\s+\+o\b|\bshopt\s+-u\b"),
     "turns off errexit, nounset or pipefail"),
    (re.compile(r"&&"),
     "uses &&, which lets the command on its left fail without stopping"),
    (re.compile(r"\|\|(?!\s*(?:rc=\$\?|false\b|exit 1\b|return 1\b|\{[^}]*\b(?:false|exit 1|return 1)\s*;\s*\}))"),
     "uses || without an explicit failure or rc=$? on its right"),
    (re.compile(r"(?:^|[;({])\s*!\s"),
     "negates a command, which errexit ignores (write: if ...; then false; fi)"),
    (re.compile(r"\b(?:exit|return)(?:\s+0)?\s*(?:$|;|\))"),
     "exits or returns with success"),
)
# Checked on the line before quotes are removed, since the substitution is usually quoted.
HIDDEN_STATUS = re.compile(r"\b(?:export|local|declare|readonly)\s+\w+=[\"']?\$\(")
SCHEDULED = re.compile(r'^Scheduled check: `([^`]+)`, "([^"]+)"')
# A list of words, so a first check only: a command can reach a network without
# them. The claims workflow runs every command in a network namespace of its own,
# and that is what keeps the network out.
OUTSIDE = re.compile(r"\b(?:curl|wget|npm|npx|pip3?|gh|git)\s|https?://|\burllib\b|\bsocket\b|-mod=mod\b")
# X.Y.Z, alone or in a name such as pkg@X.Y.Z; not a longer dotted number, and
# not the version of Node.js that a line asks for.
RELEASE = re.compile(r"(?<!Node\.js )(?<![\w.])v?(\d+\.\d+\.\d+(?:-[\w.]*\w)?)(?!\.?\d)")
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


def lint(name, block):
    end = None
    for number, line in enumerate(block.splitlines(), 1):
        if end is not None:
            if line.strip() == end:
                end = None
            continue
        m = HEREDOC.search(line)
        if m:
            end = m.group(2)
        if HIDDEN_STATUS.search(line):
            raise Defect(f"{name}, line {number} hides the status of a command substitution behind export or local: {line.strip()[:90]}")
        code = QUOTED.sub("''", line)
        code = re.sub(r"(^|\s)#.*$", "", code)
        for pattern, why in SWALLOWS:
            if pattern.search(code):
                raise Defect(f"{name}, line {number} {why}: {line.strip()[:90]}")
    if end is not None:
        raise Defect(f"{name}: the here-document {end} is not closed")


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
        if len(blocks) > 1:
            raise Defect(f"section {name} has {len(blocks)} sh blocks; only one would run, so merge them")
        if blocks:
            lint(name, blocks[0])
            m = OUTSIDE.search(blocks[0])
            if m:
                raise Defect(f"{name} reaches outside the clone ({m.group(0).strip()}); name a scheduled check instead")
        parsed[name] = (quote, blocks[0] if blocks else None, [m.groups() for m in map(SCHEDULED.match, body) if m])
    return parsed


def typed_release(where, text):
    """A release number typed by hand is false after the next release, if not today."""
    m = RELEASE.search(text)
    if not m:
        return
    named = {}
    for path in ("package.json", "independent-verifier/package.json"):
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            named[path] = json.load(f)["version"]
    same = [path for path, version in named.items() if version == m.group(1)]
    raise Defect(f"{where} types the release number {m.group(1)} by hand; " + (
        f"leave it to {same[0]}, which holds it" if same
        else "it disagrees with " + " and ".join(f"{path} ({version})" for path, version in named.items())))


def has_check(path, name):
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return False
    if path.endswith(".py"):
        # The first member of each entry of the file's CHECKS list, not any other text of the file.
        # A second assignment, wherever it stands, would replace the list read here.
        tree = ast.parse(text)
        times = sum(isinstance(node, ast.Name) and node.id == "CHECKS" and isinstance(node.ctx, ast.Store) for node in ast.walk(tree))
        lists = [node.value.elts for node in tree.body
                 if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "CHECKS" and isinstance(node.value, ast.List)]
        return times == len(lists) == 1 and any(ast.literal_eval(entry.elts[0]) == name for entry in lists[0])
    return any(name in line for line in text.splitlines() if not line.lstrip().startswith("#"))


def plan(security_text, claims_text):
    lines = statement(security_text)
    # From the heading above the statement, so that the note before its lines is read too.
    before, rest = security_text.split(BEGIN, 1)
    typed_release("the statement", before[before.rfind("\n## ") + 1:] + rest.split(END, 1)[0])
    typed_release("CLAIMS.md", claims_text)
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
        quote, block, scheduled = sections[ident]
        if quote != sentence:
            raise Defect(f"{ident}: the quote in CLAIMS.md differs from the line in SECURITY.md")
        if not block and not scheduled:
            raise Defect(f"{ident}: the section has no sh block and names no scheduled check")
        for path, name in scheduled:
            if not name.startswith(ident + " ") or not has_check(path, name):
                raise Defect(f"{ident}: {path} has no check of this line named \"{name}\"")
    return (sections["Setup"][1], [(i, sections[i][1]) for i in lines if sections[i][1]],
            [check for i in lines for check in sections[i][2]])


def run(setup, rows, cwd, capture=False):
    parts = [
        STRICT,
        "trap 'echo \"SETUP FAILED at line $LINENO; no command ran\"' ERR",
        setup,
        ': "${W:?the setup must set W}"',
        "trap - ERR",
        "trap 'rm -rf -- \"$W\"' EXIT",
        "set +e",
        "FAILED=0",
    ]
    for ident, block in rows:
        parts.append(
            "(\n" + STRICT + "\n" + block + "\n) > \"$W/log." + ident + "\" 2>&1\n"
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
    one = doc(["- Alpha holds. [S1]"])

    def with_s1(cmd):
        return claims_doc([("S1", "Alpha holds.", cmd)])

    def scheduled(name, path="monitoring/statement.py"):
        return claims_doc([]) + "\n## S1\n\n> Alpha holds.\n\n" + (f'Scheduled check: `{path}`, "{name}".\n' if name else "")

    made = tempfile.TemporaryDirectory()

    def listing(name, *later):
        """A Python file whose CHECKS list holds one check, then these lines."""
        path = os.path.join(made.name, name + ".py")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(('CHECKS = [("S1 planted", None)]', *later)) + "\n")
        return scheduled("S1 planted", path)

    def says(sentence):
        return doc([f"- {sentence} [S1]"]), claims_doc([("S1", sentence, "true")])

    with open(os.path.join(ROOT, "package.json"), encoding="utf-8") as f:
        ours = json.load(f)["version"]
    # A third member is words the defect must be reported with, so that it is caught for that reason.
    expect_defect = {
        "a line without an identifier": (doc(["- Alpha holds. [S1]", "- Gamma has none."]), claims_doc(good[:1])),
        "two sentences on one line": (doc(["- One. Two. [S1]"]), claims_doc([("S1", "One. Two.", "true")])),
        "a quote that differs": (sec, claims_doc([good[0], ("S2", "Beta follows.", "true")])),
        "a missing section": (sec, claims_doc(good[:1])),
        "an extra section": (one, claims_doc(good)),
        "a duplicate identifier": (doc(["- Alpha holds. [S1]", "- Again holds. [S1]"]), claims_doc(good[:1])),
        "two sh blocks in one section": (one, with_s1("true\n```\n\n```sh\nfalse")),
        "an && list": (one, with_s1("false && true")),
        "|| true": (one, with_s1("false || true")),
        "set +e": (one, with_s1("set +e\nfalse")),
        "a bare negation": (one, with_s1("! true")),
        "an early exit 0": (one, with_s1("exit 0\nfalse")),
        "export of a command substitution": (one, with_s1('export X="$(false)"')),
        "an && list in the setup": (one, claims_doc([good[0]], setup=SELF_SETUP + "\nfalse && true")),
        "today's release number typed by hand": (*says(f"Alpha {ours} holds."), "leave it to package.json"),
        "a release number that disagrees with package.json": (*says("Alpha 0.0.1 holds."), "disagrees with package.json"),
        "a release number at the end of a sentence": (*says("Alpha holds in pkg@0.0.1-rc.2."), "disagrees with package.json"),
        "a release number in the note above the statement": ("## Alpha\n\nReplaces 0.0.1.\n\n" + one, with_s1("true"), "the statement types"),
        "a release number in a command": (one, with_s1("test 0.0.1 = 0.0.1"), "CLAIMS.md types"),
        "a command that asks another server": (one, with_s1("curl -fsS https://example.com/ > page"), "outside the clone"),
        "a line with neither a command nor a scheduled check": (one, scheduled(None), "names no scheduled check"),
        "a scheduled check that is not in its file": (one, scheduled("S1 no such check"), "has no check"),
        "a part of a scheduled check's name": (one, scheduled("S1 npm's latest"), "has no check"),
        "a scheduled check of another line": (one, scheduled("S6 the reference gateway's bundle"), "has no check"),
        "a CHECKS list that a later line replaces": (one, listing("replaced", "CHECKS = []"), "has no check"),
        "a CHECKS list that a later block replaces": (one, listing("block", "if True:", "    CHECKS = []"), "has no check"),
    }
    failures = 0
    for name, (s, c, *words) in expect_defect.items():
        try:
            plan(s, c)
            print(f"self-test FAIL: {name} was not caught")
            failures += 1
        except Defect as e:
            if words and words[0] not in str(e):
                print(f"self-test FAIL: {name} was caught for another reason: {e}")
                failures += 1
    expect_none = {
        "a Node.js version, a two-part number and a longer dotted number": says("Alpha holds on Node.js 24.6.0 with format 2.0 and OID 1.2.3.4.1."),
        "a scheduled check that is in its file": (one, scheduled("S1 npm's latest versions")),
        "a CHECKS list that is set once": (one, listing("once")),
    }
    for name, (s, c) in expect_none.items():
        try:
            plan(s, c)
        except Defect as e:
            print(f"self-test FAIL: {name} was reported: {e}")
            failures += 1
    made.cleanup()
    expect_rc = {
        "the good pair passes": (good, SELF_SETUP, 0, ["PASS S1", "PASS S2"]),
        "a failing command fails": ([("S1", "Alpha holds.", "false"), good[1]], SELF_SETUP, 1, ["FAIL S1", "FAIL S2"]),
        "a failure before a success still fails": ([("S1", "Alpha holds.", "false\ntrue"), good[1]], SELF_SETUP, 1, ["FAIL S1"]),
        "a failure inside a pipe fails": ([("S1", "Alpha holds.", "false | cat"), good[1]], SELF_SETUP, 1, ["FAIL S1"]),
        "an unset variable fails": ([("S1", "Alpha holds.", 'echo "$NOT_SET_ANYWHERE"'), good[1]], SELF_SETUP, 1, ["FAIL S1"]),
        "a failure inside a command substitution fails": ([("S1", "Alpha holds.", 'x="$(false; echo y)"'), good[1]], SELF_SETUP, 1, ["FAIL S1"]),
        "a status recorded with rc=$? passes": ([("S1", "Alpha holds.", 'rc=0\nfalse || rc=$?\ntest "$rc" = 1'), good[1]], SELF_SETUP, 0, ["PASS S1", "PASS S2"]),
        "a failing setup runs no command": (good, SELF_SETUP + "\nfalse", 1, ["SETUP FAILED at line "]),
    }
    for name, (rows, setup_text, want_rc, want_lines) in expect_rc.items():
        setup, planned, _ = plan(sec, claims_doc(rows, setup=setup_text))
        rc, out = run(setup, planned, ROOT, capture=True)
        got = out.splitlines()
        if rc != want_rc or any(not any(g == w or (w.endswith(" ") and g.startswith(w)) for g in got) for w in want_lines):
            print(f"self-test FAIL: {name} (exit {rc}; output {out.splitlines()})")
            failures += 1
    total = len(expect_defect) + len(expect_none) + len(expect_rc)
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
    for n, block in enumerate(blocks, 1):
        lint(f"step block {n}", block)
    work = tempfile.mkdtemp()
    try:
        shutil.copy(os.path.join(ROOT, "independent-verifier", "example-bundle.json"), os.path.join(work, "record.json"))
        # The steps are written for any POSIX shell; macOS's bash 3.2 has no inherit_errexit.
        script = "set -eux -o pipefail\nshopt -s inherit_errexit 2>/dev/null || :\n" + "\n".join(blocks) + "\n"
        rc = subprocess.run(["bash", "-c", script], cwd=work).returncode
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"procedure {os.path.basename(path)}: {'PASS' if rc == 0 else 'FAIL'} ({len(blocks)} step blocks, exit {rc})")
    return rc


def main(argv):
    try:
        if argv[:1] == ["--self-test"] and len(argv) == 1:
            return self_test()
        if argv[:1] == ["--procedure"] and len(argv) == 2:
            return procedure(argv[1])
        if argv not in ([], ["--check"]):
            print(__doc__)
            return 2
        with open(os.path.join(ROOT, "SECURITY.md"), encoding="utf-8") as f:
            security_text = f.read()
        with open(os.path.join(ROOT, "CLAIMS.md"), encoding="utf-8") as f:
            claims_text = f.read()
        setup, rows, scheduled = plan(security_text, claims_text)
        print(f"statement: {len(statement(security_text))} lines, each with its section in CLAIMS.md", flush=True)
        if argv == ["--check"]:
            return 0
        rc, _ = run(setup, rows, ROOT)
        for path, name in scheduled:
            print(f"not decided here: {name} ({path})")
        print("claims: " + ("every command passes" if rc == 0 else "at least one command FAILED"))
        return rc
    except Defect as e:
        print(f"DEFECT: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
