"""Checks one line that `aga-ledger open` printed, as a reader does who has nothing but that line and the exported bundle.

    python3 ledger-open.py <bundle.json> <line.json>

The bundle itself is verified before, by a verifier with the key pinned. Exit 0: these are the arguments that were hashed
for that receipt. Exit 1: they are not, or the line is not what it has to be.
"""
import hashlib
import hmac
import json
import math
import re
import sys
from decimal import Decimal


def once(pairs):
    """An object in which no member name appears twice."""
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise ValueError("a member name appears twice")
    return dict(pairs)


def number(value):
    """A number as ECMAScript writes it. Python finds the same digits, the fewest that give this double. The two differ in
    where they put the point and from which size on they write an exponent."""
    if not math.isfinite(value):
        raise ValueError("a number is out of range")
    if value == 0:
        return "0"
    sign, figures, exponent = Decimal(repr(value)).normalize().as_tuple()
    digits = "".join(map(str, figures))
    point = len(digits) + exponent
    if 0 < point <= 21:
        whole, rest = digits[:point].ljust(point, "0"), digits[point:]
    elif -6 < point <= 0:
        whole, rest = "0", "0" * -point + digits
    else:
        whole, rest = digits[0], digits[1:]
    power = "" if -6 < point <= 21 else f"e{point - 1:+d}"
    return ("-" if sign else "") + whole + ("." + rest if rest else "") + power


def canonical(value, level=0):
    """The form of RFC 8785, for a value as deep as the ledger reads."""
    if level > 100:
        raise ValueError("a value lies deeper than level 100")
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        return "{" + ",".join(canonical(name) + ":" + canonical(value[name], level + 1) for name in names) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical(one, level + 1) for one in value) + "]"
    if isinstance(value, float):
        return number(value)
    return json.dumps(value, ensure_ascii=False)


def check(bundle, line):
    found = [one for one in bundle["receipts"] if one["receipt_id"] == line["receipt_id"]]
    if len(found) != 1:
        return f"{len(found)} receipts have this id"
    if "record" in line and found[0]["gateway_id"] != f"aga-ledger/1/{line['record']!r}":
        return "the receipt is in another record"
    if not re.fullmatch(r"[0-9a-f]{64}", line["arguments_key"]):
        return "arguments_key is not 64 hex characters"
    text = line["arguments"]
    # Every number as a double, which is how the ledger has read it.
    if canonical(json.loads(text, object_pairs_hook=once, parse_int=float)) != text:
        return "arguments is not in the form of RFC 8785"
    made = hmac.new(bytes.fromhex(line["arguments_key"]), text.encode("utf-8"), hashlib.sha256).hexdigest()
    return None if hmac.compare_digest(made, found[0]["arguments_hash"]) else "the hash is another one"


with open(sys.argv[1], encoding="utf-8") as bundle_file, open(sys.argv[2], encoding="utf-8") as line_file:
    try:
        wrong = check(json.load(bundle_file), json.load(line_file, object_pairs_hook=once))
    except (KeyError, RecursionError, TypeError, ValueError) as error:
        wrong = f"{type(error).__name__}: {error}"
if wrong is not None:
    print(wrong)
    sys.exit(1)
