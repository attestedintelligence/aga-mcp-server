"""Check OpenTimestamps proofs against Bitcoin block headers.

For each proof named on the command line, or with none named for each
anchors/<n>/<file>.ots, this script:
1. re-hashes <file> and requires the digest the proof commits to (and, as a
   control, requires that the same file with one byte changed does NOT match);
2. for every Bitcoin block header attestation in the proof, computes the merkle
   root the proof arrives at and compares it with the block's merkle root as two
   independent public explorers report it.

It needs no Bitcoin node and no company key. Usage:
    python check_block_attestations.py            # report; fail only on a mismatch
    python check_block_attestations.py --require  # also fail if any proof is still pending
    python check_block_attestations.py --require record.json.ots  # your own proofs (ANCHOR-YOUR-RECORDS.md)
"""
import glob
import io
import json
import sys
import urllib.request

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

EXPLORERS = ["https://blockstream.info/api", "https://mempool.space/api"]


def block_merkle_root(base, height):
    with urllib.request.urlopen(f"{base}/block-height/{height}", timeout=30) as r:
        block_hash = r.read().decode().strip()
    with urllib.request.urlopen(f"{base}/block/{block_hash}", timeout=30) as r:
        return json.load(r)["merkle_root"]


def file_digest(dtf, data):
    # hash_fd is how the reference client hashes a whole file. Calling the op on
    # the bytes treats them as one message, which the library caps at 4096 bytes;
    # both token files are larger (digicert.tsr 6074, freetsa.tsr 4675), and the
    # first upgrade run, 47285773961, failed on the first of them.
    return dtf.file_hash_op.hash_fd(io.BytesIO(data))


def main(require, named):
    failures, attested, pending = 0, 0, 0
    proofs = sorted(named) if named else sorted(glob.glob("anchors/*/*.ots"))
    if not proofs:
        print("no proofs found under anchors/")
        return 1
    for proof in proofs:
        if not proof.endswith(".ots"):
            print(f"FAIL {proof}: a proof file name ends in .ots")
            return 1
    for proof in proofs:
        target = proof[: -len(".ots")]
        with open(proof, "rb") as f:
            dtf = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
        with open(target, "rb") as f:
            data = f.read()
        if not data:
            print(f"FAIL {proof}: {target} is empty")
            failures += 1
            continue
        if file_digest(dtf, data) != dtf.file_digest:
            print(f"FAIL {proof}: the proof does not commit to {target}")
            failures += 1
            continue
        altered = bytes([data[0] ^ 1]) + data[1:]
        if file_digest(dtf, altered) == dtf.file_digest:
            print(f"FAIL {proof}: control did not detect a changed byte")
            failures += 1
            continue
        found = False
        for msg, att in dtf.timestamp.all_attestations():
            if not isinstance(att, BitcoinBlockHeaderAttestation):
                continue
            want = msg[::-1].hex()
            roots = {base: block_merkle_root(base, att.height) for base in EXPLORERS}
            if all(v == want for v in roots.values()):
                print(f"OK   {proof}: Bitcoin block {att.height}, merkle root {want} (both explorers)")
                found = True
            else:
                print(f"FAIL {proof}: block {att.height} expected {want}, explorers report {roots}")
                failures += 1
        if found:
            attested += 1
        else:
            print(f"PENDING {proof}: no Bitcoin block attestation yet")
            pending += 1
    print(f"summary: {attested} attested, {pending} pending, {failures} failures, {len(proofs)} proofs")
    if failures or (require and pending):
        return 1
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main("--require" in args, [a for a in args if a != "--require"]))
