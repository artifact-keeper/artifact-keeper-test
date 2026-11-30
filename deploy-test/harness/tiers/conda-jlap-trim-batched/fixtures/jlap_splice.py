"""Check a JLAP's BLAKE2b-256 chain, or a client's splice of two fetches.

    jlap_splice.py lines <jlap>
        print the number of patch lines (0 when the chain does not verify:
        "bad")
    jlap_splice.py splice <held> <range-body> <offset>
        a client holding <held> sent `Range: bytes=<offset>-` and got
        <range-body>; print "ok" when held[:offset] + range-body verifies as
        a JLAP chain, else "bad"

A JLAP is the hex IV, one JSON line per patch, a footer, and the hex keyed
BLAKE2b-256 of every line before it chained from the IV, joined by "\\n".
"""
import hashlib
import sys


def lines_of(data):
    text = data.decode("utf-8")
    parts = text.split("\n")
    if len(parts) < 3:
        return None
    h = bytes.fromhex(parts[0])
    for line in parts[1:-1]:
        h = hashlib.blake2b(line.encode("utf-8"), key=h, digest_size=32).digest()
    if h.hex() != parts[-1]:
        return None
    return len(parts) - 3


def main():
    mode = sys.argv[1]
    if mode == "lines":
        n = lines_of(open(sys.argv[2], "rb").read())
        print("bad" if n is None else n)
    elif mode == "splice":
        held = open(sys.argv[2], "rb").read()
        body = open(sys.argv[3], "rb").read()
        offset = int(sys.argv[4])
        print("ok" if lines_of(held[:offset] + body) is not None else "bad")
    else:
        sys.exit(f"unknown mode {mode}")


if __name__ == "__main__":
    main()
