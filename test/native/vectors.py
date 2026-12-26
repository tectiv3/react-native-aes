"""Runs test/vectors/vectors.json against the native crypto code outside React Native.

  encode: vectors -> line protocol on stdout (one check per line, tab-separated, base64 string args)
  verify: reads harness output on stdin and compares with the expectations
"""

import base64
import json
import re
import sys
from pathlib import Path

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "vectors/vectors.json").read_text())["checks"]
e64 = lambda s: base64.b64encode(s.encode("utf-8")).decode()


def encode():
    for i, c in enumerate(VECTORS):
        args = [("s:" + e64(a)) if isinstance(a, str) else f"n:{a!r}" for a in c["args"]]
        print("\t".join([str(i), c["call"], *args]))


def verify(label):
    results = {}
    for line in sys.stdin.read().splitlines():
        idx, status, payload = (line.split("\t") + [""])[:3]
        results[int(idx)] = (status, base64.b64decode(payload).decode("utf-8") if status == "OK" else payload)
    failed = 0
    for i, c in enumerate(VECTORS):
        status, value = results.get(i, ("MISSING", ""))
        exp = c["expect"]
        if "reject" in exp:
            good = status == "ERR"
        elif status != "OK":
            good = False
        elif "resolve" in exp:
            good = value == exp["resolve"]
        else:
            good = re.fullmatch(exp["match"], value) is not None
        if not good:
            failed += 1
            print(f"FAIL [{c['group']}] {c['name']}: got {status} {value[:80]!r} want {json.dumps(exp)[:80]}")
    print(f"{label}: {len(VECTORS) - failed}/{len(VECTORS)} pass")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    encode() if sys.argv[1] == "encode" else verify(sys.argv[2])
