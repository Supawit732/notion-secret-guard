"""Run the seeded benchmark: detection rate on fake secrets, false positives on normal text.

    python benchmarks/run.py            # table + summary
    python benchmarks/run.py --json     # machine-readable result

A secret counts as caught only if its value no longer appears anywhere in the
cleaned text. A normal sentence counts as a false positive if anything in it changed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmarks.dataset import PER_KIND, SEED, build  # noqa: E402
from notion_secret_guard import redact  # noqa: E402


def evaluate(seed: int = SEED, per_kind: int = PER_KIND) -> dict:
    secrets, normal = build(seed, per_kind)
    per_kind_hits = defaultdict(lambda: [0, 0])
    missed = []
    for kind, text, value in secrets:
        clean = redact(text).text
        ok = value not in clean
        per_kind_hits[kind][0] += ok
        per_kind_hits[kind][1] += 1
        if not ok:
            missed.append(kind)
    false_positives = [t for t in normal if redact(t).text != t]
    caught = sum(h for h, _ in per_kind_hits.values())
    return {
        "seed": seed,
        "secrets": len(secrets),
        "kinds": len(per_kind_hits),
        "caught": caught,
        "detection_rate": caught / len(secrets),
        "normal_texts": len(normal),
        "false_positives": len(false_positives),
        "false_positive_rate": len(false_positives) / len(normal),
        "per_kind": {k: {"caught": h, "total": n} for k, (h, n) in per_kind_hits.items()},
        "missed_kinds": sorted(set(missed)),
        "false_positive_samples": false_positives[:10],
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--per-kind", type=int, default=PER_KIND)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    r = evaluate(args.seed, args.per_kind)
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print(f"{'kind':32} caught")
    for kind, v in r["per_kind"].items():
        mark = "" if v["caught"] == v["total"] else "  <- missed"
        print(f"{kind:32} {v['caught']}/{v['total']}{mark}")
    print()
    print(f"Detection: {r['caught']}/{r['secrets']} seeded secrets across {r['kinds']} kinds "
          f"({r['detection_rate']:.1%})")
    print(f"False positives: {r['false_positives']}/{r['normal_texts']} normal Thai/English texts "
          f"({r['false_positive_rate']:.1%})")
    for t in r["false_positive_samples"]:
        print(f"  false positive: {t[:80]!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
