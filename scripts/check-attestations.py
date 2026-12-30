#!/usr/bin/env python3
"""Attestation replay ledger (CI): the git-committed attestations are the
monotonic record. A gitignored local file is not trust state (Christian's
review, finding #4): every committed attestation is loaded, its instance/seq
pair checked for collisions, and seq uniqueness enforced per instance.
Exit 0 = ledger consistent; exit 1 = replay collision or malformed record.
"""
import glob
import json
import sys
from collections import defaultdict

def main():
    seen = defaultdict(list)
    for p in sorted(glob.glob("internal/ioc/testdata/*/attestation.json")):
        try:
            a = json.load(open(p))["attestation"]
        except (json.JSONDecodeError, KeyError) as e:
            print(f"MALFORMED attestation {p}: {e}")
            return 1
        seen[a["instance"]].append((a["bundleSeq"], p))
    if not seen:
        print("no attestations found under internal/ioc/testdata/")
        return 1
    bad = 0
    for inst, seqs in sorted(seen.items()):
        values = [s for s, _ in seqs]
        print(f"instance {inst}: seq {sorted(values)}")
        if len(values) != len(set(values)):
            print(f"REPLAY COLLISION: instance {inst} carries duplicate seq {values}")
            bad += 1
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
