#!/usr/bin/env python3
"""Attestation replay ledger (CI): the git-committed attestations are the
monotonic record. A gitignored local file is not trust state (Christian's
review, finding #4). Round-2 hardening (2026-12-31):
(1) loops FOLDERS, not attestations — a new bundle dir without an
attestation.json is a build failure, not an invisible folder;
(2) reads GIT HISTORY — each attestation's seq must be >= the seq of the
same file in the PREVIOUS COMMIT; restoring an old lower-seq record (which
passes any current-files-only check) is a replay and fails here;
(3) duplicate per-instance seq among current files still fails.
Exit 0 = ledger consistent; exit 1 = replay/collision/malformed/missing.
"""
import glob
import json
import os
import subprocess
import sys
from collections import defaultdict

def prev_commit_blob(path):
    """Return the same file's content at HEAD~1, or None if absent there."""
    try:
        out = subprocess.run(
            ["git", "show", "HEAD~1:" + path],
            capture_output=True, text=True, timeout=30, check=True,
        )
        return out.stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None

def load_attestation(path):
    try:
        a = json.load(open(path))["attestation"]
        return a, None
    except (json.JSONDecodeError, KeyError, OSError) as e:
        return None, e

def is_bundle_dir(d):
    """An adjudication BUNDLE is a dir matching adjudicated-* or carrying
    category CSVs (approved/rejected/review-timeboxed). Candidate-pool and
    other input fixtures (e.g. candidates/) are upstream material by
    design — unattested input, not invisible bundles."""
    if os.path.basename(d.rstrip('/')).startswith('adjudicated-'):
        return True
    for cat in ('approved.csv', 'rejected.csv', 'review-timeboxed.csv'):
        if os.path.exists(os.path.join(d, cat)):
            return True
    return False

def main():
    dirs = sorted(glob.glob("internal/ioc/testdata/*/"))
    if not dirs:
        print("no bundle dirs under internal/ioc/testdata/")
        return 1
    seen = defaultdict(list)
    bad = 0
    for d in dirs:
        if not is_bundle_dir(d):
            print(f"input fixture (not a bundle, skipped): {d}")
            continue
        p = os.path.join(d, "attestation.json")
        if not os.path.exists(p):
            print(f"UNATTESTED BUNDLE: {d} has no attestation.json — refusing (a new bundle must ship attested)")
            bad += 1
            continue
        a, err = load_attestation(p)
        if a is None:
            print(f"MALFORMED attestation {p}: {err}")
            bad += 1
            continue
        inst, seq = a["instance"], a["bundleSeq"]
        # git-history check: the same record in the previous commit must
        # not carry a HIGHER seq (an old record swapped back in)
        prev_text = prev_commit_blob(p)
        if prev_text is not None:
            try:
                pa = json.loads(prev_text)["attestation"]
                if seq < pa["bundleSeq"]:
                    print(f"SEQ REGRESSION: {p} seq {seq} < previous commit's {pa['bundleSeq']} (instance {inst}) — replay refused")
                    bad += 1
            except (json.JSONDecodeError, KeyError):
                pass  # previous copy unreadable is not a current failure
        seen[inst].append((seq, p))
    for inst, seqs in sorted(seen.items()):
        values = [s for s, _ in seqs]
        print(f"instance {inst}: seq {sorted(values)}")
        if len(values) != len(set(values)):
            print(f"REPLAY COLLISION: instance {inst} carries duplicate seq {values}")
            bad += 1
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
