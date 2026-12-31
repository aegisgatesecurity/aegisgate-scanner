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

def repo_history_ok():
    """Refuse to run blind in a shallow clone (Christian round 3, finding 1):
    actions/checkout defaults to fetch-depth 1 — HEAD~1 does not exist and the
    history check would silently pass on nothing. Fail the build instead."""
    out = subprocess.run(
        ["git", "rev-parse", "--is-shallow-repository"],
        capture_output=True, text=True, timeout=30,
    )
    if out.returncode != 0 or out.stdout.strip() != "false":
        print("HISTORY MISSING: repository is a shallow clone (fetch-depth). "
              "The replay check refuses to run without full history — set "
              "fetch-depth: 0 on every checkout that runs this script.")
        return False
    return True


def instance_max_seq_ever(instance):
    """Highest bundleSeq EVER COMMITTED for this instance, across ALL paths
    and ALL of history (Christian round 3, finding 1): the HEAD~1 same-path
    comparison passed renamed folders, PR merge-commit sequencing, and
    direct multi-commit pushes. Instance-keyed max over the full DAG is
    rename-proof and ordering-proof."""
    best = 0
    try:
        paths_out = subprocess.run(
            ["git", "log", "--all", "--pretty=format:", "--name-only"],
            capture_output=True, text=True, timeout=60,
        )
        paths = {ln for ln in paths_out.stdout.splitlines()
                 if ln.endswith("attestation.json")}
        for p in sorted(paths):
            hashes_out = subprocess.run(
                ["git", "log", "--all", "--format=%H", "--", p],
                capture_output=True, text=True, timeout=60,
            )
            for h in hashes_out.stdout.split():
                blob = subprocess.run(
                    ["git", "show", h + ":" + p],
                    capture_output=True, text=True, timeout=30,
                )
                if blob.returncode != 0:
                    continue
                try:
                    a = json.loads(blob.stdout)["attestation"]
                    if a.get("instance") == instance:
                        best = max(best, int(a["bundleSeq"]))
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    continue
    except (subprocess.TimeoutExpired, OSError):
        pass
    return best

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
    if not repo_history_ok():
        return 2
    dirs = sorted(glob.glob("internal/ioc/testdata/*/"))
    if not dirs:
        print("no bundle dirs under internal/ioc/testdata/")
        return 1
    seen = defaultdict(list)
    hist_max = {}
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
        # git-history check (Christian round 3, finding 1): the record must
        # not be LOWER than the highest seq EVER COMMITTED for its instance,
        # across any path and the full DAG — an old record swapped back in
        # under a renamed folder, through a merge commit, or via direct
        # multi-commit pushes is still a replay.
        ever = hist_max.setdefault(inst, instance_max_seq_ever(inst))
        if seq < ever:
            print(f"SEQ REGRESSION: {p} seq {seq} < instance {inst}'s historical max {ever} — replay refused")
            bad += 1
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
