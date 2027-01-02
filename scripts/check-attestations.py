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
Round-4 hardening (2027-01-01, finding 2): a ruling cannot disappear.
(4) every instance EVER COMMITTED must still be present as a bundle, or
carry a committed withdrawal record (internal/ioc/testdata/withdrawals/
<instance>.json) with seq >= the instance's historical max — deleting a
bundle folder no longer hides the ruling. The script enforces presence
and monotonicity; the withdrawal record's SIGNATURE is verified by
ioc-verify against the embedded trust root when minted (the same signing
path as bundles). Round 4, finding 4: the history walk counts MERGED
(reachable-from-HEAD) history only — a junk attestation parked on an
UNMERGED branch no longer locks an instance (his repro: seq 999 on a
branch refused the real seq 4 on main, fails closed but nuisance). A
record enters the ledger when its commit MERGES, which is the review
moment; malformed records still never count.
Exit 0 = ledger consistent; exit 1 = replay/collision/malformed/missing/deleted.
"""
import glob
import json
import os
import re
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
    if out.returncode != 0:
        print("HISTORY MISSING: git rev-parse failed — refusing to run blind (exit 2)")
        return False
    if out.stdout.strip() != "false":
        print("HISTORY MISSING: repository is a shallow clone (fetch-depth). "
              "The replay check refuses to run without full history — set "
              "fetch-depth: 0 on every checkout that runs this script.")
        return False
    return True


def instance_max_seq_ever(instance):
    """Highest bundleSeq EVER COMMITTED for this instance (see
    instances_ever_committed — the shared DAG walk)."""
    return instances_ever_committed().get(instance, 0)


def instances_ever_committed():
    """Instance -> highest bundleSeq EVER COMMITTED, across ALL paths and
    ALL of history (Christian round 3, finding 1): the HEAD~1 same-path
    comparison passed renamed folders, PR merge-commit sequencing, and
    direct multi-commit pushes. Instance-keyed max over the full DAG is
    rename-proof and ordering-proof. Round 4, finding 2 reuses the walk:
    the returned instance SET is the ledger's completeness denominator —
    an instance that ever existed must still exist (or be withdrawn)."""
    best = defaultdict(int)
    try:
        # Round 4, finding 4: HEAD-reachable history ONLY (drop --all).
        # Round-3's protections (renames, merge commits, direct multi-push)
        # are all in HEAD's ancestry; --all additionally counted unmerged
        # branches, where a junk record could lock an instance without
        # ever being reviewed. A record counts when its commit merges.
        paths_out = git_checked(["git", "log", "--pretty=format:", "--name-only"])
        # Round 6, finding 1: WITHDRAWAL RECORDS ARE LEDGERED TOO. The walk
        # previously read only attestation.json paths, so a withdrawal's seq
        # never entered an instance's historical max — Christian's proof:
        # commit a withdrawal at seq 5, delete it, restore the seq-4 bundle,
        # and the replay check passes. A withdrawal that ever existed must
        # raise the instance's floor permanently.
        paths = {ln for ln in paths_out.stdout.splitlines()
                 if ln.endswith("attestation.json") or
                 (ln.startswith("internal/ioc/testdata/withdrawals/") and ln.endswith(".json"))}
        for p in sorted(paths):
            hashes_out = git_checked(["git", "log", "--format=%H", "--", p])
            for h in hashes_out.stdout.split():
                # Round 6, finding 2: enumerate only commits where the file
                # EXISTS, then treat any git show error as exit 2 — the walk
                # never reports green on git it could not read (his wrapper
                # proof: a failing git show made the seq-3 replay exit 0).
                # cat-file -e is the existence probe; a deleted-at-commit
                # path legitimately lists in git log and is skipped HERE,
                # before the read, so a show failure cannot hide as one.
                exists = subprocess.run(
                    ["git", "cat-file", "-e", h + ":" + p],
                    capture_output=True, timeout=30,
                )
                if exists.returncode != 0:
                    continue  # genuinely absent from this commit
                blob = git_checked(["git", "show", h + ":" + p])
                try:
                    a = json.loads(blob.stdout)["attestation"]
                    best[a["instance"]] = max(best[a["instance"]], int(a["bundleSeq"]))
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    continue
    except (subprocess.TimeoutExpired, OSError):
        pass
    return dict(best)


def git_checked(args):
    """Round 5, Christian finding 2: every git call's return code is checked;
    any error or timeout is exit 2 (the blind-refusal convention — the walk
    must never report green on git it could not read). Christian's wrapper
    proof: a failing git log made the deleted-bundle and seq-3 replay both
    exit 0."""
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        print(f"GIT ERROR: timeout running {' '.join(args[:3])}… — the history walk refuses to run blind (exit 2)")
        sys.exit(2)
    if out.returncode != 0:
        print(f"GIT ERROR: rc={out.returncode} running {' '.join(args[:3])}… — the history walk refuses to run blind (exit 2)")
        sys.exit(2)
    return out

def verify_withdrawal_crypto(wp):
    """Round 5, finding 1: the withdrawal record is verified by the REAL
    verifier — ioc-verify against the embedded trust root (dual signatures
    over canonical bytes, schema, withdrawal semantics). The script never
    substitutes its own crypto judgment for the tool's."""
    try:
        out = subprocess.run(
            ["go", "run", "./cmd/aegisgate-scanner", "ioc-verify", wp],
            capture_output=True, text=True, timeout=180,
        )
        return out.returncode == 0 and "WITHDRAWAL VERIFIED" in out.stdout
    except (subprocess.TimeoutExpired, OSError):
        return False


def load_attestation(path):
    try:
        a = json.load(open(path))["attestation"]
        return a, None
    except (json.JSONDecodeError, KeyError, OSError) as e:
        return None, e

FIXTURE_DIRS = frozenset({
    "candidates",   # round-3 named input-fixture class: upstream pool material
    "withdrawals",  # round-2 withdrawal records (attested separately by ioc-verify)
})

# Round 5, Christian finding 4 (the smaller one): the candidates exemption
# is narrowed to the KNOWN pool shapes — the round-3 named input-fixture
# class, not whatever happens to land in the folder. Anything else under
# candidates/ is a bundle by the finding-3 rule.
CANDIDATE_POOL_PATTERN = re.compile(r"^indicators-[a-z0-9-]+-\d{4}-\d{2}-\d{2}\.csv$")


def is_candidate_pool_fixture(d):
    """True only when candidates/ holds exactly the known pool shapes: the
    committed round-3 candidate-indicator class (indicators-<source>-<date>.csv,
    e.g. indicators-loop-2026-12-11.csv from the audit-trail commit). The
    pattern is dated so a NEW pool drop under a different convention does
    not silently inherit the exemption (round 5, finding 4)."""
    try:
        entries = os.listdir(d)
    except OSError:
        return False
    if not entries:
        return True  # empty is upstream residue, nothing to attest
    # Round 6, smaller: the exemption applies to FILES only — a DIRECTORY
    # named like a pool file (his example: indicators-x-2027-01-05.csv/)
    # is not pool material and the folder must be treated as a bundle.
    for n in entries:
        full = os.path.join(d, n)
        if os.path.isdir(full) or not (CANDIDATE_POOL_PATTERN.match(n) or n in {".gitkeep"}):
            return False
    return True

def is_bundle_dir(d):
    """Round 4, finding 3 — fixtures are NAMED, everything else is a bundle.
    The old shape (adjudicated-* prefix or known category CSVs) let a new
    bundle in an unnamed folder — e.g. one carrying approved-hexcsp.csv —
    pass as an 'input fixture' with no attestation. The class boundary is
    now an allowlist: a dir under testdata/ is an input fixture ONLY if its
    name is in FIXTURE_DIRS; every other dir is a bundle and must carry an
    attestation.json."""
    name = os.path.basename(d.rstrip('/'))
    return name not in FIXTURE_DIRS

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
            if d.rstrip('/').endswith('/candidates') and not is_candidate_pool_fixture(d.rstrip('/')):
                print(f"CANDIDATES EXEMPTION EXCEEDED: {d} holds files outside the known pool shapes — treated as a bundle (round 5, finding 4)")
                # fall through to the bundle checks below
            else:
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
        ever = hist_max.setdefault(inst, instances_ever_committed().get(inst, 0))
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
    # Round 4, finding 2 — a ruling cannot disappear: every instance ever
    # committed must still be present, or carry a committed withdrawal
    # record newer than its historical max.
    ever = instances_ever_committed()
    for inst, max_ever in sorted(ever.items()):
        if inst in seen:
            continue
        wp = os.path.join("internal/ioc/testdata/withdrawals", inst + ".json")
        if os.path.exists(wp):
            # Round 5, finding 1: a withdrawal must be SIGNED — the
            # structural checks remain, and the record is verified
            # cryptographically by ioc-verify (the embedded trust root).
            # Christian's proof: a three-line unsigned file passed.
            a, err = load_attestation(wp)
            if a is None:
                print(f"MALFORMED withdrawal {wp}: {err}")
                bad += 1
                continue
            wseq = a.get("bundleSeq", 0)
            if a.get("instance") != inst or not a.get("withdrawal"):
                print(f"BAD withdrawal {wp}: instance/withdrawal marker mismatch")
                bad += 1
            elif int(wseq) <= int(max_ever):
                # strict: EQUAL is also a replay (round 5, finding 1)
                print(f"WITHDRAWAL REPLAY: {wp} seq {wseq} <= instance {inst}'s historical max {max_ever} — a withdrawal must be strictly newer than the last bundle state")
                bad += 1
            elif not verify_withdrawal_crypto(wp):
                print(f"WITHDRAWAL UNSIGNED/INVALID: {wp} failed ioc-verify (signatures/schema against the embedded trust root) — anyone who can delete the folder must NOT be able to write the withdrawal")
                bad += 1
            else:
                print(f"instance {inst}: WITHDRAWN at seq {wseq} (record committed AND signed)")
            continue
        print(f"DELETED BUNDLE: instance {inst} was committed at seq {max_ever} but no current bundle and no withdrawal record exists — a ruling cannot disappear (round 4, finding 2)")
        bad += 1
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
