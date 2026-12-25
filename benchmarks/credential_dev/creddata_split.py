"""Round 3: a repository-disjoint dev / test split of CredData (see CREDDATA_PROTOCOL.md).

A repository goes to dev when the first 8 hex digits of SHA-256("round3:" + repo) are
below 30% of the range, so about 30% of repositories are dev and the rest are test,
fixed before any result is looked at. ``python -m benchmarks.credential_dev.creddata_split``
prints the counts and writes the repository list to ``benchmarks/credential_dev/round3_split.json``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

DEV_SHARE = 0.30


def repo_of(doc_id: str) -> str:
    return doc_id.split("-")[1]  # cred-<RepoName>-<file stem>-<start>-<end>


def is_dev(repo: str) -> bool:
    h = int(hashlib.sha256(f"round3:{repo}".encode()).hexdigest()[:8], 16)
    return h < DEV_SHARE * 16**8


def main() -> None:
    from benchmarks import corpora

    c = corpora.load_creddata()
    split: dict[str, dict] = {
        s: {"repos": set(), "docs": 0, "gold": 0, "gold_free": 0} for s in ("dev", "test")
    }
    for d in c.docs:
        s = split["dev" if is_dev(repo_of(d.doc_id)) else "test"]
        s["repos"].add(repo_of(d.doc_id))
        s["docs"] += 1
        s["gold"] += len(d.spans)
        s["gold_free"] += not d.spans
    out = {k: v | {"repos": sorted(v["repos"])} for k, v in split.items()}
    out["revision"] = c.revision
    Path(__file__).with_name("round3_split.json").write_text(json.dumps(out, indent=1) + "\n")
    for k in ("dev", "test"):
        v = out[k]
        print(
            f"{k}: {len(v['repos'])} repos, {v['docs']} docs, "
            f"{v['gold']} gold values, {v['gold_free']} gold-free"
        )


if __name__ == "__main__":
    main()
