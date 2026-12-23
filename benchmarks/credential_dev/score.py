"""Score systems on the credential development set (never on CredData).

    python -m benchmarks.credential_dev.score --dev benchmarks/data/credential_dev/dev.jsonl

Fully redacted rate (FR) over the planted values, and false-alarm rate (FA)
over two negative strata: keyed assignment lines (``password = x``) and lines
with a high-entropy run. 20,000 run lines are sampled (seed 0).
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from benchmarks.credential_dev.build import ASSIGN, RUN
from benchmarks.harness import CREDENTIAL_TYPES

from safestream_redactor import Redactor
from safestream_redactor.detectors.entropy import shannon_entropy

CONFIGS = {
    "default": {},
    "default-credentials": {"types": CREDENTIAL_TYPES},
    "code": {"profile": "code"},
    "code-credentials": {"profile": "code", "types": CREDENTIAL_TYPES},
}


def stratum(text: str) -> str | None:
    if ASSIGN.search(text):
        return "assign"
    if any(shannon_entropy(m.group()) >= 3.5 for m in RUN.finditer(text)):
        return "run"
    return None


def score(dev: Path) -> dict[str, dict[str, float]]:
    docs = [json.loads(line) for line in dev.open(encoding="utf-8")]
    pos = [d for d in docs if d["spans"]]
    neg = [d for d in docs if not d["spans"] and stratum(d["text"])]
    random.Random(0).shuffle(neg)
    assign = [d for d in neg if stratum(d["text"]) == "assign"]
    run = [d for d in neg if stratum(d["text"]) == "run"][:20000]
    out = {}
    for name, kw in CONFIGS.items():
        r = Redactor(load_plugins=False, **kw)
        fr = sum(
            all(
                any(x.start <= i < x.end for x in r.detect(d["text"]))
                for i in range(d["spans"][0][0], d["spans"][0][1])
            )
            for d in pos
        )
        out[name] = {
            "FR": round(fr / len(pos), 4),
            "FA_assign": round(sum(bool(r.detect(d["text"])) for d in assign) / len(assign), 4),
            "FA_run": round(sum(bool(r.detect(d["text"])) for d in run) / len(run), 4),
        }
    out["_n"] = {"positives": len(pos), "assign": len(assign), "run": len(run)}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dev", type=Path, required=True)
    print(json.dumps(score(ap.parse_args().dev), indent=1))


if __name__ == "__main__":
    main()
