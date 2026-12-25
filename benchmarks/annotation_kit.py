"""Tools for the objective 5 annotation study (informal and non-English text).

The protocol is in ``annotation/PROTOCOL.md``. Records are JSON lines:
``{"id", "source", "lang", "text", "spans": [{"start", "end", "type"}]}``, the format
``benchmarks.evaluate --jsonl`` already scores.

    python -m benchmarks.annotation_kit from-labelstudio export.json -o ann_a.jsonl
        Label Studio JSON export (config ``annotation/label_studio.xml``) to records.

    python -m benchmarks.annotation_kit split pool.jsonl -o annotation/split.json
        Source-disjoint 50/50 dev / frozen-test manifest with SHA-256 of each text.

    python -m benchmarks.annotation_kit agree ann_a.jsonl ann_b.jsonl -o agreement.json
        Cohen's kappa between two annotators over whitespace tokens (label = entity
        type or O), with a 95% interval from 2,000 document resamples; exact-span F1;
        and every disagreeing span, for adjudication. Target: kappa >= 0.80.

After adjudication, score a system on the frozen test half with
``python -m benchmarks.evaluate --jsonl gold_test.jsonl --bootstrap 2000``
(bootstrap 95% intervals).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

Rec = dict[str, Any]

TOKEN = re.compile(r"\S+")
RESAMPLES = 2000


def load(path: Path) -> dict[str, Rec]:
    recs = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    return {r["id"]: r for r in recs}


def token_labels(text: str, spans: list[Rec]) -> list[str]:
    """One label per whitespace token: the type of the span covering most of it, else O."""
    out = []
    for m in TOKEN.finditer(text):
        best, cover = "O", 0
        for s in spans:
            c = min(m.end(), s["end"]) - max(m.start(), s["start"])
            if c > cover:
                best, cover = s["type"], c
        out.append(best if cover * 2 >= m.end() - m.start() else "O")
    return out


def kappa(pairs: list[tuple[str, str]]) -> float:
    """Cohen's kappa over paired labels; 1.0 when both raters use one label throughout."""
    n = len(pairs)
    if not n:
        return float("nan")
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in ca) / (n * n)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def agree(a: dict[str, Rec], b: dict[str, Rec], seed: int = 0) -> Rec:
    ids = sorted(set(a) & set(b))
    if missing := sorted(set(a) ^ set(b)):
        raise SystemExit(f"records labelled by only one annotator: {missing[:10]}")
    per_doc = []
    for i in ids:
        if a[i]["text"] != b[i]["text"]:
            raise SystemExit(f"record {i}: the two files hold different text")
        la, lb = (
            token_labels(a[i]["text"], a[i]["spans"]),
            token_labels(b[i]["text"], b[i]["spans"]),
        )
        per_doc.append(list(zip(la, lb, strict=True)))
    point = kappa([p for d in per_doc for p in d])
    rng = random.Random(seed)
    stats = sorted(
        kappa([p for _ in ids for p in per_doc[rng.randrange(len(ids))]]) for _ in range(RESAMPLES)
    )
    sa = {(i, s["start"], s["end"], s["type"]) for i in ids for s in a[i]["spans"]}
    sb = {(i, s["start"], s["end"], s["type"]) for i in ids for s in b[i]["spans"]}
    both = len(sa & sb)
    f1 = 2 * both / (len(sa) + len(sb)) if sa or sb else 1.0
    diffs = [
        {"id": i, "start": s, "end": e, "type": t, "only": who, "text": a[i]["text"][s:e]}
        for who, only in (("a", sa - sb), ("b", sb - sa))
        for i, s, e, t in sorted(only)
    ]
    langs = Counter(a[i].get("lang", "?") for i in ids)
    return {
        "documents": len(ids),
        "tokens": sum(map(len, per_doc)),
        "languages": dict(langs),
        "kappa": round(point, 4),
        "kappa_95ci": [
            round(stats[int(0.025 * RESAMPLES)], 4),
            round(stats[int(0.975 * RESAMPLES) - 1], 4),
        ],
        "kappa_target_met": point >= 0.80,
        "exact_span_f1": round(f1, 4),
        "spans": {"a": len(sa), "b": len(sb), "identical": both},
        "disagreements": diffs,
    }


def from_labelstudio(export: list[Rec]) -> list[Rec]:
    out = []
    for task in export:
        d = task["data"]
        anns = [a for a in task.get("annotations", []) if not a.get("was_cancelled")]
        if len(anns) != 1:
            raise SystemExit(f"task {task.get('id')}: expected one annotation, found {len(anns)}")
        spans = [
            {
                "start": r["value"]["start"],
                "end": r["value"]["end"],
                "type": r["value"]["labels"][0],
            }
            for r in anns[0]["result"]
            if r.get("type") == "labels"
        ]
        out.append({k: d[k] for k in ("id", "source", "lang", "text")} | {"spans": spans})
    return out


def split(records: list[Rec], seed: int = 0) -> Rec:
    """Assign whole sources to dev or test, alternating in a seeded order by size."""
    by_src: dict[str, list[Rec]] = {}
    for r in records:
        by_src.setdefault(r["source"], []).append(r)
    srcs = sorted(by_src)
    random.Random(seed).shuffle(srcs)
    srcs.sort(key=lambda s: -len(by_src[s]))
    halves: dict[str, list[str]] = {"dev": [], "test": []}
    for s in srcs:  # greedy: next source goes to the smaller half
        side = min(halves, key=lambda h: sum(len(by_src[x]) for x in halves[h]))
        halves[side].append(s)
    return {
        side: {
            "sources": sorted(ss),
            "records": {
                r["id"]: hashlib.sha256(r["text"].encode()).hexdigest()
                for s in ss
                for r in by_src[s]
            },
        }
        for side, ss in halves.items()
    } | {"seed": seed}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("from-labelstudio")
    p.add_argument("export", type=Path)
    p.add_argument("-o", type=Path, required=True)
    p = sub.add_parser("split")
    p.add_argument("pool", type=Path)
    p.add_argument("-o", type=Path, required=True)
    p.add_argument("--seed", type=int, default=0)
    p = sub.add_parser("agree")
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    p.add_argument("-o", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "from-labelstudio":
        recs = from_labelstudio(json.loads(a.export.read_text(encoding="utf-8")))
        a.o.write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8"
        )
    elif a.cmd == "split":
        a.o.write_text(json.dumps(split(list(load(a.pool).values()), a.seed), indent=1) + "\n")
    else:
        res = agree(load(a.a), load(a.b))
        a.o.write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"kappa {res['kappa']} (95% CI {res['kappa_95ci'][0]}-{res['kappa_95ci'][1]}), "
            f"exact-span F1 {res['exact_span_f1']}, {len(res['disagreements'])} spans to adjudicate"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
