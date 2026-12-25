"""Score one system on a round-3 CredData slice (see CREDDATA_PROTOCOL.md).

    python -m benchmarks.credential_dev.round3_score SYSTEM [dev|test]

SYSTEM is ``code`` (code profile, credential types), ``default`` (all types) or
``gitleaks`` (binary at $GITLEAKS, default ``gitleaks``). To score an older freeze,
put that checkout's ``src`` first on PYTHONPATH. The test slice is scored once.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from benchmarks import corpora
from benchmarks.credential_dev.creddata_split import is_dev, repo_of
from benchmarks.harness import CREDENTIAL_TYPES

system = sys.argv[1]
want_dev = (sys.argv[2:] or ["test"])[0] == "dev"
c = corpora.load_creddata()
docs = [d for d in c.docs if is_dev(repo_of(d.doc_id)) == want_dev]
T = set(CREDENTIAL_TYPES)
if system == "gitleaks":
    tmp = Path(tempfile.mkdtemp())
    for i, d in enumerate(docs):
        (tmp / f"{i}.txt").write_text(d.text, encoding="utf-8")
    rep = tmp / "r.json"
    subprocess.run(
        [
            os.environ.get("GITLEAKS", "gitleaks"),
            "dir",
            str(tmp),
            "--report-format",
            "json",
            "--report-path",
            str(rep),
            "--no-banner",
            "--log-level",
            "error",
            "--exit-code",
            "0",
        ],
        check=True,
    )
    preds = [[] for _ in docs]
    for f in json.loads(rep.read_text() or "[]"):
        name = Path(f["File"]).name
        if not name.endswith(".txt") or name == "r.json":
            continue
        i = int(name[:-4])
        s = f.get("Secret", "")
        p = docs[i].text.find(s) if s else -1
        if p >= 0:
            preds[i].append((p, p + len(s)))
else:
    from safestream_redactor import Redactor

    if system == "default":
        r = Redactor()

        def keep(t):
            return True
    else:  # code-credentials (round 2 or 3, chosen by PYTHONPATH)
        r = Redactor(profile="code")

        def keep(t):
            return t in T

    preds = [
        [(x.start, x.end) for x in r.detect(d.text) if keep(x.entity_type.value)] for d in docs
    ]
fr = tot = fa = free = 0
for d, p in zip(docs, preds, strict=False):
    if not d.spans:
        free += 1
        fa += bool(p)
        continue
    cov = set()
    for a, b in p:
        cov.update(range(a, b))
    for g in d.spans:
        tot += 1
        fr += all(i in cov for i in range(g.start, g.end))
import safestream_redactor as _m  # noqa: E402

out = {
    "module": _m.__file__ if system != "gitleaks" else None,
    "system": os.environ.get("LABEL", system),
    "docs": len(docs),
    "FR": round(fr / tot, 4),
    "FR_n": [fr, tot],
    "FA": round(fa / free, 4),
    "FA_n": [fa, free],
}
print(json.dumps(out))
