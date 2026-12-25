# SafeStream-Redactor vs Microsoft Presidio, re-measured (2026-12-25)

Replaces the "not reproduced" figures in [`PRESIDIO_COMPARISON.md`](PRESIDIO_COMPARISON.md).
Same harness as every other result here (`benchmarks/harness.py`): one process and one
thread per system, isolated virtualenvs, one scorer, 95% bootstrap CIs over documents.

* **Corpus:** `presidio_research` (Microsoft's own synthetic dataset, pinned revision
  `0cb3650`, SHA-256 checked against the committed split), **held-out test half, 750
  documents**. The home ground of Presidio's label set; SafeStream was never tuned on it.
* **Systems:** SafeStream-Redactor 1.0.0 (pure Python backend, commit `f021067` plus this
  branch), `presidio-analyzer` latest on PyPI at run time, spaCy `en_core_web_sm` 3.8.0 for
  both NER rows.
* **Machine:** 4 vCPU shared Xeon container, one run per cell (throughput has no repeats).
* **Reproduce:** `python -m benchmarks.harness --corpus presidio_research --split test
  --systems safestream-python safestream-python-prose-spacy presidio-regex presidio-sm
  --bootstrap 1000 --venv-root <dir with safestream/ and presidio/ venvs>`.
  Raw output: `research/results/raw/presidio_head_to_head_2026-12-25_*.json`.

## Results

| Tier | System | Char P | Char R | Char F1 | Entity F1 (partial) | MB/s | Tool RSS |
|---|---|---|---|---|---|---|---|
| Pattern, no ML | **safestream-python** | 0.993 | 0.211 | **0.349** [0.317, 0.384] | 0.293 | **0.59** | **3-4 MB** |
| Pattern, no ML | presidio-regex | 0.999 | 0.161 | 0.277 [0.239, 0.318] | 0.221 | 0.13 | 90 MB |
| Same spaCy model | **safestream prose + NER** | 0.906 [0.887, 0.925] | 0.657 | **0.762** [0.740, 0.784] | 0.700 | 0.0174 | 139 MB |
| Same spaCy model | presidio-sm | 0.856 [0.835, 0.878] | 0.644 | 0.735 [0.713, 0.756] | 0.624 | 0.0132 | 141 MB |

## What this does and does not show

* **Pattern tier:** SafeStream finds more (char recall 0.211 vs 0.161) at equal precision,
  runs about **4.5x** faster and in a fraction of the memory. The F1 intervals overlap slightly,
  so call the accuracy edge "ahead, not conclusively".
* **NER tier, same model:** SafeStream is more precise (0.906 vs 0.856, intervals do not
  overlap) and its F1 and entity F1 point estimates are higher, but the F1 intervals
  overlap: **comparable, not a proven win**. It is 1.3x faster. Per type, it gains
  DATE_TIME (recall 0.88 vs 1.00 with precision 0.95 vs 0.16), URL, NRP and PERSON precision;
  PERSON and LOCATION recall are equal within noise.
* **The default install is the weak spot.** With no NER, SafeStream's recall on this
  corpus is 0.211, because names, locations and organisations (about 70% of the gold
  spans) need a model. Presidio's default also carries a model. Anyone comparing
  "pip install" defaults should read the pattern rows, and anyone comparing full pipelines
  the NER rows.
* AGE and TITLE are found by neither tool; ORGANIZATION precision is about 0.2 for both.
* Not run here: Presidio `lg` and transformer models, SafeStream's ONNX NER tier (the model
  is not in this checkout), and the other corpora (the earlier gap report covers them).
