# CredData evaluation protocol

Fixed and committed before any system was run on CredData. Nothing below is
changed after scoring.

## Data

[CredData](https://github.com/Samsung/CredData) (Samsung, MIT licence for the
metadata; each file under its own project's licence): lines of real files from
open-source repositories, labelled by people as holding a credential (`T`), not
holding one (`F`) or holding a test value, example or placeholder (`X`). Its
builder (`download_data.py`) fetches the pinned commits and replaces every real
credential value with a random value of the same shape, so no live secret is
read or stored.

Loader `benchmarks/corpora.load_creddata`: one document per labelled line range
(`LineStart`..`LineEnd`) of a file. A range with at least one `T` row carries
each `T` row's value span as gold; a range whose rows are all `F` or `X` is
gold-free, so any detection on it is a false alarm. The corpus is test-only
(`benchmarks/corpora/splits/creddata.json`, source SHA-256 frozen): no rule,
threshold or configuration is developed or chosen on it.

## Systems

- SafeStream pattern tiers at the evaluated commit of the paper (`3d2c6ac`);
- SafeStream default profile at the current code (`9c10975`, default profile
  unchanged by the prose work);
- gitleaks 8.28.0 and TruffleHog 3.90.8 with default rules and default
  false-positive filtering, TruffleHog without verification.

## Metrics

As in the paper: fully redacted rate over gold values (FR), character precision,
recall and F1, and the false-alarm document rate on gold-free ranges (FA).
Category breakdown of FR is descriptive.

## Statistics

95% percentile bootstrap, 2,000 resamples, seed 0, one shared resample matrix,
under document resampling and two-stage resampling by repository
(`benchmarks/cluster_bootstrap.py`). A difference is robust when significant
under both.

## Planned comparisons

SafeStream pattern (evaluated commit) minus gitleaks and minus TruffleHog, on FR,
character F1 and FA. Everything else is descriptive.

## Known biases, stated in advance

- Only candidate lines are labelled: CredData's authors labelled what their tools
  proposed, so recall is relative to that candidate set, and tools that took part
  in proposing candidates may be favoured.
- Values are obfuscated with shape-preserving random strings; detectors that
  check a checksum or a vendor-specific structure beyond the shape may miss them.
- Each document is the labelled line range only; detectors that use the file
  name or wider context see less than they would in a repository scan.

Results are reported whatever their direction.

## Correction (after scoring, disclosed)

The first loader treated 1,091 line ranges as gold-free although their only rows
were credential (`T`) rows without a value position. The protocol above counts a
range as gold-free only when all its rows are `F` or `X`, so these ranges are
neither gold nor gold-free; the loader now leaves them out (they are listed in the
corpus's `skipped` notes) and the manifest was re-frozen. Gold is unchanged
(14,626 values in 14,189 ranges); the gold-free set shrinks from 50,608 to 49,517
ranges. Every system flagged almost all of the dropped ranges (they hold
credentials), so the correction lowers every system's false-alarm rate. Results
are recomputed from the same per-document predictions, filtered to the corrected
document set; no detector was re-run or changed.

Also reported, descriptively: false alarms split by CredData's label (`F`, not a
credential; `X`, a test value, example or placeholder), and SafeStream's fully
redacted rate across confidence thresholds compared at matched false-alarm rates.

## Phase II, objective 4: code profile (fixed before scoring)

Goal from the Phase II proposal: false-alarm rate (FA) at or below 0.09 with a
fully redacted rate (FR) of at least 0.52.

- **What changed:** a `code` detection profile (`detectors/code_values.py`) that
  drops generic secrets which are code constructs: references, type
  annotations, templates, calls, translated labels, word-built names, digests,
  URL and path parts. Vendor-format credentials are never dropped.
- **Where it was chosen:** only on `benchmarks/credential_dev`. That set holds
  lines from 12 pinned open-source repositories that are not in CredData
  (`repos.json`), with synthetic values planted in keyed lines. Its scores at the
  freeze are in `research/results/raw/2026-12-19_credential_dev.json`. No CredData
  line, prediction or error was looked at while the profile was designed. The
  only CredData run before the freeze reproduced the published baseline.
- **Primary system:** `safestream-python-code-credentials`, which is the code
  profile scanning credential entity types only, as gitleaks and TruffleHog do.
- **Also reported, descriptively:** `safestream-python-code` (all types) and
  `safestream-python` (current default).
- **Metrics:** the same FR and FA as above, on the corrected document set.
  These are scored once, at the commit that adds this section, and are
  reported whatever the result.

### Result (scored once, commit 4592097)

| System | FR | FA |
|---|---|---|
| `safestream-python-code-credentials` (primary) | 0.518 | 0.160 |
| `safestream-python-code` | 0.519 | 0.204 |
| `safestream-python` (current default) | 0.724 | 0.361 |
| pattern tiers at `3d2c6ac` (reference) | 0.548 | 0.178 |
| gitleaks 8.28.0 (reference) | 0.398 | 0.023 |

**The objective was not met.** Compared with the current default, the profile
cuts false alarms by 56% (0.361 to 0.160), but FA stays above 0.09 and FR falls
just under 0.52. Against the published pattern-tier result it is about the same
trade-off, not a better one. The development set predicted a recall loss of 0.003
(0.834 to 0.830), while the real loss on CredData was 0.21. So the planted
positives do not represent CredData's credentials, and the dev set's positives are
the next thing to fix. Anything changed after this result must be chosen on
development data again and frozen again before CredData is rescored.
Files: `research/results/raw/2026-12-19_creddata_code_profile*.json` and
`2026-12-19_checkpoints_creddata/`.

## Phase II, objective 4, round 2 (fixed before scoring)

This is the second look at CredData. It is disclosed as adaptive: the only
thing taken from round 1's result was that the dev set's planted values were
unrealistic. No CredData line, prediction or error was examined.

- **Dev set, round 2:** half the planted values are now handmade shapes made of
  words, digits and a special. Every planted value is then obfuscated the way
  CredData's public builder (`obfuscate_creds.py`) obfuscates real values: each
  letter or digit becomes a random one of the same class, and other characters
  are kept. On this set the round-1 filter lost 0.08 recall, against the 0.003
  round 1 predicted, which is closer to the 0.21 seen on CredData.
- **Filter change:** "is this a word?" is now decided by a letter-pair model
  (`detectors/_bigrams.py`, generated from the dev repositories by
  `benchmarks/credential_dev/bigrams.py`) instead of a vowel test. A reference
  (`p.token`, `form.Password`) now needs its parts to be words or short handles.
- **Dev scores at this freeze**
  (`research/results/raw/2026-12-23_credential_dev_round2.json`):
  - default-credentials: FR 0.645, false alarms 0.373 on keyed lines and 0.072
    on entropy lines;
  - code-credentials: FR 0.644, false alarms 0.152 and 0.020.
- **Systems, metrics and target:** the same as round 1. The primary system is
  still `safestream-python-code-credentials`.

### Result, round 2 (scored once, commit 2b3cf2d)

| System | FR | FA |
|---|---|---|
| `safestream-python-code-credentials` (primary) | 0.547 | 0.199 |
| `safestream-python-code` | 0.547 | 0.228 |
| round 1 primary (`4592097`) | 0.518 | 0.160 |
| current default | 0.724 | 0.361 |
| pattern tiers at `3d2c6ac` (reference) | 0.548 | 0.178 |

**The objective is still not met.** FR now clears 0.52, but FA is 0.199, more
than twice the 0.09 target. That is 45% below the current default and slightly
worse than the published pattern-tier trade-off. The round-2 dev set predicted a
recall cost of 0.001, but the cost on CredData was 0.18, so the dev set still does
not hold CredData's credential shapes. Closing that gap would need a labelled
development sample of real credentials, such as a repository-disjoint slice of
CredData itself, declared as dev under a new protocol. Further rounds against
this frozen test set would overfit it, so none are planned.

## Round 3 options without SecretBench (2026-12-25, superseded below)

CredData has been scored twice (rounds 1 and 2). No third round was run, because
no labelled development set of real credentials is available that is both
freely obtainable and disjoint from CredData:

- **SecretBench** (Basak et al., MSR 2023; 97,479 labelled candidates, 15,084 true
  secrets) fits, but access needs an email to the authors and a signed data
  protection agreement, so the team has to request it. Its repositories would also
  have to be checked against CredData's and overlapping ones removed before use.
- **A repository-disjoint slice of CredData** declared as dev would work under a
  new protocol, but the remaining test slice would then be smaller than the one
  the Phase I and round 1–2 numbers come from, so results would not be comparable.
- **The synthetic dev set** used in rounds 1 and 2 has twice failed to predict the
  recall cost on CredData (0.004 and 0.001 predicted; 0.21 and 0.18 observed), so a
  third round tuned on it would not be evidence of anything.

The objective therefore stays **not met** at FA 0.199 and FR 0.547. If SecretBench
access is granted, round 3 is: deduplicate it against CredData by repository, tune
on it only, freeze, score CredData once, and report that the test set has then been
used three times.

## Round 3 protocol (fixed 2026-12-25, before any round-3 result was looked at)

SecretBench access was requested and not answered, so round 3 uses the second
option above: a **repository-disjoint dev slice of CredData**, labelled by
CredData's own human annotators.

- **Split.** `benchmarks/credential_dev/creddata_split.py`: a repository is dev when
  SHA-256(`round3:` + repository id) falls in the lowest 30% of the range. Result
  (`round3_split.json`): dev 99 repositories, 23,723 documents (6,976 gold values,
  16,800 gold-free); test 238 repositories, 39,983 documents (7,650 gold values,
  32,717 gold-free). The split was computed from repository ids only.
- **Tuning.** Only on the dev slice, as many iterations as needed. Dev scores are
  reported but are not the result.
- **Freeze.** The configuration is committed before the test slice is scored, and the
  test slice is scored **once**.
- **Primary system.** `safestream-python-code-credentials` at the freeze. Target on the
  test slice: FA ≤ 0.09 with FR ≥ 0.52.
- **Comparisons.** Every reference system is rescored on the **same test slice**
  (current default, round 2 freeze `2b3cf2d`, gitleaks), since the full-corpus
  numbers are not comparable with a slice.
- **Disclosure.** This is the **third** time CredData documents are scored (rounds 1
  and 2 scored the whole corpus, which includes this test slice). Those scores were
  looked at before this round; that exposure is a limitation of the result, not
  removed by the split.

### Round 3 tuning on the dev slice (before freeze)

New rules in `CodeValueFilter` are **structural**: they do not ask whether a value
reads as a word, because CredData's obfuscation turns real values into random
letters and a word test would partly score that artifact. They drop: printf verbs
(`%[3]s`), empty values, boolean literals, values with whitespace, comparisons
(`==X`), message sends and calls (`[self`, `clone(`), scope operators (`Token::X`),
nullable types (`String!`), a value equal to its own key name, numeric and version
literals (`0x40000`, `^2.2.1`), `###X###` / `%%X%%` markers, a short list of
well-known test values (`123456`, `asdf`, `some_api_key`), public-key material, and
values under a private-key label too short to be key material (< 32 characters).

| Dev slice (code profile, credential types) | FR | FR excl. repo `2ba83c6a` | FA |
|---|---|---|---|
| round 2 freeze `2b3cf2d` | 0.463 | 0.540 | 0.198 |
| round 3 (this freeze) | 0.460 | 0.534 | 0.068 |

One dev repository (`2ba83c6a`, crypto test vectors) holds 3,353 of the 6,976 dev
gold values and 30% of the gold-free documents, so dev numbers are also shown
without it: excluding it, dev FA moves from 0.179 to 0.083. Dev numbers are not
the result.

### Round 3 result on the test slice (scored once, 2026-12-25)

Test slice: 238 repositories, 39,983 documents, 7,650 gold values, 32,717 gold-free
documents. Raw: `research/results/raw/2026-12-25-creddata-round3-test.jsonl`.

| System (same test slice) | FR | FA |
|---|---|---|
| **round 3 freeze `801f477`** (code profile, credential types) | **0.615** | **0.125** |
| round 2 freeze `2b3cf2d` (code profile, credential types) | 0.622 | 0.199 |
| current default (all types) | 0.642 | 0.382 |
| gitleaks 8.30.1 | 0.192 | 0.005 |

**The objective is still not met.** FA fell 37% against round 2 on the same slice
(0.199 → 0.125) for 0.007 of FR, and FR stays above 0.52, but FA is still above the
0.09 target. The dev slice predicted FA 0.068 (0.083 without its dominant
repository), so the gap between dev and test is smaller than in rounds 1 and 2 but
still real.

Caveats: this is the third time CredData documents were scored; the dev slice was
labelled by CredData's annotators, not by this project; the test slice's FR and FA
are not comparable with the full-corpus numbers of earlier rounds; and gitleaks is
a newer version than the Phase I reference (0.023 FA on the full corpus).

Reproduce: `python -m benchmarks.credential_dev.round3_score code test` (and
`default`, `gitleaks`; for round 2, put a `2b3cf2d` checkout's `src` first on
PYTHONPATH).

## Round 4 protocol (fixed 2026-12-31, before any round-4 result was looked at)

Asked to try again for FA ≤ 0.09. Same split, same rules as round 3: tune only on
the dev slice, commit a freeze, then score the test slice once.

- **What was already seen of the test slice:** only the round-3 aggregate numbers
  (FR 0.615, FA 0.125 and the reference rows). No test-slice errors or documents were
  inspected, and none will be.
- **Disclosure:** this is the **second** scoring of the test slice and the **fourth**
  scoring of CredData documents overall. A miss is reported as a miss.
- **Rules:** structural only, as in round 3 (no word-likeness tests that would score
  CredData's obfuscation), and no rule keyed to a single dev repository.

## Round 4 results (freeze 6fa4641, test slice scored once on 2026-12-31)

Rules added on the dev slice only: language keywords as values (`new`, `await`, ...),
bracketed or `{`-opened values, schema ids (`name#1a2b3c4d`), comment lines ending in
`pass:`, data-URI / source-map / JSON media-type prefixes, SSH and DH/cert public
material, sigil- or path-led values (`@token`, `$$MD5`, `/decode`), error-table rows
(`X_R_WRONG:200:`), `OBJ_x_y=` constants, call/literal openers after an identifier,
placeholder shapes (`test1234`, `xxxx-xxxx`, `-your-...-here-`), and URL credentials
whose password is a placeholder word (`user:password@host`).

| Slice | FR | FA |
|---|---|---|
| dev, round-4 start | 0.4604 | 0.0680 |
| dev, freeze 6fa4641 | 0.4600 | 0.0505 |
| dev excl. `2ba83c6a`, freeze | 0.5323 | 0.0602 |
| **test, freeze 6fa4641** | **0.6129** (4689/7650) | **0.1081** (3536/32717) |
| test, round 3 freeze 801f477 | 0.615 | 0.125 |
| test, round 2 freeze 2b3cf2d | 0.622 | 0.199 |

**FA ≤ 0.09 is not met.** Test-slice FA fell from 0.125 to 0.108 for 0.2 points of FR.
Dev improvements transferred only in part (dev FA fell by a quarter, test FA by an
eighth), which is the expected shrinkage on unseen repositories. This was the second
scoring of the test slice; another round would need a fresh held-out set to keep the
number honest. Raw row: `research/results/raw/2026-12-31-creddata-round4-test.jsonl`.
