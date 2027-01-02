# Objective 5 annotation protocol (informal and non-English text)

> **Status (2027-01-02): closed without human labelling. Objective 5 is not met.**
> No human labels exist, so there is no κ and no detection score on this corpus.
> The 200-sample corpus, the split, the blind and machine-draft Label Studio imports
> and this protocol are kept so the study can be run later as future work. The
> machine drafts are not human labels and must not be reported as results.

Fixed before any labelling starts. Changes after the first record is labelled are
logged at the end of this file with a date and reason, and the agreement is reported
against the version in force.

**Target:** Cohen's κ ≥ 0.80 between two independent annotators, with a 95%
interval; detection metrics on the frozen test half with 95% bootstrap intervals
(2,000 document resamples).

**Annotators:** Ashrith and Sandhiya (proposal timeline, weeks 3 to 5). They label
independently and do not see each other's labels or any SafeStream output until
agreement is computed.

## 1. Corpus

| Item | Rule |
|---|---|
| Size | 200 text samples (proposal 7.1); final size subject to consent |
| Content | Informal text (chat, forum posts, support tickets, issue comments) and non-English or code-mixed text, including Hindi, Telugu, Tamil and Hinglish, with Indian naming conventions |
| Sources | Licensed public text (record the licence per source) or consented participants. No scraped private data. |
| Record | `{"id", "source", "lang", "text"}`, one JSON line each; `lang` is an ISO 639-1 code, `mixed` for code-mixed |
| Split | `python -m benchmarks.annotation_kit split pool.jsonl -o annotation/split.json`: 50% dev / 50% frozen test, **source-disjoint**, seed 0, SHA-256 per text |
| Storage | Raw text stays encrypted and outside the repository. Commit only `split.json` (hashes), annotations as offsets and types, and aggregate results. |

The frozen test half is not used for tuning. Once a detector configuration is
frozen it is scored once, as for CredData (`benchmarks/CREDDATA_PROTOCOL.md`).

## 2. What to label

Label a span when it would identify a person or open an account if leaked. Use the
SafeStream type names (configured in `label_studio.xml`).

| Type | Label | Do not label |
|---|---|---|
| `person` | A real person's name, in any script, including given name alone when it refers to a specific person (`Ramesh bhai`, `ప్రియ`) | Public figures discussed as such, fictional characters, brand names, honorifics on their own (`ji`, `sir`) |
| `email` | Full address | `@handle` mentions (label `username`) |
| `phone` | The whole number, including `+91` and spaces | Order numbers, OTPs, prices |
| `address` | Street or house line, locality with PIN code | A city or state named alone |
| `username` | Account handle or login (`@priya_k`, `user=rk1990`) | Product names |
| `dob` | A date given as someone's birth date | Other dates |
| `in_aadhaar` / `in_pan` | Aadhaar (12 digits) / PAN (`ABCDE1234F`) | Partly masked values (`XXXX-XXXX-1234`) |
| `id_number` | Any other personal ID (passport, voter ID, driving licence, employee ID) | Ticket or invoice numbers |
| `credit_card`, `iban` | Full numbers | Last four digits alone |
| `ipv4` | An address tied to a user or host | Version strings (`1.2.3.4` in "v1.2.3.4") |
| `secret`, `url_credentials` | Passwords, API keys, tokens, `user:pass@` in URLs | Placeholders (`<your-key>`, `xxxx`) |

## 3. Span rules

1. Label the smallest span that holds the whole value: no surrounding quotes, brackets or trailing punctuation.
2. Include internal spaces and separators (`98765 43210`, `ABCDE 1234 F`).
3. Titles go outside the span (`Dr.` `Shri`); surnames and initials go inside (`K. Ramesh`).
4. One span per value. A name repeated three times gets three spans.
5. When unsure whether something is personal, label it and add a comment; adjudication decides.
6. Text in any script is labelled the same way; do not transliterate.

## 4. Process

1. **Pilot (dev, 20 records).** Both annotators label the same 20 dev records, run `agree`, and discuss every disagreement. Rules may be clarified here; log each change at the end of this file.
2. **Main pass.** Both label all 200 records independently in Label Studio, one project per annotator, with the same task order. Annotators import **only** `blind.json` from `python -m benchmarks.annotation_kit tasks pool.jsonl -o ls/`, which carries no pre-labels.
3. **Export and convert.** `python -m benchmarks.annotation_kit from-labelstudio export_a.json -o ann_a.jsonl` (and `_b`).
4. **Agreement.** `python -m benchmarks.annotation_kit agree ann_a.jsonl ann_b.jsonl -o research/results/annotation_agreement.json`. κ is computed over whitespace tokens (label = entity type or `O`), resampling documents for the interval. Exact-span F1 is reported beside it.
5. **Adjudication.** A third person (Mounish) resolves every span listed under `disagreements`, choosing a's span, b's span, or neither, and writes the gold file. The adjudicator does not see SafeStream output. To make this quicker the adjudicator may load `review_machine_drafts.json`, whose regex drafts (emails, phones, IPv4, wiki signature usernames) are independent of SafeStream's detectors and appear as Label Studio predictions marked `NOT human`.
6. **Report.** κ and its interval are reported whatever their value. If κ < 0.80, say so; do not relabel to raise it.
7. **Scoring.** `python -m benchmarks.evaluate --jsonl gold_test.jsonl --bootstrap 2000` gives per-type precision, recall, F1 and 95% bootstrap intervals. Report per language and per type, not only an aggregate.

## Change log

- **2026-12-25, corpus (before any labelling).** 155 public samples collected; the
  remaining ~45 are to be consented contributions. Length fixed at 50 to 500 words.
  Sources: Hindi, Telugu and Tamil Wikipedia talk pages (105; CC BY-SA 4.0; only
  sections with signatures from two or more users, no bot or mass-message posts,
  at least half the letters in the target script, wiki markup reduced to text) and
  the Stack Exchange dump of 2025-12-31 (50: interpersonal, workplace, es and pt
  Stack Overflow; CC BY-SA 2.5/3.0/4.0 by post date). Text is kept encrypted outside
  the repository; `annotation/split.json` holds ids and SHA-256 hashes only
  (78 dev, 77 test, source-disjoint). Hindi is under-represented (12) because most
  Hindi talk pages are bot or English notices.

- **2026-12-31, machine drafts (before any labelling).** Added `annotation_kit tasks`,
  which writes a blind import and a separate review import with machine-made draft
  spans. **Drafts are not human annotation.** They are never reported as labels,
  never used for κ, and `agree` refuses any record whose Label Studio annotation
  started from a prediction (`machine_seeded`). The human-labelled objective stays
  open until two people have labelled `blind.json`. The
  drafts propose 176 spans on the 200-sample pool (173 usernames, 2 IPv4, 1 email); they are a time-saver,
  not a recall estimate.
- **2026-12-31, corpus completed (before any labelling).** No consented contributions
  arrived, so the last 45 samples are **openly licensed public text instead of consented
  samples**: Hindi Wikipedia talk and deletion-discussion pages (CC BY-SA 4.0), chosen
  with the same filters as the first 105 wiki samples. Pool: 200 (hi 57, te 51, ta 42,
  en 26, es 12, pt 12). The split was redone on all 200 with seed 0: 100 dev, 100 test,
  source-disjoint. Hinglish (romanised Hindi) is not represented; no openly licensed
  source of it passed the filters.
- **2027-01-02, closed.** The project closed without the two labelling passes, by
  the project owner's decision. Objective 5 is recorded as unmet; labelling and κ are
  future work. Nothing was labelled, so the protocol above is unchanged.
