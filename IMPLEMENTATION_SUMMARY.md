# SafeStream-Redactor: everything implemented

A single-file inventory of what exists in this repository, drawn from the source tree,
`README.md`, `ARCHITECTURE.md`, `CHANGELOG.md` and `docs/`. Current release: **v1.0.0**
(2026-11-14), plus the unreleased fixes listed in section 12. Package: `safestream-redactor`
on PyPI, MIT licence, Python 3.10+, no third-party runtime dependencies in the base install.

## 1. What it is

A tool that finds and redacts PII and secrets in text of any size, in constant memory,
fully offline. Input is streamed through a fixed-size rolling window, so a 100 GB log uses
the same memory as a 1 KB one. Everything outside a redacted span (line endings included)
is preserved byte for byte.

Surfaces: CLI, Python library, local REST API, MCP server for AI agents, CI secret gate
(pre-commit hook and GitHub Action), local web playground, in-browser WebAssembly demo,
Docker image, Linux file-system DLP daemon.

## 2. Core engine (`src/safestream_redactor/`)

| Module | Role |
|---|---|
| `engine.py` | Streaming engine. Rolling buffer of `chunk_size + overlap` (8 KiB overlap by default). Only text at least one overlap from the buffer end is emitted; an output boundary that would split a detection moves back to its start. Overlap is sized from each detector's declared `StreamingRequirements`. |
| `redactor.py` | Main user API: `Redactor.redact`, `detect`, `redact_stream`, `redact_file` (atomic output). |
| `entities.py`, `errors.py` | Shared data types; `SafeStreamError` root exception. |
| `policy.py`, `operators.py` | How a span is rewritten: `replace`, `mask`, `pseudonymize` (HMAC), `hash`, `encrypt` (AES-256-GCM, synthetic nonce, reversible), `fictionalize`. Every operator is a pure function of the value, so equal inputs redact equally. Key material is hidden from `repr()`. `Deanonymizer` reverses `encrypt` in streaming, constant memory. |
| `config.py` | TOML policy files (`--config`, `safestream init-config`). |
| `parallel.py`, `scheduler.py` | `--workers N`: one big file split across processes (byte-identical to sequential, with a seam cross-check that falls back to sequential), and a RAM-aware scheduler for many files. ADR: `docs/adr/0001-intra-file-parallelism.md`. |
| `memory_budget.py` | Explicit memory-budget admission control. |
| `netguard.py`, `netguard_hard.py` | In-process outbound-network block; opt-in kernel enforcement on Linux (`--offline-hard seccomp` or `netns`). |
| `report.py`, `sarif.py`, `severity.py`, `locate.py` | Counts-only run reports (`--report`), SARIF 2.1.0 for code scanning, severity scale, streaming line/column positions. |
| `calibration.py` | Learned confidence calibration for detections. |
| `_atomic.py` | Atomic file replacement; output is never half-written. |
| `api.py`, `mcp_server.py` | Stdlib REST server and MCP (JSON-RPC over stdio) server. |
| `watch.py` | Linux fanotify daemon: audit, redact or block secrets on directories. |
| `ui/` | Optional Streamlit playground (`safestream ui`). |
| `memstream/` | Event model and codec for a planned crash-safe event log. **Unfinished and not distributed**; nothing in the redaction path imports it. |

## 3. Detection pipeline

```
chunks -> rolling buffer -> Tier 0 (patterns, validators, entropy, contextual)
                         -> Tier 1 gate -> Tier 2 NER (optional)
        -> contextual scoring -> confidence filter -> overlap resolution -> policy
```

A deterministic detection always wins in overlap resolution, and name spans are unioned so
no entity is left partly visible.

### Tier 0: deterministic (every byte)

Detectors in `detectors/`: `deterministic`, `labeled_id`, `structured`, `entropy`,
`contextual`, `regional`, `columns`, `log_username`, `prose_values`, `custom`,
`gazetteer_ner`, `name_data`, plus `base`/`registry` for the plugin interface.

| Category | Entity types |
|---|---|
| Personal data | `email`, `phone` (incl. Indian mobiles), `credit_card`, `ssn`, `ipv4`, `ipv6`, `mac_address`, `address`, `dob`, `username`, `person` |
| Checksum-validated IDs | `iban` (mod-97), `nhs_number` (mod-11), `in_aadhaar` (Verhoeff), `in_pan` |
| Labelled identifiers | `id_number` after labels such as account, patient, MRN, passport, policy, case |
| Cloud / service credentials | `aws_key`, `aws_secret`, `aws_account_id`, `github_token`, `slack_token`, `slack_webhook`, `stripe_key`, `google_api_key`, `sendgrid_key`, `twilio_key`, `npm_token`, `openai_key`, `anthropic_key`, `vendor_token` |
| Other secrets | `api_key`, `jwt`, `private_key`, `url_credentials`, `password_hash`, `secret` (entropy, no known format) |
| Names in free text (`[ner]` / `[onnx]`) | `person`, `org`, `loc` |
| Opt-in | `date` (`--dates`), `url`, `money`, regional: `crypto_address`, `uk_nino`, bare NHS numbers (`--regional`) |
| Your own | `custom` via `--custom-word` and `--custom-regex` (whole-word, phrase across whitespace) |

Mechanisms:

- **Validators:** Luhn for cards, SSN area/group/serial rules, IPv4 octet ranges, IPv6
  parsing, MAC group counts, E.164 phone shape.
- **Entropy tier:** key-alphabet runs scored by length, class mix and Shannon entropy;
  `CompoundSecretDetector` handles runs with embedded symbols. Word-structured identifiers
  (`kube-controller-manager-ip-10-0-1-23`) and paths are exempt.
- **Contextual scoring:** bare matches score lower next to words like `example` or `test`,
  so documentation snippets survive.
- **Evasion handling:** zero-width characters, soft hyphens, NBSPs and full-width ASCII are
  normalised before detection, with offsets mapped back to the original.
- **Encodings:** UTF-8, and UTF-16/32 decoded by BOM and written back in the same encoding.
- **Lookaround-free twins** (`_lookaround_free.py`) of the regexes so the Rust core matches
  exactly.

### Tier 1 and 2: optional neural names

- **Tier 1 micro-window gate:** one regex pass, no inference; opens a window only around
  name-shaped candidates and person cues, cutting characters sent to the model from 35.5%
  to 6.29%.
- **Tier 2:** an INT8 ONNX DistilBERT NER (`dslim/distilbert-NER`, exported by
  `scripts/export_onnx.py`, 261 MB to 66 MB), CPU only, batched, with sub-word offset
  alignment and a mean-token-probability threshold of 0.35. Any BIO token-classification
  ONNX model works via `--onnx-labels`. Alternative: spaCy (`[ner]`).
- `semantic_ensemble.py` and `gazetteer_ner.py` support the name tiers.

## 4. Native (Rust) core (`native/`)

PyO3 crate built with maturin into an abi3 wheel. Enabled with `--backend native`; 3-12x
faster (3-17 MB/s) with byte-identical output. Not on PyPI; built from source. Highlights:

- Each pattern is its own `regex::Regex` so SIMD literal prefilters (memchr/Teddy) apply;
  a combined `RegexSet` was measured and rejected.
- `WordBounded`: relaxed DFA pass finds candidates, an exact anchored regex verifies them;
  after 64 rejected candidates it switches to the exact regex so hostile input stays linear.
- Modules: `patterns.rs`, `digits.rs`, `labeled.rs`, `secrets.rs`, `context.rs`,
  `offsets.rs`.
- Start-up check that compiled patterns equal the Python spec; ambiguous windows are handed
  back to Python (`needs_python`). Differential tests run both backends.

## 5. Command line

Subcommands: `redact`, `detect`, `deanonymize`, `init-config`, `serve`, `mcp-serve`,
`fanotify`, `ui`.

- `redact`: files, directories (parallel), stdin/stdout, live streams (`tail -f`);
  `--types`, `--mode`, `--keep-last`, `--workers`, `--stats`, `--report`, `--backend`,
  `--ner`, `--onnx`, `--dates`, `--regional`, `--log-usernames`, `--custom-word/regex`,
  `--config`, key options (`--hmac-key`, `--encrypt-key`, `--hash-salt`).
- `detect`: `file:line:col type conf=` output, matched text hidden unless `--show-text`;
  `--fail-on-detect` for CI; SARIF output.
- Secrets can come from `SAFESTREAM_HMAC_KEY`, `SAFESTREAM_HASH_SALT`,
  `SAFESTREAM_ENCRYPT_KEY`.

## 6. Integrations

- **REST API:** loopback-only stdlib server; `POST /redact`, `POST /scan` (types and offsets
  only), `GET /health`, `/version`, `/detectors`. Never logs bodies; `TCP_NODELAY` set;
  responses carry a `warnings` list for ignored request fields.
- **MCP server:** tools `scan`, `redact`, `explain_detection`, `detectors`, `health`. `scan`
  never returns the secret; `explain_detection` notes pass through an allow-list of
  value-free keys, enforced by a property test (`tests/test_mcp_egress.py`).
- **CI gate:** `.pre-commit-hooks.yaml`, GitHub Action (`action.yml`) with optional SARIF.
- **Docker:** multi-arch (amd64/arm64) image with SBOM and provenance on GHCR;
  `docker-compose.yml` runs read-only, no capabilities, 64 MiB cap, no network.
- **File-system DLP:** `safestream fanotify --watch DIR --mode ...` (Linux).

## 7. Web surfaces

- **Live demo** (`site/`, GitHub Pages): the real package in WebAssembly, up to 1 MiB, all
  pure-Python redaction modes, type groups, a `policy.toml` editor, CLI/Python/REST/MCP call
  generators, streaming inspector, REST and MCP consoles, CI-gate tab, determinism check,
  split-secret replay, memory benchmark, offline proof, guided tour, shareable URL settings
  (never text).
- **Local playground** (`safestream ui`, Streamlit): severity-highlighted findings,
  side-by-side original/redacted, step-by-step replay of the streaming engine; loopback
  only, telemetry off, network guard on.

## 8. Correctness and security guarantees

- Streaming, multi-core and native outputs are byte-identical (formal model in
  `docs/FORMAL_MODEL.md`: streaming equivalence, parallel byte-identity, constant memory).
- A test redacts a generated 1 GB file with peak Python allocations under 16 MiB.
- Offline by design: network guard, optional kernel enforcement, loopback-only servers,
  matched values never logged. Documented as defence in depth, not a sandbox (`SECURITY.md`).
- Fail-closed behaviours: detectors declaring `streaming_safe=False` are refused;
  `encrypt` refuses values over 32 KiB; missing `cryptography` fails early and clearly.

## 9. Tests, tooling, CI

- ~77 test modules in `tests/` (streaming contract, boundary adversarial, equivalence fuzz,
  native differential, memory, netguard, MCP egress, SARIF, CLI, docs consistency,
  README examples executed, property tests, packaging, site engine, UI, recall vectors,
  real-world scoring).
- GitHub workflows: `ci`, `docker`, `native-wheels` (abi3 matrix), `package`, `pages`,
  `publish` (Trusted Publishing, tag/version guard, smoke test). Dependabot, issue and PR
  templates, pre-commit config, `scripts/smoke_test.py`, `scripts/set_version.py`,
  `scripts/build_site.py`.

## 10. Evaluation and research

- `benchmarks/`: harness, protocols, corpora splits, and scripts for accuracy, latency,
  memory curves, parallel speedup, chunking leaks, agent-injection, MCP egress/latency,
  Presidio comparison, calibration, paired bootstrap, LogHub annotation agreement.
  `benchmarks/redactionbench/` holds the audit, diagnosis and results.
- `research/`: raw JSON, processed tables, gap/competitive/benchmark reports, comparison
  matrix against 10 systems.
- `paper/`: conference (IEEE, 8 pages) and journal manuscripts, figure scripts, number
  allow-lists, submission and protocol notes (including pre-registered amendments).
- Headline results (dev splits, one thread, throttled laptop; see `docs/EVALUATION.md`):
  about 1.1-1.4 MB/s per core in Python, 3-17 MB/s native; higher precision than Presidio's
  pattern recognizers on every corpus and 24-169x faster per core; higher character F1 on
  secrets and RedactionBench, lower on ai4privacy by default. Known losses: values in
  structured fields, unlabelled IDs, many international phone formats, many names.

## 11. Documentation set

`README.md`, `ARCHITECTURE.md`, `SYSTEM_DESIGN.md`, `CHANGELOG.md`, `SECURITY.md`,
`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and in `docs/`: CLI, DETECTORS, MCP, rest-api,
WEB_UI, CI_CD, DEMO, MEMORY_ARCHITECTURE, NATIVE_CORE, PERFORMANCE_BACKENDS, FANOTIFY,
FORMAL_MODEL, KERNEL_ARCHITECTURE, ZERO_COPY, EVALUATION, PRESIDIO_PARITY, PROJECT_OVERVIEW,
SYSTEM_ARCHITECTURE_AND_CODEBASE, RELEASING, ROADMAP, audits, ADR, architecture diagrams
(Mermaid and PlantUML). `plan.md` is an older, partly superseded demo/distribution plan.

## 12. Release history

| Version | Date | Highlights |
|---|---|---|
| 0.1.0 | 2026-07-25 | Initial release: streaming engine with overlap, regex+validator tier, entropy tier, optional spaCy NER, contextual scoring, replace/mask/HMAC policies, TOML config, CLI, RAM-aware directory scheduler, network guard, detector plugins, Docker, Presidio benchmarks |
| 0.2.0 | 2026-08-15 | `aws_secret` detection, example policy with label-anchored custom patterns, accuracy and limitations docs |
| 0.3.0 | 2026-08-16 | Project overview doc, measured benchmarks and 10-system comparison under `research/`, optional REST API |
| 0.4.0 | 2026-09-25 | Compound-secret tier (secrets with embedded symbols) and further RedactionBench-driven detector work (see `CHANGELOG.md`) |
| 0.5.0 | 2026-11-05 | MAC, AWS account id, dates; hash/encrypt/fictionalize operators and `deanonymize`; regional recognizers (IBAN, NHS, Aadhaar, PAN, NINO, crypto); Docker Compose; Presidio parity audit |
| 1.0.0 | 2026-11-14 | Single PyPI project; full browser demo; prose profile (years, money, references); log usernames tier; `--types` scopes every tier; MCP leak fix; REST latency fix |
| Unreleased | - | See below |

**Unreleased (since 1.0.0):** names in running text (self-introductions, salutations,
sign-offs, honorifics, email headers, person labels); CSV/TSV columns typed by header row;
Indian identifiers on by default; fields found anywhere on a line; HTTP `Authorization` and
cookie credentials and prose passwords; mask mode never reveals part of a secret or name;
UTF-16/32 handling; non-Latin names; zero-width evasion handling; URL passwords containing
`@`; env vars for HMAC key and hash salt; and a round of false-positive cuts found by
scanning this repository itself (CI/config `name:`, type annotations, paths, model ids,
version strings, repeated-digit numbers, `::`).

## 13. Known limits

No tool can guarantee every name or free-form identifier in prose. SafeStream is tuned for
high precision on structured PII and credentials; names need `[ner]` or `[onnx]`; the
regional tier and several newer tiers are Python-only (not native); `memstream/` is
unfinished; the native core is source-build only. Review output before sharing it where a
miss is costly.
