# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **National ids of eight European countries**, default on and checksum-validated: Spain
  (DNI/NIE), Italy (codice fiscale), France (NIR), the Netherlands (BSN), Sweden
  (personnummer), Poland (PESEL), Germany (Steuer-ID) and Finland (HETU). Distinctive
  shapes (a letter-bearing id, a hyphenated date id, a spaced NIR) are found alone; a bare
  digit run needs a cue word (`BSN`, `PESEL`, ...). Tested against each country's published
  example number and its one-digit-off variant. Measured on this repo plus the benign
  corpora (4.4 M characters) and 2.3 M characters of random numbers: no false hits. The
  hyphenated Swedish shape alone accepts 0.7% of random `NNNNNN-NNNN` strings.
- `examples/make_demo_logs.py`: seeded fake logs (`app.log`, `nginx_access.log`,
  `events.jsonl`, `prod.env`, a zero-findings `clean.log`, and a ~1 MB file under the
  browser demo's cap), each with a ready `/redact` request body.
- `examples/safestream.postman_collection.json`: every REST endpoint and error case,
  with tests.
- `examples/compare_tools.sh`: gitleaks, TruffleHog, Presidio and SafeStream on the
  same files, with findings by type, time, and redacted output.
- `docs/SafeStream-Redactor-Demo.pptx`: a deck marking each interface as deployed,
  usable locally, or not ready yet.
- **`code` detection profile** (`profile="code"`, `--profile code`) for source and
  config files. It drops generic secrets that are code constructs rather than
  values: field references, type annotations, templates, calls, translated
  labels, word-built names, digests, and URL or path parts. Vendor-format
  credentials are never dropped, and the default profile is unchanged. The profile
  was tuned on a new CredData-disjoint development set (`benchmarks/credential_dev`).
  On CredData (round 2 freeze) it cuts false alarms from 0.361 to 0.199 against
  the current default, with a fully redacted rate of 0.547. FR meets the Phase II
  floor (at least 0.52) but FA misses the target (at most 0.09); see
  `benchmarks/CREDDATA_PROTOCOL.md`.

### Fixed

- **The `onnx` extra crashed on a fresh install.** `tokenizers` 1.0 removed
  `Tokenizer.no_padding()`, which the ONNX tier calls. The extra now requires
  `tokenizers<1`.
- **A card followed by another number** (audit finding G). Both card rules are greedy,
  so `4111111111111111 10 items` was matched with the trailing `10`, failed Luhn and
  was not redacted at all, and `card 4111 1111 1111 1111 10.1.2.3` took the address's
  first octet and leaked the rest (`[REDACTED].1.2.3`). They now fall back to the
  longest space-bounded prefix that passes Luhn, in Python and the native core alike.
- **Error hierarchy.** `NetworkAccessError`, `ResourceExhaustionError`,
  `WatchUnavailable`, `MCPError` and the UI's `SettingsError` / `InputError` now also
  derive from `SafeStreamError`; each keeps its previous builtin base.
- **False positives in code, config and prose** (found by running the redactor over
  this repository):
  - `name:` in CI and config files (`- name: Build wheel`, `name = "onnx"`,
    `name: SafeStream secret/PII scan`) and type annotations (`name: str`,
    `fn: Callable[...]`) are no longer people;
  - code is not a field value: `state = dict(...)`, `address: Any = None`,
    `token = r.redact(...)`, `secret = SECRETS[name]`, templates (`user=${u}@…`) and a
    value naming its own key (`USERNAME = "username"`);
  - ordinary words mid-sentence are not address labels (`stays flat: 42.8 MB`,
    `persistent state: the tool's`), and an address needs a number or a proper name;
  - an identifier needs at least three digits (`ssn=2`, `Passport number: 6-9`);
  - prose-name cues: only personal titles (`12th Gen Intel`, `MS Teams`, `DR plan` are
    not), a sign-off needs a comma or line break and its own line (`best Tier-0`),
    and a word glued to a digit (`Tier-0`) is not a name;
  - entropy no longer flags URL and file paths, model ids or query strings made of
    words (`com/Owner/Repo`, `docs/SYSTEM_DESIGN.md`, `#tab=ci&mode=hash`); random
    secrets with slashes are still found;
  - a bare `::` is not an IPv6 address (`Operating System :: OS Independent`), and a
    run of one repeated digit (`9999999999`) is not a mobile number.
- **Names in running text**, with default settings: self-introductions (`my name is
  suresh`, `I am Suresh`), salutations (`Dear Suresh,`, `Hi Priya!`), sign-offs
  (`Thanks, Suresh`, `Regards,⏎Suresh Kumar`), honorifics (`Mr`, `Dr`, `Shri`, `Smt`…),
  `Name <email>` display names, `From:`/`To:`/`Cc:` lines, person labels (`Author:`,
  `Reviewer:`, `Assignee:`, `Signed by:`) and `created by Suresh Kumar`. Common words
  after a cue (`Dear Sir`, `I am sure`, `created by system`) are left alone.
- **Tables typed by their header row.** In a CSV/TSV (or `;`/`|`-separated) input whose
  first line names personal-data columns (`name,email,phone,city`), the cells of those
  columns are redacted. The header is read once per run, so streaming, chunking and
  `--workers` give byte-identical output.
- **Indian identifiers on by default:** a PAN, a bare 12-digit Aadhaar that passes
  Verhoeff, and mobile numbers (ten digits starting 6-9, bare or `98765 43210`; not
  after `order`, `txn`, `ticket`…, and never over a checksum-validated id).
- **Chat transcripts:** a role label before a message (`Customer: Hi, I was charged…`)
  no longer turns the greeting into a "name".
- **A URL password containing `@`** (`postgres://admin:s3cretP@ss@db/app`) is
  redacted whole instead of leaving `@ss` visible and calling the host an email.

- **Fields anywhere on a line.** `Label: value` fields are now found after a log
  timestamp or level, a comment marker (`#`, `//`, `--`, `;`), a UTF-8 byte-order mark,
  or another field on the same line. `user=bob password: hunter2`,
  `[2024-01-01] password: hunter2` and `# password: hunter2` used to leak the password.
- **HTTP credentials.** `Authorization: Basic/Bearer/Token …` is redacted anywhere on a
  line (e.g. inside a quoted `curl -H` argument), as are `Cookie`/`Set-Cookie` values
  (attributes such as `Path` are kept) and unquoted prose passwords
  (`the password is hunter2`, `passwd hunter2`).
- **`types=["secret"]`** no longer turns off password/token field detection.
- **Mask mode** never shows any part of a secret, name, email or address; only
  numbers (cards, phones, SSNs, IDs, IBANs) keep a tail, capped at four digits.
  `mask_char` must be a single character.
- **UTF-16/UTF-32 files** are decoded by their byte-order mark (and written back in the
  same encoding) instead of being scanned as UTF-8, which matched nothing. The
  playground opens them instead of rejecting them as binary.
- **Names.** Field values in any script (`Müller`, `Nguyễn Văn An`, `Иван Петров`,
  `李明`, decomposed accents) are redacted whole instead of being cut at the first
  non-ASCII letter; names of up to six words, `d'`/`van` particles and a lower-case
  surname (`Suresh kumar`) are kept together; name-only keys (`first_name`,
  `lastName`, `customer_name`) accept lower-case values, and a bare `name:` accepts a
  lower-case name unless it is a common infrastructure word (`name: web`). A name no
  longer ends early at a field whose label merely ends in a secret word
  (`Name: Suresh Kumar password: …`). `Name: Production`, `Name: Admin` and
  `service name: Payment Gateway` are no longer redacted as people.
- **More field labels:** `Mobile No.`, `Ph`, `Cell #`, `Pincode`, `UPI`, `Father's Name`,
  Aadhaar/PAN/vehicle-number variants and others.
- **Evasion.** Zero-width characters, soft hyphens, no-break spaces and full-width
  ASCII are normalised before detection (`a​@example.com`, a card number split by
  NBSPs); offsets still point at the original text.
- **False positives:** subresource-integrity digests (`sha512-…`), trace/span/request
  ids, filesystem paths holding a UUID, version strings (`v10.4.2.1`), build numbers
  that pass Luhn, and `YOUR_API_KEY_HERE`-style placeholders are no longer redacted.
- **Custom words** match whole words only (`ann` no longer redacts part of `annual`)
  and match a phrase across any whitespace or a line break; `^`/`$` in custom regexes
  match at line boundaries.
- **Pseudonyms** of an email address ignore its case, so one mailbox gets one token.
- **`--workers N`** on a file too small to split now says it ran as one process
  instead of silently ignoring the request.
- **REST API** responses carry a `warnings` list naming request fields it ignored
  (`types`, `mode`, …): the server's own settings always apply.

### Added

- `SAFESTREAM_HMAC_KEY` and `SAFESTREAM_HASH_SALT` environment variables, so the
  pseudonymize key and hash salt can stay out of the process list and shell history
  (as `SAFESTREAM_ENCRYPT_KEY` already did for encrypt mode).

## [1.0.0] - 2026-11-14

### Changed

- **One PyPI project.** Only `safestream-redactor` is published. The `[native]` extra
  and the separate `safestream-redactor-native` distribution are gone; the optional
  Rust core is built from source with
  `pip install 'git+https://github.com/MounishSenisetty/SafeStream-Redactor#subdirectory=native'`
  (needs a Rust toolchain). `backend="native"` falls back to pure Python without it,
  as before, and `[all]` is now `ui` and `crypto`.

### Added

- **Live demo: a complete, guided playground.** The browser demo now offers every
  redaction mode the pure-Python engine runs (replace, mask, pseudonymize, hash,
  fictionalize; encrypt is labelled local only), types grouped PII / Secrets / Opt-in,
  the regional, dates, prose and log-username tiers, per-type replacements, and a
  `policy.toml` editor checked by the same loader as `--config`. It shows the matching
  CLI, Python, REST and MCP calls and can run the CLI in the page to compare bytes; adds a
  determinism check, a split-secret replay and a generated-input memory benchmark, a CI
  gate tab running `safestream detect --fail-on-detect`, an install chooser, an offline
  proof, a guided tour, keyboard shortcuts and shareable settings in the URL (never text).
- **Prose profile: years, money and reference numbers; spaCy prose mode.** `profile="prose"`
  now also redacts bare years (with the date tier), sums of money with their currency
  (`EntityType.MONEY`) and number/year references such as case or application numbers
  (`detectors/prose_values.py`, `use_prose_values`). With the prose profile the optional
  spaCy tier keeps a person's title with the name ("Mr Eric Oldham", which spaCy splits)
  and no longer redacts generic institution words ("the Court", "Government"). All of
  it is off in the default profile, and the declared bounds leave the overlap at 8192.

### Fixed

- **`explain_detection` no longer returns input text through detector metadata.** Its
  `notes` passed on every metadata key except `context`. With the gazetteer tier that
  included `norm`, the case-folded name it detected ("maria gonzalez"). The cue of a
  labelled identifier, the key of a structured field and the ONNX model path also got
  through. `notes` now carries only an allow-list of value-free keys
  (`mcp_server.VALUE_FREE_META`), and a property test checks every content-free reply
  (MCP, REST `/scan`, SARIF) for planted names (`tests/test_mcp_egress.py`).
- **REST API: about 40 ms less per request on a kept-alive connection.** The handler
  writes the headers and the body separately, so with Nagle's algorithm on, the body
  waited for the client's delayed ACK. A 256-byte `/scan` took a median of 44 ms on
  loopback, against 0.6 ms with `TCP_NODELAY`, which the handler now sets.
- **`--types` / `types=` now scopes every tier.** The labeled-identifier, structured-field
  and checksum-ID tiers each emit several types and ran when any one of them was
  requested, so `--types email,ssn` still redacted a labelled card number
  (`card=4111 ...`). Their output is now limited to the requested types. Runs without
  `--types` are unchanged.

### Added

- **User names in authentication logs** (opt-in: `use_log_usernames=True`,
  `--log-usernames`, `use_log_usernames = true`, or naming `username` in `types`). A new
  tier redacts the user name in the message formats of sshd (`Invalid user NAME from`,
  `Failed password for NAME from`, ...), Linux-PAM (`user=NAME`, `session opened for user
  NAME`), su, sudo and login. Only the name is redacted. The tier declares its context
  bounds, so the default overlap is unchanged. Off by default, so existing output does
  not change.
- **Live demo** (`site/`, published to GitHub Pages by `.github/workflows/pages.yml`).
  The PyPI wheel runs in the browser through Pyodide (CPython for WebAssembly), so
  nothing a visitor pastes leaves the page. A Content-Security-Policy allows connections
  only to the page's own origin, and the engine's worker inherits it. It has a playground
  with three samples and file upload, a streaming inspector that steps through the
  engine's passes and shows the window size staying fixed, a REST console and an MCP
  console (the same `dispatch()` and MCP server as `serve` and `mcp-serve`), and install
  instructions. Light and dark themes; usable on a phone.
- `scripts/build_site.py` builds the site with a hash-pinned Pyodide. `site/smoke.mjs`
  tests it in Chromium: the engine starts, every console answers, no request leaves the
  origin, and the CSP blocks a worker that tries.

### Documentation

- **One README for GitHub and PyPI.** `README.md` is now the PyPI project page, and
  `src/README_PYPI.md` is gone (the two had drifted: the PyPI page listed six of nine
  subcommands, version 0.4.0, and no `crypto` extra or 0.5.0 modes). It is restructured
  around a "choose your path" table with a quickstart for each interface: CLI, Python,
  REST API, MCP server, web playground, CI gate and Docker.
- `tests/test_readme.py` runs every console and Python example in the README and checks
  the output shown, and rejects relative links and Mermaid, which break on PyPI.
- Reference material moved out of the README into `docs/CLI.md` (every option, exit codes,
  network isolation, policy files, plugins), `docs/EVALUATION.md` (the benchmark tables
  and accuracy limits) and `docs/WEB_UI.md` (the playground in detail).

### Packaging

- **`pip install 'safestream-redactor[native]'` now works.** The Rust core
  (`safestream-redactor-native`) is published in the same release as the package,
  native first, at the same version. The extra pins that version exactly. Wheels
  cover Linux x86_64/aarch64 (glibc and musl), macOS Intel/Apple Silicon and Windows
  x64. The crate was at 0.4.0 while the extra required 0.5.x.
- `scripts/set_version.py` sets the version of both distributions in one step, and
  `tests/test_packaging.py` fails if they drift.
- New `all` extra (`native`, `ui`, `crypto`).
- New `safestream-redactor` command (same as `safestream`), so
  `pipx run safestream-redactor` and `uvx safestream-redactor` work without `--from`.
- Classifiers: Beta, Console, IT and sysadmin audiences, `Topic :: System :: Logging`.
- CI (`package.yml`) installs the built wheel, not an editable checkout, on Linux,
  macOS and Windows at Python 3.10 and 3.14, plus the sdist, pipx and Alpine. Every
  native wheel is installed and imported on its own platform before release.
  `publish.yml` gains a `check` target and a repeatable TestPyPI dry run that
  installs the upload back on three OSes.
- `backend="native"` without the extension warns once instead of once per tier (five
  times), and names the pip extra instead of a source build.
- Removed the coursework files (code-review diaries, viva Q&A, redundant-files
  audit). They are kept on the `archive-coursework` branch.

## [0.5.0] - 2026-11-05

### Added

- **Closing the RedactionBench gap to Presidio.** A span-level diff of the gold spans Presidio
  catches that SafeStream missed showed three real detector holes, now closed:
  - `mac_address` (default on): EUI-48/EUI-64 with one consistent `:`/`-` separator, 6-20
    groups, so an iptables `MAC=` field is caught whole. It has a lookaround-free twin in
    `_lookaround_free.py`, proven byte-identical by the existing gate.
  - `aws_account_id` (default on): the 12 digits only where AWS frames them, meaning an ARN
    account field, an `amazonaws.com/<id>` path, or an ECR host. A bare 12-digit run is not
    flagged.
  - `date` (opt-in: `--dates`, `use_dates=True`, or `types=["date"]`): ISO 8601 with time,
    numeric `d/m/y` in either order, textual (`Aug 19, 2024`, `Mon, 19 Aug 2024`), and time
    of day. Off by default because every log line carries a timestamp.

  Zero new false positives on the benign corpora. On RedactionBench, NER plus `--dates`
  reaches entity recall 0.647, char precision 0.492 and char recall 0.577, against
  Presidio-sm's 0.624, 0.328 and 0.421 in the same run (see
  `benchmarks/PRESIDIO_COMPARISON.md`).
- **Operators:** `hash`, `encrypt` and `fictionalize` redaction modes, and
  `safestream deanonymize` (streaming, constant memory) to reverse `encrypt`. Encrypt is
  AES-256-GCM with a synthetic (HMAC-derived) nonce so output stays a pure function of the
  span and the streaming/parallel equivalence guarantee holds. New optional extra `crypto`
  (`cryptography`). CLI: `--encrypt-key` / `SAFESTREAM_ENCRYPT_KEY`, `--hash-salt`.
- **Regional recognizers (opt-in, `--regional` / `use_regional=True`):** IBAN (mod-97 and
  country length), Bitcoin (base58check, bech32/bech32m), Ethereum (shape), UK NHS (mod-11),
  India Aadhaar (Verhoeff), UK NINO and India PAN (structure). New entity types `iban`,
  `crypto_address`, `uk_nino`, `nhs_number`, `in_aadhaar`, `in_pan`.
- `docker-compose.yml`: offline, read-only, memory-capped runner.
- `docs/PRESIDIO_PARITY.md`: requirement-by-requirement audit with evidence and declined items.

### Security / correctness

- **Entropy tier: word-structured names are no longer flagged as secrets.** A token whose
  every `-`/`_` segment is a plain word or number (`Microsoft-Windows-Security-Auditing`,
  `kube-controller-manager-ip-10-0-1-23`, `X-MS-Exchange-Organization-AuthSource`,
  `GF_SECURITY_ADMIN_PASSWORD`) cleared the entropy floor only because of its separators and
  case changes. Such tokens are now treated as identifiers, which extends the existing
  letters-only exemption. A secret-like key before the token (`password: Correct-Horse-…`)
  still makes it a secret, and generated keys, which mix letters and digits within a segment,
  are unaffected. Secrets corpus: recall and the set of missed positives are identical on both
  the dev and test splits, with 0 negatives flagged. RedactionBench: 16 entropy detections
  removed, 14 of them false positives; gold character recall 0.4636 → 0.4634 (two word-shaped
  spans, a message ID and a path segment). The rule is shared Python code, so the native
  backend stays byte-identical.
- **Key material no longer appears in `repr()`** of a `RedactionPolicy` (`hmac_key`,
  `hash_salt`, `encrypt_key`), so a traceback or log line cannot leak it.
- **A missing `cryptography` is now a clear, early error.** Building an `encrypt` policy or
  a `Deanonymizer` without the `crypto` extra raises `MissingExtraError` immediately (and
  the CLI prints it cleanly); before, it surfaced on the first match mid-stream, and
  `deanonymize` reported it as "wrong key".
- **`encrypt` refuses values over 32 KiB** (`OperatorError`). A longer span produced a token
  the streaming restorer could not hold, so `deanonymize` left it encrypted yet exited 0.
- **A detector that declares `streaming_safe=False` is now refused** at `Redactor`
  construction (`WindowConfigurationError`). The flag was documented as disabling streaming
  but nothing read it, so such a detector was silently run on windows it cannot see across.
  `StreamingRequirements.stateful` is documented as advisory.
- **IBAN matching accepts only canonical forms** (electronic, or print form in groups of
  four). `GB82 W E S T 1 2 3 ...` no longer matches.
- **Encrypted output no longer trips the entropy tiers.** The ciphertext payload is written
  in groups of 16 joined by `.`, so no run reaches the 20-character minimum the entropy
  candidates require; `detect --fail-on-detect` over `--mode encrypt` output is clean.
  (Token format change; `encrypt` is unreleased.)
- **One error root, `SafeStreamError`.** `WindowConfigurationError`, the new
  `MissingExtraError` (also an `ImportError`) and `OperatorError` (also a `ValueError`)
  derive from it; existing `except ValueError` / `except ImportError` handlers keep working.

- **Window violations now fail closed at run time too.** A detector (plugin or custom
  regex) that emits a span longer than `overlap` raises `WindowConfigurationError`
  instead of logging a warning and streaming past a window that cannot guarantee it
  whole. Opt out with `allow_unsafe_overlap=True` or `--insecure-allow-leak-prone-overlap`
  (alias of `--allow-unsafe-overlap`). `WindowConfigurationError` subclasses `ValueError`.
- `examples/policy.toml` shipped `overlap = 4096`, which the overlap guard rejects; now 8192.

### Tests and docs

- `tests/test_equivalence_fuzz.py`: differential property tests, whole == streaming ==
  parallel, with entities across chunk, emit-boundary and parallel-seam positions.
- `tests/test_docs_consistency.py`: docs and the example policy must agree with
  `DEFAULT_OVERLAP`; `SYSTEM_DESIGN.md` corrected from 4 KiB to 8 KiB.
- Presidio comparison rebuilt around like-for-like tiers (`presidio-regex`,
  `presidio-sm`); the "250–450×" claim is replaced by measured 15–147× (pattern tier) and
  ~2× (NER tier).

### Breaking changes

- **`detect` hides matched text by default.** Findings print as
  `file:line:col: type  conf=…`. JSON records carry `line`/`column` and **no
  `text` field**. Pass `--show-text` (alias `--reveal-matches`) to include the
  matched value for local triage.
  *Why:* `detect` output goes to CI logs, hook output, and shared terminals. The
  bundled pre-commit hook and GitHub Action both promised never to print a
  secret, yet they ran plain `detect`, which wrote the value verbatim into every
  log.
  *Migrate:* scripts that read `text` from `detect --json` must add
  `--show-text`. Anything that only checks the exit code or counts is unaffected.
- **Detector plugins are opt-in.** `Redactor(load_plugins=...)` now defaults to
  `False`. Enable plugins with `load_plugins=True`, `--enable-plugins` (on
  `redact`, `detect`, `serve`, and `mcp-serve`), or `[plugins] enabled = true`
  in a policy file.
  *Why:* plugin code runs with full privileges inside a tool that handles
  secrets, so installing a package (possibly as a transitive dependency) must
  not be enough to run it.
  *Migrate:* if you rely on a plugin, enable it explicitly. Nothing fails
  silently: when plugins are installed but not enabled, a one-time warning
  names them. Discovery reads entry-point metadata only; no plugin code is
  imported.
- **`memstream` is no longer distributed.** The unfinished event-log subsystem
  (`safestream_redactor.memstream`) was never used by the redaction path. It is
  now excluded from the wheel and sdist, and the publish workflow fails if it
  ever reappears. It remains in the source tree as work in progress.
- **Stricter inputs** (see *Fixed*): `chunk_size <= 0`, a negative `overlap`,
  `min_confidence` outside `[0, 1]`, an empty `mask_char`, and ill-typed policy
  values now raise instead of misbehaving. `--chunk-size 0` is an error, where it
  used to mean "use the default".

### Security

- **The native backend missed secrets next to some Unicode characters.** With
  `backend="native"`, an AWS key followed by a combining accent or a zero-width
  non-joiner, an email followed by a zero-width joiner, or an IPv6 address next to a
  combining mark was not detected at all, while the Python tier redacted it. Rust's
  `regex` counts combining marks, joiners and connector punctuation as word
  characters (`\b`, `\w`) and CPython does not. The native core now carries a
  generated table of every code point the two engines classify differently on any
  supported CPython (3.10–3.14), and hands text where one could change a match back
  to the Python tier. A test verifies the remaining code points classify identically
  on the running interpreter, all 1.1M of them.

- **`detect` never prints a matched secret unless asked** (see *Breaking
  changes*). The pre-commit hook and GitHub Action rely on this default.
- **Mask mode never reveals more than half a value.** `mask_keep_last` is now
  capped at half the entity's length. Before, a value no longer than
  `mask_keep_last` came out *completely unmasked* (a name `Bob` stayed `Bob`), and
  a slightly longer one showed almost everything (`Alice` → `*lice`).
- **Custom words match longest first.** Regex alternation takes the first
  alternative that matches, not the longest, so with the words `Jo` and `John`,
  the text `John` was redacted to `[REDACTED]hn`.
- **REST API connection hygiene.** Rejected requests (`400`/`413`) left their
  unread body on the keep-alive socket, where it was parsed and *executed as the
  next request* (HTTP desync). Rejected requests now close the connection. Chunked
  bodies get `411` instead of being read as empty, and connections have an idle
  timeout (30 s, `serve(timeout=...)`) against slow-loris thread exhaustion.
  `safestream serve` warns when bound to a non-loopback address.
- **GitHub Action inputs** reach its scripts through environment variables, not
  `${{ }}` interpolation into the script text (script injection).

### Fixed

- **`--workers N` with the native backend failed on spawn/forkserver platforms**
  (macOS, Windows, Python 3.14 on Linux): native-backed detectors held the
  unpicklable extension module. They now pickle their backend name and reload it.
- **The native backend raised `UnicodeEncodeError` on a lone surrogate** (for
  example from a JSON `"\udcff"` escape over the REST API or MCP). Such text
  cannot be passed to Rust, so every native-backed tier now scans it with the
  pure-Python tier.
- `--chunk-size` was labelled `BYTES` in `--help`, but it counts **characters**:
  input is decoded before it is chunked. It now reads `CHARS`.
- **The GitHub Action failed on its default input.** `paths: "."` always exited 1
  with `Is a directory`. `detect` now accepts directories and walks them
  recursively, skipping symlinks, `.git`/`.hg`/`.svn`, and binary files. A file
  named explicitly is always scanned.
- **`chunk_size=0` silently wrote an empty output file** (the whole input was
  dropped), and a negative size read the entire file into memory. `Redactor` now
  rejects a non-positive `chunk_size`, a negative `overlap`, or a
  `min_confidence` outside `[0, 1]`, whichever entry point supplied it.
- **Policy values are type-checked**, not just key names. `use_entropy = "no"`
  (truthy, so the tier stayed on) and `min_confidence = "0.5"` (a mid-stream
  `TypeError` after partial output) are now clear errors before any input is
  read. Invalid TOML is reported as a normal configuration error.
- **`--types` (and `--ner`) are honoured with `--config`.** The CLI rebuilt only
  the regex tier from `--types`, so the label and entropy tiers kept emitting
  out-of-scope types, and `--ner` was ignored entirely. Config and flags are now
  merged into one set of arguments and the `Redactor` is built once, with no
  patching of private state.
- **SARIF results carry `startLine`/`startColumn`/`endLine`/`endColumn`**, which
  GitHub code scanning requires to place an alert. `columnKind` is declared as
  `unicodeCodePoints`.
- `stdin` → file output now gets the same permissions as file → file output
  (it was left at `0o600`). JSON run reports and `init-config` files are written
  atomically. All four writers share one atomic-replace helper.

### Added

- **`safestream fanotify`: Linux file-system DLP daemon.** Watches directory trees
  and, per `--mode`, logs files that contain detections (`audit`), rewrites them in
  place with every detection redacted after the writer closes them (`redact`), or
  denies every `read()` of them (`block`, `FAN_ACCESS_PERM`; verdicts cached per file
  version; unscannable files denied unless `--fail-open`). Logs are JSON lines with
  paths, types and counts, never matched text. Without `CAP_SYS_ADMIN`, `audit` and
  `redact` fall back to inotify and `block` refuses to start. `fanotify` cannot see a
  write's data before it lands, so `block` stops secrets being read back out rather
  than stopping the write (`docs/FANOTIFY.md`).
- **`--backend {python,native,auto}`** on `redact`, `detect`, `serve`, `mcp-serve`
  and `fanotify`: choose the detection engine without a policy file.
- **The native core runs every default tier**: entropy, compound secrets and the
  contextual tier are ported, exactly (floating-point entropy verdicts within 1e-9
  of a threshold are decided in Python; see `docs/NATIVE_CORE.md`). Measured on a
  200 MB file: 34.5 / 10.4 MB/s on one worker and 120.7 / 36.5 MB/s on four, at 1 % /
  50 % PII density (pure Python: 1.3 / 1.1 and 5.2 / 2.1 MB/s); detection counts
  identical.
- **E.164 country codes**: an international (`+`) phone number must start with an
  assigned country calling code (215 codes, libphonenumber metadata), in both
  backends.
- **`benchmarks/presidio_compare.py`**: SafeStream vs Microsoft Presidio on the
  adversarial log corpus and RedactionBench (entity recall, character precision /
  recall, throughput, load time, peak RSS), each tool in its own process.

- **The native core covers the whole deterministic tier and the labeled-identifier
  tier.** `credit_card` and both `phone` patterns run as hand-written linear-time
  scanners that reproduce CPython's backtracking choice exactly (no regex
  backtracking, so no catastrophic-backtracking surface); the label-gated
  credentials (`aws_secret`, `api_key`, `url_credentials`, `anthropic_key`,
  `openai_key`) and the six labeled-identifier rules run on the Rust regex engine.
  Output stays byte-identical to `backend="python"` (differential + Hypothesis
  gates, mutation-checked). Measured end-to-end `redact_file`, 10 MB:
  13.6 / 11.7 / 9.5 / 5.3 MB/s at 0 / 1 / 10 / 50 % PII density, up from
  1.9 / 1.8 / 1.6 / 1.4 MB/s for the previous native core and 1.6 / 1.5 / 1.4 / 1.2
  MB/s for pure Python (`docs/NATIVE_CORE.md`).
- **Native memory limits.** The core grows its output buffers with `try_reserve`,
  so under `--memory-limit` a scan that cannot allocate raises `MemoryError` (exit
  3) instead of aborting the interpreter, and the memory budget reserves 32 MiB per
  worker for the native core's compiled automata and caches.

- **The native core is also a plain Rust library.** `cargo build
  --no-default-features` builds `native/` as an `rlib` with no PyO3 in the
  dependency graph (`safestream_native::scan` and the other scanners return byte
  offsets). The Python extension is the default `python` feature, which maturin
  enables, so the published wheel is unchanged.
- **Local web playground** (`safestream ui`, `python -m safestream_redactor.ui`; the
  new `[ui]` extra installs Streamlit, and the base install gains no dependency).
  - *Detect mode:* severity-coloured highlights and a findings table (type,
    severity, confidence, `line:col`, span, detector). Matched values are hidden
    unless revealed.
  - *Redact mode:* original and sanitized text side by side, with replace, mask,
    or keyed hash, plus copy and download.
  - *Sidebar:* confidence, entity types, entropy, name heuristics, spaCy NER,
    custom words and regexes, and chunk size and overlap.
  - *Inputs:* paste text, or upload `.txt`/`.log`/`.json`/`.csv` up to 2 GB
    (`--max-upload-mb`). Binary files are refused; undecodable bytes are reported.
  - *Large files:* uploads over 5 MiB are spooled to a private temp folder and
    redacted by the parallel streaming engine, on request. The page shows full
    counts and highlights for the first 200,000 characters. The output can be
    saved to a folder (loopback only), or downloaded when it is ≤ 200 MiB.
    A 1 GB upload took about 4 minutes on 4 cores, with 22 MiB of private memory
    per worker; Streamlit itself holds about 2× the upload in RAM.
  - *Errors:* invalid settings (bad regex, unsafe overlap) appear as alerts
    quoting the engine's own validation.
  - *Local-only:* the launcher binds 127.0.0.1, disables Streamlit's browser
    telemetry and "Deploy" button, and caps uploads at the server. The page arms
    the offline network guard and verifies all of this before showing its
    local-only banner.
  - *Structure:* all logic lives in `ui/core.py` (no Streamlit import, tested in
    the base suite). A new `ui` CI job runs the real page headlessly, type-checks
    it against Streamlit, and fails if the served page is reachable from a
    non-loopback address.
- **Inspect mode in the web UI:** a step-through replay of the streaming engine.
  - Each pass shows the window it scanned (read-only context | emitted segment |
    carried tail), the redacted segment, and boundary retreats (planned vs actual
    cut), and the next pass names the entity it kept whole.
  - Controls are Play/Pause, Step, and seek, with a 50–2,000 ms delay (default
    500). The last 5 segments stay in full text, and a table lists every pass.
  - Chunk choices are 1× and 2× the effective overlap, derived from the redactor
    because smaller chunks emit the same 8,192 characters per pass.
  - Each step is rendered as one HTML block, and nothing interactive is drawn
    while playing. Profiling showed per-element churn dominated the cost of a
    step, and a busy browser's stale widget values otherwise read as user edits
    that paused playback.
- **`stream_windows(on_window=...)` / `Redactor.detect_stream(on_window=...)`:** an
  observer that receives a `WindowTrace` for every detection pass. It reports
  prefix and buffer sizes, the planned and actual emit (showing boundary
  retreats), and pinned passes. It never changes output: a property test checks
  this, and nothing extra runs unless an observer is passed.
- `safestream_redactor.locate.LineTracker`: streaming `line:col` tracking shared by
  `detect`, SARIF, and the web UI.
- `detect` prints each finding as `file:line:col`, and JSON records carry `line`
  and `column`.
- **The CLI shows library warnings on stderr** as `safestream: warning: …`. The
  package logs through a `NullHandler`, so the CLI used to swallow them: an
  accepted unsafe overlap, a span longer than the overlap, and plugins that
  failed to load or were skipped.
- Config keys `use_gazetteer`, `use_ensemble`, `semantic_policy`, and `backend`,
  so every tier the library offers can be selected from a policy file.
- `RedactionPolicy` accepts a `str` `hmac_key` (UTF-8 encoded) and rejects an
  empty `mask_char`.

### Developer experience

- **The native crate builds as plain Rust.** `cargo build --no-default-features`
  drops PyO3 entirely (the bindings are the default `python` feature), so the
  scanners can be used and tested as a Rust library. New: Criterion throughput
  benchmarks (`cargo bench --no-default-features`), proptest property tests
  (arbitrary Unicode never panics; any chunking finds exactly the whole-text
  matches), a `rust` CI job (fmt, clippy for both builds, tests, bench build), and
  the native byte-identity job now runs on every CPython from 3.10 to 3.14.
  Production code may not `unwrap`, `expect` or `panic` (clippy-enforced).
- The extension's `detect()` is replaced by `scan_text()` / `scan_labeled_text()`,
  which return `None` for text the Python tier must handle. The runtime spec guard
  requires them, so an older wheel falls back to pure Python instead of diverging.

- `.pre-commit-config.yaml` (ruff pinned to the CI series, strict mypy, TOML/YAML
  checks), `.editorconfig`, and a pull-request template.
- The `dev` extra pins ruff to one minor series and adds `pyyaml`. Without it,
  `tests/test_ci_integrations.py` was *skipped in CI*, which is how the Action's
  broken default went unnoticed. That module now also runs the Action's scan step
  end to end.
- Property tests for masking and for streaming line/column tracking. Every fix
  above has a regression test that fails on the previous code.
- **Test isolation:** two in-process `--memory-limit` CLI tests put a real,
  irreversible RLIMIT_AS on the pytest process itself. Whether a later test then
  crashed the run with `MemoryError` depended on library versions. Those tests
  now stub the kernel call, and an autouse guard in `tests/conftest.py` fails any
  test that leaves the process's RLIMIT_AS changed.

## [0.4.0] - 2026-09-25

### Added

- **Compound-secret tier** (`detectors/entropy.py`, `CompoundSecretDetector`; on
  by default with the entropy tier). Closes the documented cause-#4 gap
  (`benchmarks/redactionbench/AUDIT.md`): a high-entropy secret carrying an
  *embedded strong special* (`! # $ % ^ & * ~`) — e.g. `devPass_pP0p18yO3n!vT8wZ`
  — that the base64 entropy candidate splits on and misses entirely. It fires
  only on a whitespace-free run whose strong special sits *between* two
  alphanumerics, with character-class diversity and an entropy floor, so URLs,
  hosts, e-mail addresses, file paths, and base64/hex blobs cannot trip it. Span
  length is bounded to `MAX_SPAN`, so the streaming/parallel equivalence
  guarantees and the audited locality constants are unchanged. Measured on
  RedactionBench (200 docs, streaming): mandatory recall 0.691 → 0.708, character
  precision 0.7525 → 0.7543 (up), no-mandatory-leak docs 0.125 → 0.135, with **0**
  new false positives on the 55-doc benign public-prose set.

- **Optional local ONNX NER tier** (`Redactor(use_onnx=True, ...)`, CLI `--onnx`,
  the `pip install safestream-redactor[onnx]` extra): an on-device
  token-classification model (BIO/IOB2) for the PERSON / ORG / LOC entities
  deterministic rules cannot catch — the same niche as the spaCy tier, but via a
  portable ONNX model run through `onnxruntime` with **no data egress** (CPU
  provider only; verified under the offline network guard). `onnxruntime`/`numpy`
  are imported lazily so the base install stays pure-Python. Three seams
  (tokenizer / inference backend / pure-Python BIO decoder) keep the logic
  testable without a model and let a Hugging Face tokenizer or custom runner plug
  in; it declares `StreamingRequirements` and pickles its config for the parallel
  scheduler, like the spaCy tier. Bring your own `.onnx` model + vocab — no model
  is bundled. See `docs/DETECTORS.md`.

- **Optional native (Rust) detection core** (`Redactor(backend="native")`, and the
  `pip install safestream-redactor[native]` extra): a compiled, **byte-identical**
  accelerator for the deterministic tier's finite-automaton patterns (12 credential
  patterns + SSN/IPv4/IPv6), run behind the existing detector seam. The base install
  stays pure-Python and dependency-free; `backend="python"` remains the default and
  the oracle, and `backend="native"`/`"auto"` fall back to Python when the extension
  is absent. Output is proven identical to the Python tier (differential + Hypothesis
  gate, including Unicode-digit parity); a runtime spec-guard falls back to Python if
  a version-skewed wheel is paired. Built and published as separate abi3 wheels by
  `.github/workflows/native-wheels.yml`. Measured whole-pipeline redaction gain
  1.4–1.7× (Amdahl-limited by the still-Python entropy/contextual tiers); see
  `docs/NATIVE_CORE.md`. `credit_card`/`phone` (evaluated on `fancy-regex`) and the
  entropy tier were measured and deliberately **left in Python** — the doc records
  why.

- **Explicit memory-budget admission control** (`safestream_redactor.memory_budget`,
  `--memory-limit`): run within a stated application memory budget (e.g.
  `--memory-limit 32MB`). The engine estimates the per-worker streaming working
  set, derives the worker count that keeps the aggregate under the budget, and
  **fails closed** with a structured `ResourceExhaustionError` (CLI exit code 3)
  rather than silently over-allocating or loading the whole file. Documented,
  with an honest working-set-vs-RSS distinction, in `docs/MEMORY_ARCHITECTURE.md`.
- **Detector streaming-requirements metadata** (`StreamingRequirements`): each
  detector declares its longest span and the left/right context it reads, and
  the engine derives the required overlap from the detectors actually in use
  (`engine.required_overlap`, `Redactor.min_safe_overlap`) instead of a single
  global constant. Shrinking the overlap below what the active tiers need now
  logs a boundary-coverage warning.
- **Local MCP server** (`safestream mcp-serve`, `safestream_redactor.mcp_server`):
  a stdlib-only, offline stdio JSON-RPC 2.0 Model Context Protocol server exposing
  `scan`, `redact`, `explain_detection`, `detectors`, and `health` tools.
  `scan`/`explain_detection` return finding metadata only — type, location,
  confidence, severity, detector — and **never the matched secret**. Documented
  in `docs/MCP.md`.
- **SARIF 2.1.0 output** for the CI gate (`detect --sarif`): content-free findings
  (severity-mapped levels, security-severity scores) for GitHub code scanning.
- **Pre-commit hook and GitHub Action** wrapping the secret gate
  (`.pre-commit-hooks.yaml`, `action.yml`); `detect` now accepts multiple input
  files so it works as a staged-file gate.
- **Severity classification** (`safestream_redactor.severity`): a shared,
  content-free four-level scale used by MCP and SARIF.
- **`.claude/` developer workflow**: an `add-a-detector` skill, a `detector-author`
  agent, and an `add-detector` command that walk a contributor through pattern
  design, boundary safety, hard-negative fixtures, and the CI gates.
- **Adversarial boundary test suite** (`tests/test_boundary_adversarial.py`):
  representative secrets split at every byte position and many chunk sizes,
  secret-at-byte-0 / secret-at-EOF, multi-entity boundary crossings, a PEM key
  split across dozens of chunks, multibyte-Unicode splits, and the documented
  entity-longer-than-overlap limitation.

### Fixed

- **Security: quadratic backtracking (ReDoS) in the default-on labeled-identifier
  tier.** Its separator `\s*[:=#\-.]?\s*` let the regex engine split a whitespace
  run every possible way, so a cue word followed by a long whitespace run cost
  O(n²): `"ssn" + 32K spaces` took ~19 s in one `detect()` call, and the REST API
  and MCP server (which detect over whole request bodies of up to 8 / 4 MiB) could
  be pinned for hours by a single request. The rewritten separator matches the
  same language in O(n) (8 ms for the same input).
- **Security: quadratic EMAIL scan.** `finditer` retried the local part from every
  word boundary of a long `a.a.a.…` run (1.3 s per 32K chars). A linear
  `@`-anchored scanner now yields exactly the matches `finditer` would
  (differential-tested); the pattern source, and so the native spec, is unchanged.
- **Line endings are preserved.** File input used universal newlines, silently
  rewriting `\r\n` and lone `\r` to `\n` in *unredacted* text (and writing
  `os.linesep` on Windows), while stdin preserved them — the same bytes redacted
  to different output by path. All paths now pass line endings through verbatim.
- **`--encoding` is honoured for stdin/stdout**, which previously used the
  locale's encoding regardless of the flag.
- The labeled-identifier tier emitted spans of unbounded length (12,001 chars
  observed) despite declaring `max_span=64` to the overlap sizing; values are now
  bounded to 64 chars, and its cue-distance guard subtracted the value length
  from the gap by mistake.
- The labeled card rule swallowed a trailing space or hyphen, so
  `card 4111 1111 1111 1111 key` became `card [REDACTED]key`; card values now end on a
  digit.
- `mypy` failed whenever the optional native wheel was installed.

- **Audited locality constants corrected and made self-checking**
  (`docs/FORMAL_MODEL.md`, `paper/ftnct09/`, `tests/test_formal_constants.py`).
  The default-on label-anchored identifier cascade reads a 96-character
  cue→value window, so the formal model's hand-traced `C_left = 48` /
  `C_right = 2` were stale for the shipped pipeline. The constants are now derived
  mechanically from the detectors' declared `StreamingRequirements`
  (`C_left = 96`, `C_right = 8`, `L_max = 8192`) and pinned by a regression test
  that fails if any future tier reads wider context, keeping the doc and paper in
  lockstep with the code. The equivalence guarantee is unaffected — the default
  overlap (8192) already dwarfs the corrected constants.

### Performance

- `resolve_overlaps` is O(n log n) (was O(n²)): 20,000 adjacent e-mails went from
  14.9 s to 0.25 s; on ordinary log windows it had been the single largest cost.
- The streaming engine coalesces small input chunks before a detection pass, so
  `redact_stream` over a line iterator no longer rescans the whole window per
  line (0.01 → 1.47 MB/s on ~100-char lines, now on par with 64 KiB chunks).
- CI's hard-corpus benchmark throughput: 0.12 → 1.74 MB/s. Output and
  precision/recall are identical before and after.

### Packaging & container

- Build backend bounded to `hatchling>=1.27,<2` (the PEP 639 metadata used here
  needs 1.27); `[native]` extra bounded to the lockstep `<0.5` series; Python 3.14
  classifier and CI job (the container's interpreter was never tested in CI).
- The sdist now contains only what pip needs (`src/`, `LICENSE`, metadata): 2.5 MB →
  100 KB; the paper PDF, datasets, images, tests and CI files are no longer published.
- The PyPI project page (`src/README_PYPI.md`) is rewritten around installing and using
  the package: every CLI command and its options, entity types, config file, exit codes
  and the Python API. It no longer advertises `pip install '…[native]'`, which fails
  because the native wheel has never been published.
- `publish.yml` now refuses to upload unless the release tag matches `__version__`,
  `twine check --strict` passes, and both the wheel and the sdist install into a clean
  environment and redact correctly. Release steps are documented in `docs/RELEASING.md`.
- Dockerfile: hash-locked build backend, pip-less runtime venv with precompiled
  bytecode (app layer ~11.8 MB → ~1 MB), numeric non-root `USER 10001:10001`,
  base image pinned by digest, bit-reproducible layers with `SOURCE_DATE_EPOCH`,
  allow-list `.dockerignore`. The documented `docker run -v "$PWD":/data` failed
  with *Permission denied* on Linux hosts; docs now pass `--user`.
- The Docker workflow smoke-tests the image before pushing; the native-wheel
  workflow now runs the byte-identity tests against the built wheel and gates
  publishing on them (they previously never ran in CI).


## [0.3.0] - 2026-08-16

### Added

- Complete project walkthrough (`docs/PROJECT_OVERVIEW.md`): what the project is, the
  layered architecture, and a per-file table of what every module does and why it exists.
- Measured benchmark results and an honest competitor comparison under `research/`:
  accuracy/throughput on the clean and adversarial synthetic corpora and a constant-memory
  scaling curve (all with full environment metadata in `research/results/raw/`), plus a
  documented capability matrix vs. 10 existing systems (Presidio, Philter, Piiranha,
  GLiNER, Grepture, Private AI, AWS Comprehend, Google DLP, Microsoft Purview, Tonic AI)
  with a `benchmark-report.md` and `competitive-analysis.md`. Competitor rows are labelled
  Documented (not benchmarked); only SafeStream's numbers are Measured.
- Optional local REST API (`safestream_redactor.api`, `safestream serve`): a
  standard-library-only (`http.server`) transport adapter around the same
  `Redactor` — no new runtime dependency. Routes: `GET /health`, `GET /version`,
  `GET /detectors`, `POST /redact`, `POST /scan`. Binds to loopback by default,
  never logs request bodies, rejects oversized bodies with `413`, and keeps
  `/scan` content-free (offsets + types, never the matched text). Documented in
  `docs/rest-api.md`. Added `Redactor.detector_names` for introspection.
- Architecture diagram sources organised under `docs/architecture/` (Mermaid +
  PlantUML), recreated from the system-design document and validated against the
  implementation. The class model was corrected to match the real `EntityType`
  enum, `Detection` fields, and `RedactionStats`; a REST API diagram was added.
- Formal model document (`docs/FORMAL_MODEL.md`): definitions, the two locality
  assumptions with their audited constants, and Theorems 1–3 (streaming equivalence,
  parallel byte-identity with safe fallback, constant memory) with proofs mapped to the
  code that discharges each obligation.
- Learned confidence calibration (`safestream_redactor.calibration.Calibrator`): a
  dependency-free logistic model that maps a detection's local features to a calibrated
  probability, so `min_confidence` acts on comparable probabilities across tiers. Wire it
  in via `Redactor(calibrator=…)` or a `[calibration] model = "…"` config section; it is
  a per-detection function of local features, so it preserves the streaming/parallel
  equivalence guarantees. Train and evaluate one with `benchmarks/calibrate.py`
  (Brier score, expected calibration error, and a per-tier ablation).
- Evaluation harness upgrades (`benchmarks/evaluate.py`): 95% bootstrap confidence
  intervals (`--bootstrap`), a paired-bootstrap significance test between two systems
  (`--compare`), baseline adapters behind one common interface
  (`--system {safestream,regex,presidio,scrubadub,gitleaks}`), CoNLL-2003 and
  Presidio-research-dataset loaders (`--conll` / `--presidio-json`), and per-type
  error analysis (`--errors`).
- Scaling-proof scripts: `benchmarks/scale_memory.py` (peak-memory-vs-size curve for
  Theorem 3) and `benchmarks/parallel_speedup.py` (speedup vs. worker count with a
  byte-identity assertion at every count for Theorem 2).

### Changed

- **Default streaming overlap raised from 4096 to 8192 characters.** Every detector now
  emits spans no longer than the overlap, so the premise of the streaming-equivalence
  theorem (`overlap >= L_max`) holds unconditionally at the default configuration. The
  private-key pattern's key-type fields and body are bounded so its widest possible span
  is exactly 8192, and the entropy candidate is capped at 8192 (a longer high-entropy run
  is redacted as consecutive ≤8192 spans rather than one unbounded span). Detection output
  is unchanged for every run up to the overlap; a differential test pins this.

## [0.2.0] - 2026-08-15

### Added

- `aws_secret` detection: a precise, high-confidence label pattern for the 40-char AWS
  Secret Access Key behind an `aws … secret … key` cue. Only the secret value is
  redacted (the label stays readable), and the specific label beats the weaker
  entropy-tier catch it previously relied on.
- Ready-to-use example policy (`examples/policy.toml`): enables the NER tier and ships
  label-anchored custom patterns for identifiers with no universal format — passport,
  driver licence, bank account, routing number, employee ID, Slack user ID, and date of
  birth — each documented inline. Run with `--config examples/policy.toml`.
- README "Detection accuracy & limitations" section: why 100% recall+precision is
  unattainable for free-text PII, why files saturated with `test`/`sample`/`example`
  markers under-detect (contextual suppression, by design), and the three recall levers
  (lower `min_confidence`, enable NER, add custom patterns).
- Intra-file parallel redaction (`safestream_redactor.parallel`): a single large
  file is split into character-aligned byte ranges and redacted across processes,
  with output **byte-identical** to the sequential pass for entities within the
  overlap guarantee. Enable it with `Redactor.redact_file(..., workers=N)` or
  `safestream redact big.log -o out.log --workers N`. A seam cross-check makes
  character loss or duplication at a range boundary structurally impossible: any
  disagreement transparently falls back to the sequential pass, as do small files
  and encodings that cannot be split safely. Measured ~3.7× on 4 cores; see
  `docs/adr/0001-intra-file-parallelism.md` for the design and equivalence
  argument.
- `url_credentials` detection: passwords embedded in connection-string URLs
  (`postgres://user:PASS@host`); only the password is redacted so the DSN stays
  readable.
- `openai_key` and `anthropic_key` credential detection.
- Run statistics and reports: `Redactor.redact_file` returns `RedactionStats`
  (per-type counts, characters in/out), `redact_stream` can accumulate the same, and
  the scheduler carries per-file counts. CLI: `redact --stats` prints a summary,
  `redact --report FILE` writes a JSON run report containing only counts and sizes —
  never matched text.
- `detect --fail-on-detect`: exit status 1 when anything is detected, for CI and
  pre-commit secret gates.
- Structured logging throughout (null handler by default); detector plugins that fail
  to load now emit a warning instead of disappearing silently.
- Repository audit (`docs/AUDIT.md`) and improvement roadmap (`docs/ROADMAP.md`).
- Security policy (`SECURITY.md`) with an explicit threat model, Dependabot updates,
  a `pip-audit` CI job, and macOS/Windows CI legs.

- Property-based tests (Hypothesis) for the streaming-equals-whole-text invariant and
  overlap-resolution contract; a 95% coverage gate; and a CI job that regenerates the
  seeded benchmark corpora and fails if precision/recall fall below fixed floors.
- Container publishing: releases build multi-arch (amd64/arm64) images to GHCR with an
  SBOM and provenance attestations; the Dockerfile carries OCI metadata labels.

- `benchmarks/evaluate.py`: an accuracy harness that scores against an independent,
  externally-labeled corpus (per-type + micro-averaged P/R/F1, label mapping),
  separating real accuracy measurement from the synthetic regression fixture.
- `--encoding` flag for non-UTF-8 sources; a new `init-config` command that writes a
  documented, schema-validated starter policy; and per-file progress reporting for
  directory redaction (live on an interactive terminal, via a `progress` callback on
  `redact_tree`).

### Security

- Corrected the offline-guard claims: it is best-effort in-process egress prevention,
  not a boundary that makes data "provably never leave the machine" (README, module
  docstring, and audit updated to match `SECURITY.md`).
- Pseudonymization token widened from 40 to 64 bits (configurable 8–64) to avoid
  collisions on large corpora, with explicit documentation that deterministic keyed
  pseudonyms are re-identifiable by the key holder — not anonymization.
- Policy config now fails closed: an unknown TOML section or key is rejected with a
  suggestion instead of silently falling back to defaults (which could ship unredacted
  output).
- The private-key pattern body is length-bounded, so a `BEGIN`-without-`END` marker
  followed by a large base64 run can no longer trigger a pathological long scan.
- Undecodable input bytes are surfaced: replacement characters are counted in the run
  report and the CLI warns, since bytes replaced with U+FFFD are content no detector
  scanned. Output writes for the stdin→file path are now atomic too.

### Changed

- Deterministic-tier patterns are prefiltered by guaranteed anchor literals: windows
  that cannot contain a match skip the regex entirely (~25× faster on digit-free
  prose, ~1.7× on digit-heavy logs, identical output — enforced by a differential
  test).
- The IPv4 pattern now uses a cheap shape regex plus an `ipv4_ok` validator instead of
  an inline octet alternation, cutting the IPv4 scan roughly in half on IP-dense text.
  A differential test pins the shape+validator combination to exactly the matches the
  old alternation accepted (including rejection of leading-zero octets like `01`).

### Fixed

- Labelled passwords containing special characters (`@ ! # $ % ^ & *`) were truncated at
  the first special char, dropping them below the 12-char minimum so they went
  undetected. The generic `key/secret/token/password = value` value class now includes
  common password specials, so a value like `P@ssw0rd-123!` is captured whole. Safe
  because the match is still gated by an explicit label followed by `:` or `=`.
- The in-process (single-worker) path of `redact_tree` installed the offline network
  guard in the **caller's** process and never removed it, silently patching a library
  user's sockets for the rest of the process. The guard is now scoped to the run and
  a pre-existing guard installed by the caller is left untouched.
- `redact_file` writes atomically (temp file + rename): a crash can no longer leave a
  partially redacted file that looks complete, and previous output survives failures.
  Redacting a file onto itself is now rejected with an error.
- The NER detector pickles as configuration only (model name + confidence) and reloads
  its model in each worker process, so bulk directory redaction with `use_ner=True` no
  longer serializes a large spaCy model across process boundaries.

## [0.1.0] - 2026-07-25

### Added

- Initial release: constant-memory streaming redaction engine with overlap windows,
  deterministic regex+validator tier, high-entropy secret tier, optional spaCy NER
  tier, contextual boost/suppress scoring, redaction policies (replace, mask,
  HMAC pseudonymize, per-type overrides), TOML policy files, CLI with stdin/stdout
  streaming, RAM-aware parallel directory scheduler, offline network guard, detector
  plugin entry points, Docker image, and reproducible benchmarks against Presidio.
