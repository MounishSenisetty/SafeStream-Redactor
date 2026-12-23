"""Build the credential development set (objective 4): code lines from pinned
open-source repositories that are *not* in CredData, so thresholds can be tuned
without touching the frozen CredData test set.

    python -m benchmarks.credential_dev.build --repos-dir /tmp/devrepos \
        --out benchmarks/data/credential_dev/dev.jsonl

Candidates mirror how CredData was built (lines a keyword scanner proposes):
  * negatives: lines with a credential keyword, or a long high-entropy-looking
    run, taken as-is. Public projects' keyword lines are almost all
    non-credentials, placeholders or test values, which CredData also counts as
    gold-free (labels F and X). This is an assumption, not a manual label.
  * positives: a disjoint random 30% of the keyed assignment lines
    (``password = "..."``, ``api_key: ...``) get their value replaced; the
    replaced value is the gold span. Half the planted values are handmade shapes
    (words, digits, a special: ``Summer2020!``, ``prod-db-secret``) and half
    generated ones (random tokens, hex, base64, vendor prefixes). All are then
    obfuscated the way CredData's builder obfuscates real values: every letter
    and digit becomes a random one of the same class, everything else is kept.
    (Round 2. Round 1 planted generated values only, and predicted almost no
    recall loss where CredData showed 0.21.)
Deterministic for a given repos-dir and seed; repository commits are recorded.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import string
import subprocess
from pathlib import Path

REPOS = json.loads((Path(__file__).with_name("repos.json")).read_text())
EXTS = {
    ".py",
    ".go",
    ".java",
    ".js",
    ".ts",
    ".rb",
    ".php",
    ".yml",
    ".yaml",
    ".json",
    ".env",
    ".properties",
    ".xml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".md",
    ".tf",
    ".hcl",
    ".kt",
    ".cs",
    ".sql",
    ".tpl",
    ".tmpl",
    ".html",
    ".txt",
}
KEYWORD = re.compile(
    r"(?i)pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|credential"
    r"|private[_-]?key|client[_-]?id|session"
)
RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
ASSIGN = re.compile(
    r"(?i)(?P<key>[\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey"
    r"|access[_-]?key|credential|private[_-]?key)[\w.-]*)['\"]?\s*(?::=|=>|[:=])\s*"
    r"(?P<q>['\"]?)(?P<val>[^\s'\",;)}\]]{1,200})(?P=q)"
)
HASHED = re.compile(r"(?i)hash|digest|sha\d*|checksum|fingerprint|md5")
B62 = string.ascii_letters + string.digits
SPECIAL = "!#$%&*+-_.@^~"


_KEYWORD_IN_VALUE = re.compile(r"(?i)api|key|pass|pw[d\b]")
_REPEAT = re.compile(r"(\w)\1{3,}")


def obfuscate(value: str, rng: random.Random) -> str:
    """Replace each letter and digit by a random one of the same class, keeping
    every other character, as CredData's builder does to real values
    (``obfuscate_creds.py``); hex stays hex. Redrawn while the result holds a
    credential keyword or a run of four equal characters, as there."""
    hex_lower = bool(re.fullmatch(r"[0-9a-f]+", value))
    lower = "abcdef" if hex_lower else string.ascii_lowercase
    while True:
        out = "".join(
            rng.choice(lower)
            if c in string.ascii_lowercase
            else rng.choice(string.ascii_uppercase)
            if c in string.ascii_uppercase
            else rng.choice(string.digits)
            if c in string.digits
            else c
            for c in value
        )
        if not _KEYWORD_IN_VALUE.search(out) and not _REPEAT.search(out):
            return out


def human_value(rng: random.Random, vocab: list[str]) -> str:
    """A value a person would write: words, digits and a special, in the shapes
    of passwords and handmade tokens (``Summer2020!``, ``prod-db-secret``)."""
    words = [rng.choice(vocab) for _ in range(rng.randint(1, 3))]
    style = rng.choice(["pascal", "lower", "joined", "camel", "upper"])
    if style == "pascal":
        core = "".join(w.capitalize() for w in words)
    elif style == "camel":
        core = words[0] + "".join(w.capitalize() for w in words[1:])
    elif style == "joined":
        core = rng.choice("-_.").join(words)
    elif style == "upper":
        core = "_".join(w.upper() for w in words)
    else:
        core = "".join(words)
    if rng.random() < 0.6:
        core += str(rng.randint(0, 9999))
    if rng.random() < 0.3:
        core += rng.choice("!@#$%*")
    return core


def secret(rng: random.Random, vocab: list[str] | None = None) -> str:
    """Half handmade values, half generated ones, then obfuscated the CredData way."""
    if vocab and rng.random() < 0.5:
        return obfuscate(human_value(rng, vocab), rng)
    return obfuscate(generated(rng), rng)


def generated(rng: random.Random) -> str:
    kind = rng.choice(["password", "password", "token", "token", "hex", "prefixed", "b64"])
    if kind == "password":
        n = rng.randint(8, 18)
        return "".join(rng.choice(B62 + SPECIAL) for _ in range(n))
    if kind == "token":
        return "".join(rng.choice(B62) for _ in range(rng.randint(20, 44)))
    if kind == "hex":
        return "".join(rng.choice("0123456789abcdef") for _ in range(rng.choice([32, 40, 64])))
    if kind == "b64":
        return "".join(rng.choice(B62 + "+/") for _ in range(rng.choice([24, 32, 44]))) + "="
    prefix = rng.choice(["AKIA", "ghp_", "xoxb-", "sk_live_", "glpat-", "AIza"])
    body = "".join(
        rng.choice(string.ascii_uppercase + string.digits if prefix == "AKIA" else B62)
        for _ in range(16 if prefix == "AKIA" else 32)
    )
    return prefix + body


def lines(repos_dir: Path):
    for name in REPOS:
        root = repos_dir / name.replace("/", "_")
        for p in sorted(root.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in EXTS or ".git" in p.parts:
                continue
            if any(s in p.name for s in (".min.", "lock", "package-lock")):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for i, line in enumerate(text.split("\n"), 1):
                if 0 < len(line) <= 400 and (KEYWORD.search(line) or RUN.search(line)):
                    yield name, f"{p.relative_to(root)}:{i}", line


def build(repos_dir: Path, seed: int) -> tuple[list[dict], dict]:
    rng = random.Random(seed)
    docs, seen = [], set()
    all_lines = list(lines(repos_dir))
    counts: dict[str, int] = {}
    for _, _, line in all_lines:
        for w in re.findall(r"[a-z]{3,10}", line):
            counts[w] = counts.get(w, 0) + 1
    vocab = sorted(counts, key=lambda w: (-counts[w], w))[:3000]
    for repo, where, line in all_lines:
        if line.strip() in seen:  # dedupe boilerplate repeated across files
            continue
        seen.add(line.strip())
        m = ASSIGN.search(line)
        # a hash or digest of a secret is not the secret: never plant one there
        if m and HASHED.search(m.group("key")):
            m = None
        if m and rng.random() < 0.3:
            value = secret(rng, vocab)
            a = m.start("val")
            text = line[:a] + value + line[m.end("val") :]
            docs.append(
                {
                    "id": f"{repo}:{where}",
                    "repo": repo,
                    "text": text,
                    "spans": [[a, a + len(value)]],
                }
            )
        else:
            docs.append({"id": f"{repo}:{where}", "repo": repo, "text": line, "spans": []})
    commits = {
        n: subprocess.run(
            ["git", "-C", str(repos_dir / n.replace("/", "_")), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
        ).stdout.strip()
        for n in REPOS
    }
    return docs, commits


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repos-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=20261219)
    a = ap.parse_args()
    docs, commits = build(a.repos_dir, a.seed)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w", encoding="utf-8") as fh:
        for d in docs:
            fh.write(json.dumps(d) + "\n")
    meta = {
        "seed": a.seed,
        "commits": commits,
        "n_docs": len(docs),
        "n_positive": sum(bool(d["spans"]) for d in docs),
    }
    a.out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
