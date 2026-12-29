# GForge (Python) Plan

Current goal: a faithful Python port of [GForge][upstream] — a minimal installer
for secure global Git hooks, with the same detection engine.

## MVP

1. Command entry point (`gforge` console script) — Done
2. Detect Git, platform, shell, and home directory — Done
3. Create a GForge-owned hooks directory — Done
4. Install the pre-commit secret firewall — Done
5. Configure global `core.hooksPath` — Done
6. `verify`, `update`, and `uninstall` commands — Done
7. Tests for repeated runs and safe uninstall — Done

## Commands

```bash
gforge install
gforge verify
gforge update
gforge uninstall
```

## Safety Requirements

- Re-running install must be safe.
- Verify must be read-only.
- Uninstall must remove only GForge-owned files/config.
- Git config changes must be backed up or clearly reversible.
- Hooks must avoid exposing secrets in logs.
- The scanner must fail **closed**: if it cannot run, the commit is blocked.

## Detection Engine

The pre-commit hook delegates to a self-contained Python scanner
(`src/gforge/scanner.py`, installed as `~/.gforge/hooks/gforge_scan.py`):

- `.env` cross-reference (values from git-ignored `.env` files matched verbatim).
- Provider rules (AWS, GitHub, Google, Slack, Stripe, npm, PyPI, private keys, JWTs, …).
- Generic credential keyword=value detection (catches `DB_PASS=…`).
- Shannon-entropy detection for unnamed secrets (skips SHAs/UUIDs/lockfiles/paths).
- Secret-file rules (`.env`, `id_rsa`, `*.p12`, keystores, …; templates allowed).
- Allowlist via `.gforgeignore` and inline `gforge:allow`.
- Optional gitleaks pass merged in when the binary is present.
- Redacted output (never prints matched values).

## Detection False Positives

GForge blocked commits that held no secret in eight real projects, and twice the
commit then went through with `--no-verify`. Each fix below is generic: text is
ignored only when it reads as a name, a reference or a placeholder, so a random
string still blocks.

1. `gforge:allow` also applies to the `.env` cross-reference.
2. Public values in `.env` (host names, plain URLs, model names) are not secrets,
   and a short word-like value must match as a whole word.
3. The `.env` cross-reference reports every matching line, not only the first.
4. The keyword rule ignores subscripts, type annotations, collections, prose, UI
   labels and `fetch` credential modes, and checks every keyword on a line.
5. `name=VALUE` made of names is not a high-entropy string.
6. Nor are URLs, paths and file names made of words, or embedded images.
7. `user:password@host` with a variable or placeholder password is not a leak.

How it is checked: a failing test first for each fix; a random-secret detection
test that must not regress; rules tuned on the affected projects only, then
confirmed once on projects not looked at while tuning.

Not changed: the hook scans whole staged files, not only the changed lines.

## Port Status

| Upstream module | Python module | State |
| --- | --- | --- |
| `src/cli.js` | `src/gforge/cli.py` | Done |
| `src/environment.js` | `src/gforge/environment.py` | Done |
| `src/git-config.js` | `src/gforge/git_config.py` | Done |
| `src/hooks.js` | `src/gforge/hooks.py` | Done |
| `src/installer.js` | `src/gforge/installer.py` | Done |
| `src/metadata.js` | `src/gforge/metadata.py` | Done |
| `src/npm-update.js` | `src/gforge/pypi_update.py` | Done (pip/PyPI) |
| `src/scanner.js` | `src/gforge/scanner.py` | Done |
| `src/verify.js` | `src/gforge/verify.py` | Done |
| `scripts/postinstall.js` | — | Not portable; replaced by explicit `gforge install` |

## Next Work

1. Publish to PyPI and validate `pipx install gforge` end to end.
2. Add CI across macOS / Linux / Windows and Python 3.9–3.13. Done (GitHub Actions).
3. Track upstream releases and carry detection changes across in both directions.
4. Consider: configurable rule packs, per-org shared allowlists, secret history scan.

[upstream]: https://github.com/psspl-gaurang/gforge
