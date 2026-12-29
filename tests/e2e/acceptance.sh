#!/usr/bin/env bash
#
# End-to-end acceptance run against a built wheel.
#
#   usage: tests/e2e/acceptance.sh dist/gforge_python-<version>-py3-none-any.whl
#
# Everything happens in a throwaway HOME with its own GIT_CONFIG_GLOBAL, so the
# real global git configuration is never touched. This exercises what the unit
# tests deliberately inject around: the actual hook firing inside a real `git
# commit`, the installed scanner running standalone, fail-closed behaviour, and
# uninstall restoring a pre-existing core.hooksPath.
set -uo pipefail

WHEEL="${1:-}"
if [ -z "$WHEEL" ] || [ ! -f "$WHEEL" ]; then
  echo "usage: $0 <path-to-wheel>" >&2
  exit 2
fi
WHEEL="$(cd "$(dirname "$WHEEL")" && pwd)/$(basename "$WHEEL")"
PASS=0
FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
check(){ if [ "$1" = "0" ]; then ok "$2"; else bad "$2"; fi }

SB=$(mktemp -d)
export HOME="$SB/home"
export USERPROFILE="$SB/home"
export GIT_CONFIG_GLOBAL="$SB/home/.gitconfig"
export GFORGE_NO_SELF_UPDATE=1
export GFORGE_AUTO_UPDATE=0
mkdir -p "$HOME"

echo "=== clean venv install from $(basename "$WHEEL") ==="
python -m venv "$SB/v" >/dev/null
PY="$SB/v/Scripts/python.exe"
[ -x "$PY" ] || PY="$SB/v/bin/python"
"$PY" -m pip install -q --no-cache-dir "$WHEEL" || { echo "install failed"; exit 1; }
GF=$(dirname "$PY")/gforge
echo "version: $("$GF" version)"

# A pre-existing foreign hooks path, so we can prove uninstall restores it.
git config --global core.hooksPath "$SB/pre-existing-hooks"

echo
echo "=== install / verify ==="
"$GF" install >/dev/null 2>&1; check $? "install exits 0"
"$GF" verify >"$SB/verify.out" 2>&1; check $? "verify exits 0"
if grep -q "FAIL" "$SB/verify.out"; then bad "verify has no FAIL rows"; else ok "verify has no FAIL rows"; fi
"$GF" install 2>&1 | grep -q "core.hooksPath" && ok "install is idempotent (re-run ok)" || bad "install re-run"

REPO="$SB/repo"
mkdir -p "$REPO" && cd "$REPO"
git init -q .
git config user.email t@e.com
git config user.name T
git commit -q --allow-empty -m root

# try_commit <label> <expect: block|allow> ; staged files already added
try_commit() {
  local label="$1" expect="$2"
  if git commit -q -m "$label" >"$SB/out.log" 2>&1; then
    got=allow
  else
    got=block
  fi
  cat "$SB/out.log" >> "$SB/all_hook_output.log"
  if [ "$got" = "$expect" ]; then ok "$label ($expect)"; else bad "$label (expected $expect, got $got)"; fi
  git reset -q HEAD -- . 2>/dev/null
  git checkout -q -- . 2>/dev/null
}

echo
echo "=== detection: must BLOCK ==="
printf 'DB_PASSWORD=S3cr3t-Value-123\n' > gen.txt && git add gen.txt
try_commit "generic credential assignment" block

printf 'key = "AKIAIOSFODNN7EXAMPLE"\n' > aws.py && git add aws.py
try_commit "AWS access key id" block

printf 'GITHUB_TOKEN=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' > tok.txt && git add tok.txt
try_commit "GitHub PAT" block

printf 'x = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n' > ent.py && git add ent.py
try_commit "high-entropy base64 secret" block

printf 'SECRET=abc\n' > .env && git add -f .env
try_commit "committing a .env file" block

printf -- '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n' > id_rsa && git add -f id_rsa
try_commit "private key material" block

echo
echo "=== low noise: must ALLOW ==="
printf 'import os\npassword = os.environ["DB_PASSWORD"]\n' > good.py && git add good.py
try_commit "env-var reference" allow

printf 'auth = f"Bearer {token}"\n' > fstr.py && git add fstr.py
try_commit "f-string interpolation" allow

printf 'DB_PASSWORD=S3cr3t-Value-123 # gforge:allow\n' > inline.txt && git add inline.txt
try_commit "inline gforge:allow" allow

printf 'SECRET=your-value-here\n' > .env.example && git add .env.example
try_commit "env template with placeholder" allow

printf 'from src.components.dashboard.AgentCallVolumeChart import x\n' > imp.py && git add imp.py
try_commit "long import path (not entropy)" allow

echo
echo "=== .gforgeignore allowlist ==="
printf 'fixtures/\n' > .gforgeignore
mkdir -p fixtures
printf 'DB_PASSWORD=S3cr3t-Value-123\n' > fixtures/creds.txt
git add .gforgeignore fixtures/creds.txt
try_commit "path allowlisted by .gforgeignore" allow

echo
echo "=== .env cross-reference ==="
printf 'API_TOKEN=zz9-real-token-value-8842\n' > .env
printf '.env\n' > .gitignore
git add .gitignore && git commit -q -m gitignore
printf 'TOKEN = "zz9-real-token-value-8842"\n' > leak.py && git add leak.py
try_commit "value copied out of .env" block

echo
echo "=== redaction: no secret value in any hook output ==="
LEAKED=0
for v in "S3cr3t-Value-123" "AKIAIOSFODNN7EXAMPLE" "wJalrXUtnFEMI" "zz9-real-token-value-8842" "ghp_aaaaaaaa"; do
  if grep -q "$v" "$SB/all_hook_output.log"; then echo "    leaked: $v"; LEAKED=1; fi
done
check $LEAKED "no matched value ever printed"

echo
echo "=== bypass and clean commit ==="
printf 'DB_PASSWORD=S3cr3t-Value-123\n' > bypass.txt && git add bypass.txt
git commit -q --no-verify -m bypass >/dev/null 2>&1
check $? "git commit --no-verify bypasses (documented)"
git reset -q --hard HEAD >/dev/null 2>&1
printf 'print("hello")\n' > app.py && git add app.py
git commit -q -m clean >/dev/null 2>&1
check $? "clean change commits normally"

echo
echo "=== standalone scanner (no gforge on sys.path) ==="
BARE="$SB/bare"
python -m venv "$BARE" >/dev/null
BPY="$BARE/Scripts/python.exe"; [ -x "$BPY" ] || BPY="$BARE/bin/python"
"$BPY" -c "import gforge" 2>/dev/null && bad "bare venv unexpectedly has gforge" || ok "bare venv has no gforge"
printf 'DB_PASSWORD=S3cr3t-Value-123\n' > standalone.txt && git add standalone.txt
"$BPY" "$HOME/.gforge/hooks/gforge_scan.py" pre-commit >"$SB/bare.log" 2>&1
if [ $? -ne 0 ] && grep -q "COMMIT BLOCKED" "$SB/bare.log"; then
  ok "installed scanner runs standalone under an unrelated interpreter"
else
  bad "standalone scanner run"
fi
git reset -q HEAD -- . ; rm -f standalone.txt

echo
echo "=== fail closed ==="
cp "$HOME/.gforge/hooks/gforge_scan.py" "$SB/scanner.bak"
printf 'syntax ( error\n' > "$HOME/.gforge/hooks/gforge_scan.py"
printf 'harmless = 1\n' > ok.py && git add ok.py
git commit -q -m "should still be blocked" >/dev/null 2>&1
if [ $? -ne 0 ]; then ok "a broken scanner blocks the commit (fails closed)"; else bad "fail-closed"; fi
cp "$SB/scanner.bak" "$HOME/.gforge/hooks/gforge_scan.py"
git reset -q HEAD -- .

echo
echo "=== verify detects tampering ==="
printf '# stale\n' > "$HOME/.gforge/hooks/gforge_scan.py"
"$GF" verify >"$SB/v2.out" 2>&1
grep -q "stale or modified" "$SB/v2.out"; check $? "verify reports a stale/modified engine"
"$GF" update >/dev/null 2>&1
"$GF" verify >"$SB/v3.out" 2>&1; check $? "update repairs it, verify passes again"

echo
echo "=== self-update ==="
# Really upgrade through the `gforge` launcher: Windows locks a running .exe, so
# replacing it used to fail halfway and leave no working gforge. The installed
# metadata is relabelled 0.0.1 and pip is made to reinstall the wheel under test.
WANT=$("$GF" version)
"$PY" - <<'PYEOF'
import importlib.metadata as m, re
meta = next(f for f in m.files("gforge-python") if f.name == "METADATA").locate()
text = meta.read_text(encoding="utf-8")
meta.write_text(re.sub(r"(?m)^Version: .*$", "Version: 0.0.1", text, count=1), encoding="utf-8")
PYEOF
"$GF" version | grep -q "0\.0\.1"; check $? "an older gforge is installed"
WHEEL_DIR=$(dirname "$WHEEL")
WHEEL_DIR=$(cygpath -m "$WHEEL_DIR" 2>/dev/null || printf '%s' "$WHEEL_DIR")
env -u GFORGE_NO_SELF_UPDATE PIP_FORCE_REINSTALL=1 PIP_NO_INDEX=1 PIP_FIND_LINKS="$WHEEL_DIR" "$GF" update >"$SB/up.out" 2>&1
check $? "gforge update exits 0"
if [ "$("$GF" version 2>&1)" = "$WANT" ]; then ok "gforge update installs the newer version"; else bad "gforge update installs the newer version"; cat "$SB/up.out"; fi
"$GF" verify >/dev/null 2>&1; check $? "verify passes after the upgrade"

echo
echo "=== uninstall ==="
cd "$SB"
"$GF" uninstall >"$SB/un.out" 2>&1; check $? "uninstall exits 0"
restored=$(git config --global --get core.hooksPath 2>/dev/null || echo "")
norm() { cygpath -m "$1" 2>/dev/null || printf '%s' "$1"; }
if [ -n "$restored" ] && [ "$(norm "$restored")" = "$(norm "$SB/pre-existing-hooks")" ]; then
  ok "uninstall restored the pre-existing core.hooksPath"
else
  bad "uninstall restore (got '$restored', wanted '$(norm "$SB/pre-existing-hooks")')"
fi
if [ -d "$HOME/.gforge" ]; then bad "~/.gforge removed"; else ok "~/.gforge fully removed"; fi

echo
echo "==================================================="
echo "  PASSED: $PASS    FAILED: $FAIL"
echo "==================================================="
[ "$FAIL" -eq 0 ]
