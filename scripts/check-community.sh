#!/usr/bin/env bash
# Community-file hygiene: the files a first-time visitor meets before any code.
#
# They rot silently — a renamed section, a broken relative link, a translation
# that is only half there. This script is cheap enough to run on every push and
# catches exactly that.
set -uo pipefail

fail=0
say() { printf '%s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 1

# 1) Every document that promises three languages ships all three.
docs=(CONTRIBUTING CODE_OF_CONDUCT SECURITY)
for d in "${docs[@]}"; do
  [ -f "$d.md" ] || bad "missing $d.md"
  for lang in id zh; do
    [ -f "docs/i18n/$d.$lang.md" ] || bad "missing docs/i18n/$d.$lang.md"
  done
done

# 2) Each translation links back to the canonical English document.
for d in "${docs[@]}"; do
  for lang in id zh; do
    f="docs/i18n/$d.$lang.md"
    [ -f "$f" ] || continue
    grep -q "\.\./\.\./$d.md" "$f" || bad "$f does not link back to $d.md"
  done
done

# 3) Issue forms are valid YAML with the keys GitHub requires.
python3 - <<'PY' || fail=1
import sys, pathlib
try:
    import yaml
except ImportError:
    print("SKIP: PyYAML not installed, issue form schema not checked")
    sys.exit(0)
ok = True
for p in sorted(pathlib.Path(".github/ISSUE_TEMPLATE").glob("*.yml")):
    try:
        doc = yaml.safe_load(p.read_text())
    except Exception as e:
        print(f"FAIL: {p}: invalid YAML: {e}"); ok = False; continue
    if p.name == "config.yml":
        continue
    for key in ("name", "description", "body"):
        if key not in doc:
            print(f"FAIL: {p}: missing '{key}'"); ok = False
    ids = [b.get("id") for b in doc.get("body", []) if b.get("id")]
    if len(ids) != len(set(ids)):
        print(f"FAIL: {p}: duplicate field ids"); ok = False
    # A language chooser in every form: this project asks people to write in the
    # language they are comfortable with, so the form must record it.
    if "language" not in ids:
        print(f"FAIL: {p}: no language field"); ok = False
sys.exit(0 if ok else 1)
PY

# 4) Templates advertise the three languages.
grep -q "Bahasa Indonesia" .github/PULL_REQUEST_TEMPLATE.md || bad "PR template has no Indonesian"
grep -q "中文" .github/PULL_REQUEST_TEMPLATE.md || bad "PR template has no Chinese"
grep -q "中文" .github/ISSUE_TEMPLATE/bug_report.yml || bad "bug form has no Chinese"

# 5) No unresolved placeholders anywhere in the community files.
if grep -rn "TODO\|FIXME\|<your-name>\|PLACEHOLDER" \
    CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md \
    .github/ISSUE_TEMPLATE .github/PULL_REQUEST_TEMPLATE.md 2>/dev/null | grep -v "no placeholders"; then
  bad "unresolved placeholder in community files"
fi

if [ "$fail" -eq 0 ]; then
  say "community: clean"
fi
exit "$fail"
