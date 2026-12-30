#!/bin/sh
# Host test runner (no board needed): logic + config + fuzz under
# ASan/UBSan, static invariants, portal JS syntax via node if present.
# Exit non-zero if any hard check fails. WARN lines from test_static.py
# are report-only (unpinned v1.2.0 symbol names) and do not fail the run.
set -u
cd "$(dirname "$0")/.." || exit 1
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
fail=0
for t in logic config fuzz replay; do
    echo "== test_$t =="
    if gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
            -I main "host_tests/test_$t.c" main/logic.c -o "$OUT/test_$t" \
            && "$OUT/test_$t"; then
        echo "PASS test_$t"
    else
        echo "FAIL test_$t"; fail=1
    fi
done
echo "== test_static =="
python3 host_tests/test_static.py || fail=1
echo "== portal JS syntax =="
if command -v node >/dev/null 2>&1; then
    python3 - "$OUT/portal.js" <<'PY'
import pathlib, re, sys
html = pathlib.Path("main/portal.html").read_text()
scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
assert scripts, "no inline <script> in portal.html"
pathlib.Path(sys.argv[1]).write_text("\n".join(scripts))
print(f"extracted {len(scripts)} script block(s), {sum(len(s) for s in scripts)} chars")
PY
    if node --check "$OUT/portal.js"; then
        echo "PASS portal JS syntax (node --check)"
    else
        echo "FAIL portal JS syntax"; fail=1
    fi
else
    echo "WARN node not found, portal JS syntax not checked"
fi
[ "$fail" -eq 0 ] && echo "HOST TESTS: ALL PASS" || echo "HOST TESTS: FAILURES (see above)"
exit "$fail"
