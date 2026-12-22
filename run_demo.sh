#!/usr/bin/env bash
# Full BEL demo: formal analysis + confirmation of the witnesses on real binaries.
# Usage:  ./run_demo.sh            (from the project folder, with the venv active)
set -u
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
BIN="${TMPDIR:-/tmp}/bel_vuln_server"

hr() { printf '\n\033[1m%s\033[0m\n' "=== $1 ==="; }

hr "1. Vulnerable C: formal analysis"
$PY -m bel analyze examples/vuln_server.c

hr "2. Fixed C: must have NO EXPLOITABLE PATH (proven)"
$PY -m bel analyze examples/safe_server.c --emit-proofs proofs/c

hr "3. Vulnerable Python: formal analysis of the class"
$PY -m bel analyze examples/inventory_service.py

hr "4. Fixed Python: must have NO EXPLOITABLE PATH (proven)"
$PY -m bel analyze examples/inventory_service_safe.py --emit-proofs proofs/py

hr "5. Independent check of the proofs (every SMT-LIB file must be UNSAT)"
$PY -m bel check-proofs proofs/c | tail -1
$PY -m bel check-proofs proofs/py | tail -1

hr "6. Confirming the C witnesses on the real binary (AddressSanitizer + UBSan)"
if cc -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all \
      -o "$BIN" examples/vuln_server.c examples/stubs.c 2>/dev/null; then
  for args in "avg 0" "score -1" "reset 4" "remove 0"; do
    printf -- "-> ./vuln_server %s\n" "$args"
    "$BIN" $args 2>&1 | grep -E "ERROR|runtime error|EXECUTED" | head -1
  done
  printf -- "-> ./vuln_server greet <64 characters>\n"
  "$BIN" greet "$($PY -c 'print("0" * 64)')" 2>&1 | grep -E "ERROR" | head -1
  printf -- "-> ./vuln_server ping ';echo INJECTION_WORKED'\n"
  "$BIN" ping ';echo INJECTION_WORKED' 2>&1 | grep INJECTION | head -1
else
  echo "no C compiler available: skipping this step (install the Xcode Command Line Tools)"
fi

hr "7. Whole folder (Flask app over 3 files): cross-file paths and inferred authorization"
$PY -m bel analyze examples/webapp

hr "8. 3D map exported to an HTML file"
$PY -m bel analyze examples/webapp --html webapp_map.html >/dev/null
echo "open it with: open webapp_map.html   (or the web app: $PY -m bel serve)"

hr "9. Regression tests"
$PY tests/run_tests.py
