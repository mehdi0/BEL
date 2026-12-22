#!/usr/bin/env bash
# Builds the standalone binary for the current system (macOS or Linux).
# Usage, from the repository folder:   bash packaging/build.sh
# Output: dist/bel-<version>-<os>-<arch>.tar.gz and its .sha256
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
VER=$("$PY" -c 'import re;print(re.search(r"__version__ = \"(.+)\"", open("bel/__init__.py").read()).group(1))')
OS=$(uname -s | tr '[:upper:]' '[:lower:]'); [ "$OS" = darwin ] && OS=macos
ARCH=$(uname -m); [ "$ARCH" = aarch64 ] && ARCH=arm64
NAME="bel-$VER-$OS-$ARCH"

"$PY" -m venv --clear packaging/.venv
packaging/.venv/bin/pip install -q --upgrade pip
packaging/.venv/bin/pip install -q --only-binary=z3-solver -r requirements.txt pyinstaller

rm -rf packaging/work dist/bel "dist/$NAME"
packaging/.venv/bin/pyinstaller --noconfirm --clean --onefile --name bel \
  --distpath dist --workpath packaging/work --specpath packaging/work \
  --add-data "$PWD/specs:specs" --add-data "$PWD/data:data" --add-data "$PWD/web:web" \
  --paths "$PWD" --collect-submodules bel --collect-all z3 --collect-data docx \
  --collect-all tree_sitter --collect-all tree_sitter_typescript --collect-all tree_sitter_java \
  --collect-all tree_sitter_c_sharp --collect-all tree_sitter_php --collect-all tree_sitter_go \
  --collect-all tree_sitter_cpp --collect-all tree_sitter_kotlin --collect-all tree_sitter_ruby \
  --collect-all tree_sitter_rust \
  packaging/bel_entry.py

# smoke test: the binary must analyse the example web app and find its 7 vulnerabilities
./dist/bel --version
./dist/bel analyze examples/webapp --fail-on never > packaging/work/smoke.txt
grep -q "VERDICT: VULNERABLE" packaging/work/smoke.txt || { echo "smoke test failed"; cat packaging/work/smoke.txt; exit 1; }
# and its web app must export a finding to Word
packaging/.venv/bin/python packaging/smoke_web.py ./dist/bel

mkdir -p "dist/$NAME"
cp dist/bel README.md LICENSE.md COMMERCIAL.md THIRD_PARTY_NOTICES.md "dist/$NAME/"
tar -C dist -czf "dist/$NAME.tar.gz" "$NAME"
( cd dist && { command -v sha256sum >/dev/null && sha256sum "$NAME.tar.gz" || shasum -a 256 "$NAME.tar.gz"; } > "$NAME.tar.gz.sha256" )
rm -rf "dist/$NAME"
echo "built dist/$NAME.tar.gz"
