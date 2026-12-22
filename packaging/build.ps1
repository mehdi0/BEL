# Builds the standalone binary on Windows.
# Usage, from the repository folder:   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
# Output: dist\bel-<version>-windows-x64.zip and its .sha256
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$ver = (Select-String -Path bel\__init__.py -Pattern '__version__ = "(.+)"').Matches[0].Groups[1].Value
$name = "bel-$ver-windows-x64"

python -m venv --clear packaging\.venv
packaging\.venv\Scripts\python -m pip install -q --upgrade pip
packaging\.venv\Scripts\pip install -q --only-binary=z3-solver -r requirements.txt pyinstaller

$root = (Get-Location).Path
packaging\.venv\Scripts\pyinstaller --noconfirm --clean --onefile --name bel `
  --distpath dist --workpath packaging\work --specpath packaging\work `
  --add-data "$root\specs;specs" --add-data "$root\data;data" --add-data "$root\web;web" `
  --paths "$root" --collect-submodules bel --collect-all z3 --collect-data docx `
  --collect-all tree_sitter --collect-all tree_sitter_typescript --collect-all tree_sitter_java `
  --collect-all tree_sitter_c_sharp --collect-all tree_sitter_php --collect-all tree_sitter_go `
  --collect-all tree_sitter_cpp --collect-all tree_sitter_kotlin --collect-all tree_sitter_ruby `
  --collect-all tree_sitter_rust `
  packaging\bel_entry.py
if ($LASTEXITCODE -ne 0) { throw "pyinstaller failed" }

.\dist\bel.exe --version
.\dist\bel.exe analyze examples\webapp --fail-on never | Out-File packaging\work\smoke.txt -Encoding utf8
if (-not (Select-String -Path packaging\work\smoke.txt -Pattern "VERDICT: VULNERABLE" -Quiet)) { throw "smoke test failed" }
packaging\.venv\Scripts\python packaging\smoke_web.py dist\bel.exe
if ($LASTEXITCODE -ne 0) { throw "web smoke test failed" }

New-Item -ItemType Directory -Force -Path "dist\$name" | Out-Null
Copy-Item dist\bel.exe, README.md, LICENSE.md, COMMERCIAL.md, THIRD_PARTY_NOTICES.md "dist\$name\"
Compress-Archive -Force -Path "dist\$name" -DestinationPath "dist\$name.zip"
(Get-FileHash "dist\$name.zip" -Algorithm SHA256).Hash.ToLower() + "  $name.zip" | Out-File "dist\$name.zip.sha256" -Encoding ascii
Remove-Item -Recurse -Force "dist\$name"
Write-Output "built dist\$name.zip"
