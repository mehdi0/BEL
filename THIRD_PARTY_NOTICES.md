# Third-party notices

BEL uses the components below. Their licences apply to them, not BEL's licence.
The release binaries bundle the Python packages and the Python runtime.

| Component | Use | Licence |
|---|---|---|
| [Z3](https://github.com/Z3Prover/z3) (`z3-solver`) | SMT solver | MIT |
| [pycparser](https://github.com/eliben/pycparser) | C parser | BSD-3-Clause |
| [tree-sitter](https://github.com/tree-sitter/py-tree-sitter) | parser runtime | MIT |
| tree-sitter grammars: TypeScript, Java, C#, PHP, Go, C++, Kotlin, Ruby, Rust | parsers | MIT |
| [python-docx](https://github.com/python-openxml/python-docx) | Word export of a finding | MIT |
| [lxml](https://lxml.de) | dependency of python-docx | BSD-3-Clause |
| typing_extensions | dependency | PSF-2.0 |
| [CPython](https://www.python.org) | runtime bundled in the binaries | PSF-2.0 |
| [PyInstaller](https://pyinstaller.org) bootloader | starts the binaries | GPL-2.0-or-later with the bootloader exception (allows any licence for the bundled program) |
| [CWE catalog](https://cwe.mitre.org) (`data/cwe_catalog.json`) | names and hierarchy of weaknesses | CWE Terms of Use, see below |

Loaded by the browser from the internet, not shipped with BEL:

| Component | Use | Licence |
|---|---|---|
| [Three.js](https://threejs.org) r160, from cdn.jsdelivr.net | 3D map in the web app and in `--html` reports | MIT |
| Orbitron and JetBrains Mono, from Google Fonts | fonts of the web app | SIL Open Font License 1.1 |

## CWE

CWE™ is a trademark of The MITRE Corporation. The CWE content is © The MITRE Corporation and is used
under the [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html), which allow free use,
copying and distribution with this notice.

The full licence texts of the Python packages are included in each package's distribution metadata
(`pip show -f <package>`).
