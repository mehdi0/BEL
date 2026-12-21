# Security

To report a vulnerability **in BEL itself** (not in the code BEL analyses), write to **mehdi@0t.systems**
with a description and the steps to reproduce it. Please do not open a public issue first.

BEL never runs the code it analyses and makes no network calls during an analysis. The web app
(`bel serve`) listens only on 127.0.0.1, accepts only localhost Host headers and requires a
per-session token on every API call.

## Vulnerabilities that BEL finds in other projects

BEL is meant to help people fix code, not attack it. If you use it on an open-source project you do not maintain
and it finds a real vulnerability, report it **privately** to that project's maintainers (their `SECURITY.md`, the
GitHub *Security → Report a vulnerability* form, or the contact they publish), give them reasonable time to fix it
(90 days is the common practice) before any public disclosure, and never publish the witness or a working exploit
for an unfixed vulnerability.
