# Security policy

## Reporting a vulnerability

Report it privately through
[GitHub's vulnerability form](https://github.com/kahz12/Work-Agents/security/advisories/new).
Please do not describe it in a public issue. If the form is not available, open an issue that
only asks for a private contact, with no details.

Include, as far as you can:

- the output of `agentes --version`, the Python version and the operating system;
- the command you ran and a minimal project or file that reproduces the problem;
- what an attacker gains from it.

Never include real secrets: replace them with fake values of the same shape.

Reports are handled on a best-effort basis. Once there is a fix, it is published together with
an advisory that credits you, unless you prefer otherwise.

## Supported versions

Only the latest version on the `main` branch receives security fixes.

## What counts as a vulnerability

Work-Agents is often run on code its user did not write, so the audited project is treated as
untrusted input. These are vulnerabilities:

- An analysis command (`pipeline`, `analyze`, `secrets`, `vulns`, `audit`, `metrics`,
  `testability`) runs code from the project it audits, or writes outside its output directory.
- A detected secret appears unmasked in the console or in a report.
- Content from the audited project injects HTML or scripts into a report.
- Source code, or any data other than what
  [Network and privacy](docs/user-guide.md#network-and-privacy) lists, is sent over the network.
- `generate` or `fix` produces a configuration that is insecure with the default options.

These are not, and belong in a [regular issue](https://github.com/kahz12/Work-Agents/issues):

- False positives, and problems a rule fails to detect.
- Findings in the fixtures, the demos and the fake secrets in the tests, which are deliberate.
- Vulnerabilities in a dependency that do not affect Work-Agents. Report those to its project.

## Using it safely

- **Some commands run the project's code by design.** `agentes test` runs the test file in the
  same process, and `agentes generate tests --record` imports the module and calls its
  functions. `--record` blocks writes, processes and connections, but it is a safety net for
  ordinary code, not a sandbox. Use neither on code you do not trust.
- **Audit untrusted projects in a disposable container or virtual machine**, without
  credentials, and start the command from a directory outside the project
  (`agentes pipeline /path/to/project`). Avoid `python -m agentes` from inside the project:
  Python then looks for modules in that directory first.
- **A clean report is not proof that a project is safe.** The project can silence findings with
  `# agentes: ignore`, `# noqa` or `# nosec`. The console and the `inline_suppressed` field of
  the JSON output say how many were silenced.
- **Review reports before publishing them.** They contain file paths and can quote lines of the
  project.
- **`agentes serve` has no authentication or TLS.** It listens on `127.0.0.1` by default. With
  `--host 0.0.0.0`, anyone who can reach the port can read `/metrics` and `/healthz`.
