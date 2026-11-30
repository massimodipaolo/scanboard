# scanboard

On-demand security checks for **Next.js + pnpm + Docker** projects: five scanners in parallel, **one board** of every
open finding, most urgent first, each with its fix. A Claude Code skill (`scanboard-fix`) then turns the findings
into tested fixes, justified suppressions or escalations.

| Check     | Tool                | Looks at                         | Finds                                                                             |
| --------- | ------------------- | -------------------------------- | --------------------------------------------------------------------------------- |
| `audit`   | `pnpm audit`        | `pnpm-lock.yaml`                 | published advisories for the dependencies, production and dev told apart          |
| `scout`   | Docker Scout        | the built image                  | CVEs in OS packages, Node and every npm package the image ships                   |
| `secrets` | gitleaks            | git history, working tree, image | secrets outside `.env*`: committed, in build output or logs, baked into the image |
| `semgrep` | Semgrep (in Docker) | the sources, Dockerfiles         | insecure patterns and configuration, from the registry rulesets                   |
| `codeql`  | CodeQL              | the sources                      | vulnerable data flows: injection, unsafe file or network use, …                   |

It's a developer tool, run when you choose (before a push, after a dependency update), not a CI gate. A full run
takes as long as the slowest check, Semgrep: a few minutes.

## Install

From npm, as a dev dependency (no token, no registry setup):

```bash
pnpm add -D @massimo.dipaolo/scanboard
pnpm exec scanboard init      # config, .gitignore, suppressions file, "security" script, VS Code entries
pnpm exec scanboard doctor    # what each check needs on this machine
pnpm security                 # every check, one report
```

The package has no runtime dependencies. In a Docker image it's only installed in the build stage with the other
dev dependencies, and never shipped if the image keeps only production dependencies or Next's standalone output.

## Commands

```bash
scanboard                     # the configured checks (default all five), in parallel; then the report
scanboard audit scout         # some checks; the others keep their last result in the report
scanboard --build             # rebuild the image first (scout and the image secret scan read it)
scanboard --report-only       # no scan: rewrite the report (after editing scanboard.suppressions.json)
scanboard --open              # then open report.html in the browser (with a scan or --report-only)
scanboard tool codeql …       # one scanner on its own, with its options (--help): gitleaks, semgrep, codeql
scanboard init [--plugin | --skill]
scanboard doctor
```

With `init`'s script, `pnpm security <check> …` is the same as `scanboard <check> …`.

**Exit code:** `0` no open findings · `1` open findings · `2` a check that was asked for failed or was already
running, the build failed, or a usage error. When running everything, a check whose tool is missing (no Docker, no
CodeQL CLI) is skipped; naming it makes that an error.

## The report

In `<dataDir>/security/` (default `.scanboard/security/`), three views of the same results:

- **`report.html`**, to read in a browser (`--open`): filters by severity, check, area and text, kept in the URL; each
  finding's details folded under it; file links that open VS Code at the line; a button that copies a suppression
  entry (with an empty reason, to write). While a check runs, the page reloads itself. It is a single file that loads
  nothing from the network, and a Content-Security-Policy lets only its own style and script run: scanner output is
  always shown as text.
- **`report.md`**, the same in Markdown: the VS Code preview, a terminal, or a pull request.
- **`findings.json`**, for scripts and the skill.

All three cover the checks in `checks`, plus any named on the command line or still running (a check taken out
of `checks` leaves the report; its last result is kept). They have:

- **Checks:** what each scanned, its result, when and on which commit it last ran, and how long it took. A ⚠️ marks a
  check that ran on another state of the code. While a check runs, its row shows "⏳ running since …" and the
  report is rewritten when each check ends.
- **Open findings,** most urgent first: by severity (critical, high, medium, low, note), then by area (what the
  running app exposes before dev tooling: `app`, `prod-dependency`, `image`, `git-history`, `config`, `scripts`,
  `dev-dependency`, `tests`), then by score. Each has its location (a link when it's in the working tree), details,
  and the fix.
- **Each check's own output:** `<dataDir>/security/logs/<check>.log`; the tools' reports are linked from the table
  (CodeQL writes Markdown and HTML reports with data flows; Semgrep a SARIF file).

**Stable IDs** such as `codeql-1a2b3c4d` or `semgrep-286aecd8`, a hash of what identifies the finding: CodeQL's rule,
file and line-content fingerprint; Semgrep's rule, file and matched code; pnpm audit's advisory and package; Scout's
CVE and package; gitleaks' fingerprint. They survive code moving around, so suppressions and commits can refer to
them.

**Secrets:** a finding never holds a secret value, only the rule, the place and gitleaks' fingerprint. An own secret
(a value from the project's `.env*` files) found in the history or the image is marked **rotate**: deleting the copy
doesn't undo the exposure, the key's owner must revoke and replace it. Such a finding can't be suppressed.

### Suppressions

`scanboard.suppressions.json`, committed: a finding accepted on purpose, with the reason.

```json
{
  "$schema": "./node_modules/@massimo.dipaolo/scanboard/suppressions.schema.json",
  "suppressions": [
    {
      "id": "codeql-1a2b3c4d",
      "reason": "Reads a URL from our own config file, never user input; the CLI runs only on a developer machine.",
      "expires": "2027-03-01"
    }
  ]
}
```

`reason` is required (at least a sentence); `expires` (YYYY-MM-DD) reopens the finding after that date. Entries that
no longer match a finding are listed in the report, for cleanup; an invalid entry is ignored and listed too, without
stopping the scan (`suppressions.schema.json` flags it in your editor first). A gitleaks false positive can also go in
`.gitleaksignore` (its fingerprint), as usual.

## Configuration

`scanboard.config.json` at the project root, every setting optional (`config.schema.json` gives your editor completion):

| Setting                | Default                                                                    | Meaning                                                                                                  |
| ---------------------- | -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `dataDir`              | `.scanboard`                                                               | git-ignored folder for all output (`security/`, `codeql/`, `gitleaks/`, `semgrep/`)                      |
| `checks`               | all five                                                                   | what `scanboard` runs when no check is named                                                             |
| `image.name`           | `<folder>:local`                                                           | the image Scout and the image secret scan read                                                           |
| `image.context`        | `.`                                                                        | `docker build` context for `--build`                                                                     |
| `image.dockerfile`     | —                                                                          | when it isn't `<context>/Dockerfile`                                                                     |
| `image.buildArgs`      | `[]`                                                                       | extra `docker build` arguments (e.g. a `--secret`)                                                       |
| `areas.app`            | `src/`, `app/`, `pages/`, `components/`, `lib/`, `middleware.*`, `proxy.*` | path prefixes (or exact files) of the running app                                                        |
| `areas.scripts`        | `scripts/`                                                                 | developer scripts                                                                                        |
| `areas.tests`          | `test/`, `tests/`, `__tests__/`, `e2e/`                                    | tests (`*.test.*` and `*.spec.*` files are tests wherever they are)                                      |
| `envFiles`             | every `.env*` in the root but examples                                     | where own secrets are read from; gitleaks then finds their values anywhere else                          |
| `gitleaks.allowlists`  | `[]`                                                                       | extra paths the working-tree scan skips: content that isn't yours, `{ "description", "paths": [regex] }` |
| `semgrep.configs`      | `p/default`, `p/security-audit`, `p/owasp-top-ten`, `p/dockerfile`         | Semgrep registry rulesets                                                                                |
| `codeql.pathsIgnore`   | `node_modules`, `.next`                                                    | folders CodeQL skips (the data folder always is)                                                         |
| `codeql.packCheckDays` | `14`                                                                       | how often a scan downloads the latest query pack                                                         |

A typo is an error, not a silent default: an unknown setting stops every command with a message.

## Each check

- **audit:** `pnpm audit --json`, with and without `--prod`, to tell production from dev dependencies. The fix names
  the version, or the direct dependency to upgrade, or a pnpm override.
- **scout:** `docker scout cves` on the image as built: rebuild it after code or Dockerfile changes (`--build`, which
  also pulls the newest base image).
- **secrets:** gitleaks on every commit of every branch, on the working tree including git-ignored files (build
  output, logs, the data folder), and on the image's filesystem. Besides gitleaks' rules it looks for the literal
  values of the project's secrets (variables named like `KEY`, `TOKEN`, `SECRET`, `PASSWORD` in `.env*`), which
  reach gitleaks only through an environment variable, never a file; every report is redacted. Skipped everywhere:
  `node_modules`, the keys Next.js generates per build, source maps; in the tree also the env files themselves.
- **semgrep:** the `semgrep/semgrep` image, pulled each run, on the files git sees (its default ignore list also
  skips `test/`). The sources are mounted read-only and usage metrics are off; `semgrep scan` uploads nothing. An
  optional `SEMGREP_APP_TOKEN` (environment, `.env.local` or `.env`) signs in, which also runs the rules your account
  can use; it reaches the container by name only. Rules that need the paid Pro engine are listed as "not run".
- **codeql:** the JavaScript/TypeScript `security-extended` suite (what GitHub's code scanning runs). The database is
  rebuilt only when the files git sees change. The query pack (queries and their models, not a vulnerability feed)
  is downloaded when missing, every `packCheckDays`, or with `scanboard tool codeql --update-queries`.

  **Install the CodeQL CLI in a folder of its own**, e.g. `%LOCALAPPDATA%\codeql-home\codeql\` or
  `~/codeql-home/codeql/`. On every command, CodeQL searches all the folders next to its own for query packs,
  recursively: unzipped straight into `%LOCALAPPDATA%`, a 1-minute scan took 28. `doctor` and the scan warn about it.

## The skill: scanboard-fix

A Claude Code skill that works through the report: triage, then one verified commit per root cause (with a test),
suppressions with real reasons, escalations for what only a person can decide (rotating a key, accepting a risk). It
never pushes, never weakens a check, never reads a secret.

- **As a plugin** (updates with this repository): `scanboard init --plugin` declares it in the project's
  `.claude/settings.json`; then, once per machine, `claude plugin install scanboard@scanboard --scope project`. Or
  by hand: `/plugin marketplace add massimodipaolo/scanboard`, `/plugin install scanboard@scanboard`.
- **As a copy:** `scanboard init --skill` copies it to `.claude/skills/scanboard-fix/` (re-run after updating).

Then `/scanboard-fix`, optionally with finding IDs, a check name or a minimum severity.

## Requirements and licences

| Tool                 | Needed for                  | Licence / cost                                                                                            |
| -------------------- | --------------------------- | --------------------------------------------------------------------------------------------------------- |
| Node ≥ 22, git, pnpm | everything                  | free                                                                                                      |
| Docker               | scout, semgrep, image scans | Docker Desktop needs a paid subscription for commercial use in larger companies; check yours covers Scout |
| gitleaks             | secrets                     | MIT                                                                                                       |
| Semgrep              | semgrep                     | CLI and community registry rules free; Pro rules and engine paid                                          |
| CodeQL CLI           | codeql                      | free on open-source code; **private code needs GitHub Code Security** (formerly Advanced Security)        |

Without a tool, its check is skipped (`doctor` says what's missing). Without a CodeQL licence for a private
codebase, leave it out: `"checks": ["audit", "scout", "secrets", "semgrep"]`.

## Developing scanboard

```bash
pnpm install
pnpm verify                        # typecheck, Prettier, tests
pnpm build                         # dist/
node ../scanboard/dist/cli.mjs …   # try it from another project, without publishing
```

Finding IDs are a public API (suppressions refer to them): a change to how one is computed is a major version.

## Licence

MIT
