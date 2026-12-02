# Plan: Python and .NET projects

Status: done: 0.3.0 ready to release · target release 0.3.0 · written 2026-11-30

## Goal

scanboard checks Node (pnpm), Python and .NET projects, and repositories that mix them (a Next.js front end next to a
.NET API, a Python worker next to a Node app), with the same five checks, one report and the same finding IDs, findings
model, suppressions and reports as today.

**Unchanged for Node users:** a 0.2.0 project upgraded to 0.3.0 gets the same checks, the same report and the **same
finding IDs**, without editing its config.

## Scope

In:

- Detection of each project in the repository (type and folder), written into the config by `init`.
- `audit` for Python (pip-audit) and .NET (`dotnet list package --vulnerable`), next to pnpm.
- CodeQL for Python and C#, next to JavaScript/TypeScript.
- Per-type defaults: Semgrep rulesets, areas, paths CodeQL and gitleaks skip.
- `init`, `doctor`, README and the scanboard-fix skill for all three.

Out (later, if wanted):

- `npm`, `yarn` and `bun` projects in `audit` (detected, reported as "skipped: only pnpm is supported"; Scout, Semgrep,
  CodeQL and gitleaks work for them already).
- Other languages (Go, Java, Ruby…).
- .NET secrets outside `.env*` (`appsettings.*.json`, user secrets) as "own secrets" for gitleaks.
- A standalone binary or Docker image of scanboard for machines without Node.

## What already works for any project

About two thirds of `src/` doesn't change: the findings model and stable IDs (`findings.mts`), suppressions, priority,
`report.md` / `report.html`, running checks in parallel, `--open`, Scout (it already reads PyPI and NuGet packages from
images: `parsePurl`), gitleaks' history and tree scans, and Semgrep (`p/default`, `p/security-audit` and
`p/owasp-top-ten` cover Python and C# already).

What is tied to Node today:

| Where                                             | What                                                                                                       |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `run.mts` `runAudit` · `findings.mts` `fromAudit` | `pnpm audit` only                                                                                          |
| `codeql.mts`                                      | `--language=javascript-typescript`, `codeql/javascript-queries`, one database                              |
| `findings.mts` `codeqlHelp`                       | help links always under `/javascript/`                                                                     |
| `findings.mts` `areaOfFile`                       | test files by name: `*.test.ts` and the like only                                                          |
| `config.mts` `findRoot`                           | the project root is the nearest `package.json`                                                             |
| `config.mts` `DEFAULTS`                           | `areas` and `codeql.pathsIgnore` for Next.js                                                               |
| `gitleaks.mts`                                    | allowlists for `node_modules`, `.next`, Node's headers only                                                |
| `init.mts`                                        | the `security` script in `package.json`, `pnpm security` in VS Code entries, `$schema` into `node_modules` |
| `doctor.mts`                                      | pnpm required                                                                                              |
| README, `package.json` description, `SKILL.md`    | "Next.js + pnpm", pnpm-only fix recipes                                                                    |

## Design

### 1. Projects in the config

A new optional setting lists the projects in the repository:

```json
"projects": [
  { "type": "node", "path": "web" },
  { "type": "python", "path": "worker" },
  { "type": "dotnet", "path": "api/Api.sln" }
]
```

- `type`: `node`, `python` or `dotnet`. `path`: a folder for node and python; a `.sln`/`.slnx` or project file (or a
  folder) for dotnet. Relative to the repository root, `.` for the root.
- **Missing (every 0.2.0 config): detected at each run.** A 0.2.0 Node project detects as
  `[{ "type": "node", "path": "." }]`, which gives exactly today's behaviour.
- `init` writes the detected list, so runs are predictable and the list can be edited (a project left out is not
  audited). `doctor` warns when the repository and the list no longer agree (a project added or removed).

**Detection** is a pure function over the files git sees (`git ls-files --cached --others --exclude-standard`), so it
respects `.gitignore` and never walks `node_modules` or `.venv`:

| Type   | A project is a folder with                                                                         | Notes                                                                           |
| ------ | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| node   | `package.json` **and** a lockfile (`pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`, `bun.lock`) | workspace packages have no lockfile of their own, so a workspace is one project |
| python | `pyproject.toml`, `uv.lock`, `Pipfile.lock`, `Pipfile`, `requirements*.txt` or `setup.py`          | a python folder inside another collapses into the outer one                     |
| dotnet | a `.sln`/`.slnx`, else a `.csproj`/`.fsproj`/`.vbproj` no solution above it covers                 | one solution is one project                                                     |

### 2. The repository root

`findRoot` becomes: the nearest folder upward with `scanboard.config.json`; else the git top level; else the nearest
folder with `package.json`, `pyproject.toml` or a `.sln`; else the current folder.

Only change for Node: running scanboard from a sub-package of a monorepo **without a config** now scans the whole
repository instead of the sub-package. A project with a config at its root is unaffected. To note in the changelog.

### 3. `audit`: one check, one adapter per type

`audit` stays **one check**: finding IDs start with the check name (`audit-1a2b3c4d`), and suppressions are validated
against `^[a-z]+-[0-9a-f]{8}$`, so `audit-python` can't be a check name. `runAudit` runs one adapter per project, in
parallel, and merges what they find:

```ts
interface AuditPart {
  project: Project;
  target: string;
  tool?: string;
  report?: string;
  findings: SecurityFinding[];
  problem?: string;
}
```

- A project whose tool is missing or fails gives a `problem` instead of findings. The check is `error` only when every
  project failed; otherwise `findings`/`clean`, with the problems as its `reason`, and the reports show that reason in
  the checks table for these statuses too (today only for `skipped`/`error`).
- Raw tool outputs go to `<dataDir>/security/audit/<type>-<n>.json`, linked as the check's tool report.

**IDs.** The npm key stays `${advisory}\0${module}`, so **Node audit IDs don't change**. Python and .NET findings use
`${advisory}\0${ecosystem}\0${name}`, so the same advisory in two ecosystems can't collide.

**Node adapter:** today's `pnpm audit` (all, then `--prod`, to split `prod-dependency` from `dev-dependency`), run in
the project's folder. Other package managers: `skipped: only pnpm is supported for audit`.

**Python adapter:** two tools only, **uv** to get a fully pinned list and **pip-audit** to audit it (no Poetry, no
Pipenv, no pip resolution):

| The project has                      | The pinned list comes from                                                   | Production subset                                                                |
| ------------------------------------ | ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `uv.lock`                            | `uv export --frozen --no-hashes --no-emit-project --format requirements-txt` | the same with `--no-dev`                                                         |
| `Pipfile.lock`                       | read directly: `default` and `develop` (no tool needed)                      | `default`                                                                        |
| `requirements*.txt`                  | `uv pip compile <file>` (pins what the file leaves open)                     | files not named like dev/test (`requirements-dev.txt`, `requirements/test.txt`…) |
| `pyproject.toml` only (no `uv.lock`) | `uv pip compile pyproject.toml`, resolved now                                | the project's own dependencies; `--group dev` added for the full list            |

A `poetry.lock` is not read: a Poetry 2 project (dependencies in `[project]`) goes through the last row, resolved now;
an older one (dependencies only in `[tool.poetry]`) is that project's `problem` ("Poetry < 2 is not supported"). The
target says "resolved now, not locked" whenever the list didn't come from a lockfile.

Then `pip-audit -r <list> --no-deps --disable-pip --format json`, once on everything; a package is `prod-dependency`
when it's in the production subset. pip-audit's JSON gives the advisory ID, aliases and fix versions per package, **but
no severity** (confirmed); see "OSV" below. Its ID is often a PyPA one (`PYSEC-…`) with the GHSA among the aliases:
the finding's `rule` is the GHSA when there is one (as for npm), else the ID given. pip-audit exits 1 when it finds
something: the JSON decides, not the exit code.

**.NET adapter:** `dotnet restore <path>`, then
`dotnet list <path> package --vulnerable --include-transitive --format json`. It gives, per project and target
framework, each vulnerable package (top-level or transitive) with a severity and the advisory URL (a GHSA), **but no
fixed version**. One finding per advisory and package, listing the projects in `details`. A test project is one with
`<IsTestProject>true</IsTestProject>` or a `Microsoft.NET.Test.Sdk` reference (the xunit template has only the
latter). A package is `dev-dependency` only when **test projects alone** use it: a test project inherits the packages
of the projects it references, so the same vulnerable package shows up under both, and it's the app's.

Note: `dotnet restore` evaluates the repository's MSBuild files (which can run tasks the repository defines) and may
need the credentials of private feeds. Acceptable for a tool run on one's own repository; the README says so, and a
failed restore is that project's `problem`, with the tail of its output.

**OSV, to fill the gaps.** A small shared module (`osv.mts`) looks up each advisory ID at
`https://api.osv.dev/v1/vulns/<id>`: for Python the severity, from the GHSA record's label
(`database_specific.severity`: `LOW`, `MODERATE`, `HIGH`, `CRITICAL`) when there is a GHSA, else from the CVSS v3
vector (`severity[].score`, a vector string: scanboard computes the base score, a small tested function); for .NET the
fixed version (the `fixed` event of the package's `affected` range). Prefer the GHSA record: for the same advisory, the
PyPA record's CVSS vector can differ (`AV:N` there, `AV:L` in GHSA's, in the sample). Only advisory IDs leave the
machine, never package lists. Answers are cached in `<dataDir>/security/osv-cache.json` for 7 days. Offline: Python
findings are `medium` with "severity unknown (OSV unreachable)" in `details`, .NET findings get no `fixedIn`; never an
error.

Fix texts per ecosystem (in the converters): uv `uv lock --upgrade-package <pkg>`,
requirements: raise the pin; .NET: update the `PackageReference` (or the `PackageVersion` with Central Package
Management), and for a transitive one, a direct reference at the fixed version.

### 4. CodeQL: one database per language

| Project type | `--language`            | Query suite                                   | Build                           |
| ------------ | ----------------------- | --------------------------------------------- | ------------------------------- |
| node         | `javascript-typescript` | `codeql/javascript-queries` security-extended | none                            |
| python       | `python`                | `codeql/python-queries` security-extended     | none                            |
| dotnet       | `csharp`                | `codeql/csharp-queries` security-extended     | `--build-mode=none` (confirmed) |

- One folder per language: `<dataDir>/codeql/<language>/{db, db.fingerprint, results.sarif, query-pack.json}`, each
  rebuilt only when its own sources change: the fingerprint hashes the files of that language (JavaScript: as today,
  every file git sees; Python: `*.py`, `*.pyi`, config; C#: `*.cs`, `*.cshtml`, `*.razor`, project and `Directory.*`
  files), so a Python edit doesn't rebuild the JavaScript database.
- Languages run one after the other (each database build is memory-hungry); `scanboard tool codeql --language <l>`
  runs one.
- `results.md` / `results.html` stay at `<dataDir>/codeql/`, combining every language: the check's report link doesn't
  move. The 0.2.0 `<dataDir>/codeql/db` is removed on the first run (a one-time rebuild).
- **IDs don't change for JavaScript**: the key is rule + file + line fingerprint, and rule IDs carry the language
  (`js/…`, `py/…`, `cs/…`). `codeqlHelp` picks the help folder from that prefix.

### 5. Per-type defaults

When the config doesn't set them, these follow from `projects` (`p` is the project's folder, `` for the root):

| Setting                                    | node                                              | python                                                         | dotnet                                                                |
| ------------------------------------------ | ------------------------------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------- |
| `areas.app`                                | today's list under `p`                            | `p` (all of it; tests are matched first)                       | folders of non-test projects                                          |
| `areas.tests`                              | `test/`, `tests/`, `__tests__/`, `e2e/` under `p` | `tests/`, `test/` under `p`                                    | folders of test projects                                              |
| test files by name                         | `*.test.*`, `*.spec.*`                            | `test_*.py`, `*_test.py`, `conftest.py`                        | (by project)                                                          |
| `codeql.pathsIgnore`                       | `node_modules`, `.next`                           | `.venv`, `venv`, `__pycache__`                                 | `bin`, `obj`                                                          |
| Semgrep rulesets added to the base list    | none                                              | `p/python`                                                     | `p/csharp`                                                            |
| gitleaks tree, git-ignored folders skipped | `node_modules`, `.next` keys                      | `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache` | `bin`, `obj` under dotnet projects only (a Node `bin/` can be source) |
| gitleaks image, folders skipped            | `node_modules`, Node headers                      | `site-packages`, `dist-packages`                               | the shared .NET runtime (`usr/share/dotnet/`)                         |

With `projects: [{ "type": "node", "path": "." }]` this table gives exactly 0.2.0's `DEFAULTS` (a test pins it).
Settings given in the config are taken as they are, as today.

### 6. `init`, `doctor`, installing

- **Installing in a repository without `package.json`:** `npx -y @websolutespa/scanboard@<version> …`, pinned, in
  the VS Code entries `init` writes and in the README; `npm i -g` works too. Node 22+ is needed either way (`doctor`
  already checks it).
- **`$schema`:** into `node_modules` when scanboard is installed in the project (as today); otherwise a versioned URL,
  `https://unpkg.com/@websolutespa/scanboard@<version>/config.schema.json` (and the suppressions schema).
- **`init`:** detects the projects and writes `projects`; the `security` script only when the root is a node project;
  VS Code entries with whichever command runs scanboard here.
- **`doctor`:** one line per tool the configured projects need: pnpm (pnpm projects), pip-audit and uv (python projects),
  the .NET SDK (8 or later; the format was checked on 11 only); a warning when
  detection and `projects` disagree.

### 7. Docs and the skill

- README: what each type needs, `projects`, the `npx` way, the restore note. `package.json` description and keywords.
- `SKILL.md`: "how scanboard runs here" for non-Node repositories, and fix recipes per ecosystem (the ones in section
  3), next to the pnpm ones.

## Compatibility promises (tested)

1. 0.2.0 configs stay valid; without `projects`, a Node repository behaves as in 0.2.0.
2. Node `audit` and JavaScript `codeql` finding IDs don't change: a test pins IDs computed from the recorded samples,
   and scanning this repository before and after gives the same IDs.
3. Computed defaults for a root node project equal 0.2.0's `DEFAULTS`.
4. Only change, in the changelog: the root lookup without a config (section 2), and one CodeQL rebuild after upgrading.

## Phases

| Phase         | Work                                                                                                                                                                                                                                                                                             | Done when                                                                                      | Estimate   |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- | ---------- |
| 0. Spike      | Run uv and pip-audit (uv.lock, Pipfile.lock, requirements, pyproject only), `dotnet list package --vulnerable --format json`, the OSV API and CodeQL Python/C# (`--build-mode=none`) on small sample projects; record their outputs as test samples; check that `p/python` and `p/csharp` exist. | Every "to confirm" above confirmed or the plan corrected; samples in `test/samples/`.          | 0.5–1 day  |
| 1. Groundwork | `projects` (config, schema, detection, `doctor` drift warning), `findRoot`, computed defaults, `audit` as adapters (node only), CodeQL per-language layout (JavaScript only), the reason shown for partial results, `init`/`$schema`/`npx`.                                                      | Compatibility promises 1–3 hold; `pnpm verify` and the self-scan unchanged.                    | 2–3 days   |
| 2. Python     | Python adapter (four lockfile kinds + requirements), `osv.mts` with cache, `fromPipAudit`, CodeQL Python, defaults, `doctor` lines.                                                                                                                                                              | Unit tests on the samples; a Python sample project scanned end to end from the packed tarball. | 2 days     |
| 3. .NET       | .NET adapter (restore, list, test projects, merge per advisory), `fromDotnetAudit` with OSV fixed versions, CodeQL C#, defaults, `doctor` lines.                                                                                                                                                 | Unit tests on the samples; a .NET sample solution scanned end to end.                          | 2–3 days   |
| 4. Release    | README, `SKILL.md`, changelog; a mixed repository (Node + .NET) scanned end to end; release 0.3.0.                                                                                                                                                                                               | The tarball checks of 0.2.0, for each type.                                                    | 1–1.5 days |

Total: about **8–10 days**. Each phase is a branch merged on its own; phase 1 can ship alone (no new behaviour for
Node users).

### Phase 0 results (2026-11-30)

Run on Windows with uv 0.13.10, pip-audit 2.10.1, .NET SDK 11.0.100, CodeQL 2.27.6, on throwaway sample projects:

| Question                                                              | Answer                                                                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| uv: pinned lists                                                      | `uv export --frozen --no-hashes --no-emit-project` (all), `--no-dev` (production); `uv pip compile` pins requirements files and a plain `pyproject.toml`, `--group dev` adds the dev group.                                                                                                                                                                        |
| pip-audit on a pinned list                                            | `-r <list> --no-deps --disable-pip --format json` works (it warns that hashes are better: ignored). 38 vulnerabilities in 5 packages for the uv sample. No severity in its JSON; IDs often `PYSEC-…` with the GHSA in `aliases`.                                                                                                                                   |
| OSV                                                                   | GHSA records: severity label and CVSS vectors; PyPA records: a CVSS vector only (it can differ from GHSA's); NuGet records: `fixed` versions.                                                                                                                                                                                                                      |
| `dotnet list package --vulnerable --include-transitive --format json` | Shape as planned (projects › frameworks › top-level and transitive packages, severity `Low`…`Critical`, GHSA URL); exits 0 with findings. The .NET 11 SDK creates `.slnx` solutions; on .NET 10+ framework-provided packages are pruned, so old `System.*` dependencies don't show as transitive. `restore` prints NuGet's own audit warnings (`NU1903`): ignored. |
| CodeQL Python                                                         | No build; 7 s database + 13 s analysis; `py/sql-injection` found.                                                                                                                                                                                                                                                                                                  |
| CodeQL C#                                                             | `--build-mode=none` works; 56 s database + 35 s analysis; `cs/sql-injection` and `cs/insecure-sql-connection` found.                                                                                                                                                                                                                                               |
| SARIF                                                                 | Same structure as JavaScript's (`primaryLocationLineHash` fingerprints): today's `loadFindings` and `fromCodeql` read both unchanged; only the help link is wrong (always `/javascript/`), as expected.                                                                                                                                                            |
| Semgrep                                                               | `p/python` and `p/csharp` exist.                                                                                                                                                                                                                                                                                                                                   |

Recorded in `test/samples/` (absolute paths and the user name replaced): `pip-audit.json` (descriptions shortened),
`uv-export-all.txt`, `uv-export-prod.txt`, `Pipfile.lock.sample`, `dotnet-list-vulnerable.json`, three OSV records
(`osv-GHSA-jjg7-2v4v-x38h.json`, `osv-PYSEC-2024-60.json`, `osv-GHSA-cmhx-cq75-c4mj.json`), `codeql-python.sarif`,
`codeql-csharp.sarif`.

### Phase 1 results (2026-11-30)

- `config.mts`: `projects` (parsed, schema), `detectProjects` (pure, over `git ls-files`), `defaultsFor`, `findRoot`
  (config, then git top level, then markers), applied in `loadProject` for each setting the file doesn't set.
- `audit`: `mergeAudit` (pure) over one part per project; the pnpm adapter runs in the project's folder; python and
  dotnet projects are parts with the problem "not audited yet" until phases 2 and 3.
- CodeQL: `codeql-languages.mts` (the language table, `codeqlLanguages`), one folder per language, the 0.2.0 layout
  removed on the first run, `--language`, per-language fingerprints; `codeqlHelp` per language.
- `init` writes `projects`, and outside a project with scanboard installed uses `npx` and unpkg `$schema` URLs
  (served: checked on 0.1.0 and 0.2.0); `doctor` lists the projects and warns on drift; pnpm and CodeQL are needed
  only when a project calls for them. Partial results (a reason with a `clean` or `findings` status) show in both
  reports.
- **Compatibility checked:** the ID snapshot (all five converters) unchanged; this repository scanned before and after
  gives the same findings (`scout-69d2405a`); the report rows read as in 0.2.0; the second CodeQL run reuses the
  database. 40 tests.
- This repository's config pins `projects` to `node .`.

### Phase 2 results (2026-11-30)

- `osv.mts`: record parsing, severity (GHSA label first, else the CVSS bucket), fixed versions (ECOSYSTEM and SEMVER
  ranges only), a CVSS 3.x base score calculator (checked against the specification's examples), and the cached
  lookups (7 days; unknown IDs cached as null, failures not cached).
- `python.mts`: pinned lists, Pipfile.lock, `pyproject.toml` (PEP 621 or Poetry < 2, dependency groups),
  requirements files for development by name. `fromPipAudit` in `findings.mts`.
- The adapter (`auditPython` in `run.mts`): `uv.lock` → `uv export --all-groups` / `--no-default-groups` (more exact
  than `--no-dev`, which drops only the group named dev); `Pipfile.lock` read directly; requirements files and a
  plain `pyproject.toml` → `uv pip compile` (a pyproject's groups passed one `--group` each: uv fails on a group that
  doesn't exist, and `uv pip compile` has no `--all-groups`); then pip-audit `--no-deps --disable-pip`, then OSV.
- CodeQL for python projects; `doctor` checks uv and pip-audit when there's a python project.
- `test/fixtures/python-uv` and `python-requirements`, `pnpm fixtures <name>` (`test/fixtures/make.mts`); this
  repository's Semgrep skips `test/` by default, so their deliberate vulnerabilities don't show in its own scan.
- **The Python samples are FastAPI apps run by uvicorn** (not Flask): `fastapi==0.65.1`, `uvicorn==0.11.6`,
  `requests==2.25.0`, and `pyyaml==5.3` as the dev dependency; three planted problems reached from FastAPI query
  parameters (SQL built from input, a file path from input) and a request with TLS checks off.
- **End to end** from `dist/` on the assembled samples: 30 audit findings each, all rated by OSV; pyyaml (dev group,
  or `requirements-dev.txt`) is a dev dependency, fastapi, starlette, uvicorn, h11, urllib3 and the rest production
  ones; CodeQL finds the three planted problems (`py/sql-injection`, `py/path-injection`,
  `py/request-without-cert-validation`), Semgrep the SQL and TLS lines. `test/samples/codeql-python.sarif` re-recorded
  from this run. 52 tests.

### Phase 3 results (2026-11-30)

- `dotnet.mts`: the `dotnet list package --vulnerable` JSON merged per advisory and package across projects and
  frameworks (direct if any project references it), test projects by `IsTestProject` or a `Microsoft.NET.Test.Sdk`
  reference. `fromDotnetAudit` in `findings.mts`: NuGet's severity, OSV's fixed version and title, a dev dependency
  only when test projects alone use the package, fix advice for direct and transitive references.
- The adapter (`auditDotnet` in `run.mts`): `dotnet restore`, then the list; telemetry off unless the user set it.
  `dotnetTestDirs` in `config.mts` reads the project files so that test projects' folders count as tests.
- CodeQL for dotnet projects (C#, `--build-mode=none`); `doctor` checks the .NET SDK (8 or later).
- **Found end to end, fixed:** OSV advisories have one range per release line, so the lowest fixed version can be
  older than the installed one (Microsoft.Data.SqlClient 5.1.0 showed "fixed in 2.1.7"). Fixed versions are now the
  lowest above the installed version (5.1.3), for NuGet and for PyPI (pip-audit's `fix_versions` too); a regression
  test covers it.
- **CodeQL and minimal APIs:** it doesn't follow minimal API parameters in `Program.cs`'s top-level statements (same
  code, no finding on net8.0 or net10.0); in a class, it does. The sample keeps its endpoints in `ShopEndpoints`.
  Worth a line in the README for .NET users.
- `test/fixtures/dotnet-sln` (net8.0, so any SDK from 8 restores it): a web API with Microsoft.Data.SqlClient 5.1.0
  and Newtonsoft.Json 12.0.1, a test project with System.Text.Json 8.0.0 only. **End to end** from `dist/`:
  10 audit findings, all with a fixed version above the installed one, System.Text.Json the only dev dependency;
  CodeQL `cs/sql-injection` and `cs/path-injection`; Semgrep the SQL line. 59 tests.

### Phase 4 results (2026-11-30)

- README (projects, the npx install, each audit, OSV, the minimal API note, requirements), `scanboard-fix` skill
  (how scanboard runs anywhere, verify per type, dependency fixes for npm, PyPI and NuGet), package and plugin
  descriptions, CHANGELOG, version 0.3.0.
- `test/fixtures/mixed`: an Express app (`express@4.17.1`, a reflected XSS) in `web/`, the .NET sample in `api/`,
  and a key leaked from `.env.local` into committed code: only a placeholder is stored, `pnpm fixtures mixed` writes
  a random key. End to end: audit 16 npm + 10 NuGet findings in one check; CodeQL JavaScript and C# in one run;
  the key found in the tree and in history (rotate); its value in no report.
- **Missed in phase 2 and 3, done:** the gitleaks exclusions of section 5 (Python virtual environments and caches,
  dotnet `bin/`/`obj/` under dotnet projects only, an image's Python packages and .NET runtime), checked with
  planted copies (skipped there, still found in a node `bin/`).
- **Found and fixed:** the tree scan read scanboard's own data folder (a leaked key reported again inside CodeQL's
  database pages): the whole data folder is skipped now. The "no local image" message named a VS Code task that
  doesn't exist.
- **Found by the tarball checks, fixed:** through `npx`/`npm exec`, `npm_execpath` is npm's CLI, which the pnpm
  helper trusted: `npm audit` ran and its report read as clean, so a node project's audit was silently empty (0.2.0
  too, when run through npx). Now only pnpm's `npm_execpath` is used (its native binary too), and a report without
  pnpm's shape is an error.
- **Tarball checks** (0.3.0 packed, run through `npm exec` as npx would): python-uv (30 audit, 3 CodeQL, 3 Semgrep),
  dotnet-sln (10, 2, 1), mixed (26 = 16 npm + 10 NuGet, 3, 3, the key to rotate), and a root node project installed
  with `pnpm add -D` and run as `pnpm security` (reported as in 0.2.0). 59 tests.

## Tests

- **Pure functions, unit-tested:** detection (a list of paths in, projects out), computed defaults, each converter
  (`fromPipAudit`, `fromDotnetAudit`, the OSV parsing) on the recorded samples, `areaOfFile` for the new test-file
  names, `codeqlHelp` per language, ID stability.
- **End to end, by hand before the release:** sample projects with known problems (an old `requests` / `jinja2`, an
  old `Newtonsoft.Json` or `System.Text.Json`, a SQL injection CodeQL finds), installed from the packed tarball as for
  0.2.0.

### Sample projects in `test/fixtures/`

Stored so that **no tool recognises them where they sit**, then assembled into a temporary folder to scan:

- Manifests and lockfiles get a `.fixture` suffix (`requirements.txt.fixture`, `uv.lock.fixture`,
  `Api.csproj.fixture`, `package.json.fixture`). Otherwise GitHub's dependency graph would raise Dependabot alerts on
  this repository for their deliberately old packages, and scanboard's own detection would count them as projects.
- No secret is stored in full: a fake key is written into the assembled copy by the script, so neither gitleaks on
  this repository nor GitHub push protection sees one.
- `pnpm fixtures <name>` (a script in `test/fixtures/`) copies one sample into the scratch folder given (default
  under the OS temp folder), strips the suffixes, adds the fake key, `git init`s and commits it, and prints the path,
  ready for `scanboard init` and a scan from the packed tarball.
- This repository's config keeps `projects: [{ "type": "node", "path": "." }]` and skips `test/fixtures/` for CodeQL
  (`codeql.pathsIgnore`) and Semgrep, since the samples' source files hold deliberate vulnerabilities.
- Samples: `python-uv`, `python-requirements`, `dotnet-sln`, and `mixed` (pnpm + .NET) for phase 4.

## Risks

- **Tool output formats** (pip-audit, `dotnet list`, OSV) can change: the converters are tested on recorded samples,
  and a parse failure is that project's `problem`, not a crash.
- **.NET restore** needs feed credentials and runs MSBuild; failures are reported per project.
- **Time and memory:** three CodeQL databases take minutes each; the per-language fingerprints keep reruns cheap.
- **Severity without OSV** (offline, Python): `medium` and said so, never silently.

## Decisions (confirmed 2026-11-30)

1. **Python audit:** uv for the pinned list, pip-audit to audit it, OSV for severity. No Poetry, no OSV-Scanner.
2. **`api.osv.dev`:** called with advisory IDs only, cached for 7 days, offline-safe.
3. **Repositories without Node:** `npx -y @websolutespa/scanboard@<version>`, pinned; a global install works too
   but isn't what `init` writes.
4. **npm / yarn / bun:** not audited in 0.3.0; `audit` supports pnpm only for Node, others are reported as skipped. npm
   projects are audited since (see the CHANGELOG); yarn and bun still aren't.
5. **Sample projects:** in this repository, under `test/fixtures/`, stored as described in "Sample projects" above.
