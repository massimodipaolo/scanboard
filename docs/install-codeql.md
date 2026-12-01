# Installing and upgrading the CodeQL CLI

scanboard doesn't ship CodeQL: the `codeql` check uses the CLI installed on your machine. Read
[CodeQL's terms](../README.md#requirements-and-licences) first: without a GitHub Code Security licence, it may only
analyze open-source code.

The scripts below install the latest release of the CLI, or upgrade to it, and do nothing when it's already the latest:
run the same script again to upgrade. They need the [GitHub CLI](https://cli.github.com/), signed in (`gh auth login`).

The CLI is only the engine. The query packs (the queries and their models) are separate: scanboard downloads them when
missing, every `codeql.packCheckDays`, or with `scanboard tool codeql --update-queries`.

**In a folder of its own.** On every command, CodeQL searches all the folders next to its own for query packs,
recursively. Unzipped straight into a crowded folder (`%LOCALAPPDATA%`, `~/.local/share`), a 1-minute scan took 28.
The scripts put it in a `codeql-home` folder that holds nothing else.

## Windows (PowerShell)

Installs into `%LOCALAPPDATA%\codeql-home\codeql` and adds that folder to your user PATH.

```powershell
$repo  = 'github/codeql-cli-binaries'
$home_ = "$env:LOCALAPPDATA\codeql-home"
$current = if (Get-Command codeql -ErrorAction SilentlyContinue) { [regex]::Match("$(codeql version --format=terse)", '\d+\.\d+\.\d+').Value }
$latest  = [regex]::Match("$(gh release view --repo $repo --json tagName -q .tagName 2>$null)", '\d+\.\d+\.\d+').Value
if (-not $latest) {
  Write-Warning 'Could not read the latest release: is gh installed and signed in (gh auth login)?'
} elseif ($current -ne $latest) {
  Write-Host "codeql: $(if ($current) { $current } else { 'not installed' }) -> $latest"
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "codeql-$latest" # not $env:TEMP: its 8.3 form breaks Remove-Item
  New-Item -ItemType Directory -Force $tmp | Out-Null
  gh release download --repo $repo -p codeql-win64.zip -D $tmp --clobber
  if ($LASTEXITCODE -eq 0) { tar -xf "$tmp\codeql-win64.zip" -C $tmp }
  # the old version is removed only once the new one is unpacked
  if ($LASTEXITCODE -eq 0 -and (Test-Path "$tmp\codeql\codeql.exe")) {
    try {
      New-Item -ItemType Directory -Force $home_ | Out-Null
      if (Test-Path "$home_\codeql") { Remove-Item -Recurse -Force "$home_\codeql" -ErrorAction Stop }
      Move-Item "$tmp\codeql" "$home_\codeql" -ErrorAction Stop
      $userPath = @([Environment]::GetEnvironmentVariable('Path', 'User') -split ';' | Where-Object { $_ })
      if ($userPath -notcontains "$home_\codeql") {
        [Environment]::SetEnvironmentVariable('Path', (($userPath + "$home_\codeql") -join ';'), 'User')
        $env:Path += ";$home_\codeql"
      }
    } catch {
      Write-Warning "Could not replace $home_\codeql (in use? close VS Code and run this again): $_"
    }
  }
  Remove-Item -Recurse -Force $tmp
}
codeql version
```

Terminals that were already open keep the old PATH: open a new one after the first install.

## Linux and macOS (bash)

Installs into `~/.local/share/codeql-home/codeql`, with a `codeql` link in `~/.local/bin` (which must be on the PATH;
most Linux distributions add it, macOS doesn't). Needs `unzip`.

```bash
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) ASSET=codeql-linux64.zip ;;
  Linux-aarch64 | Linux-arm64) ASSET=codeql-linux-arm64.zip ;;
  Darwin-*) ASSET=codeql-osx64.zip ;;
  *) ASSET= && echo "No CodeQL build for $(uname -sm)" >&2 ;;
esac
HOME_DIR=~/.local/share/codeql-home
CURRENT=$(codeql version --format=terse 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
LATEST=$(gh release view --repo github/codeql-cli-binaries --json tagName -q .tagName 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
if [ -z "$LATEST" ]; then
  echo "Could not read the latest release: is gh installed and signed in (gh auth login)?" >&2
elif [ -n "$ASSET" ] && [ "$CURRENT" != "$LATEST" ]; then
  echo "codeql: ${CURRENT:-not installed} -> $LATEST"
  TMP=$(mktemp -d)
  # the old version is removed only once the new one is unpacked
  gh release download --repo github/codeql-cli-binaries -p "$ASSET" -D "$TMP" \
    && unzip -q "$TMP/$ASSET" -d "$TMP" \
    && mkdir -p "$HOME_DIR" ~/.local/bin \
    && rm -rf "$HOME_DIR/codeql" \
    && mv "$TMP/codeql" "$HOME_DIR/codeql" \
    && ln -sf "$HOME_DIR/codeql/codeql" ~/.local/bin/codeql
  rm -rf "$TMP"
fi
codeql version
```

## Check

```bash
scanboard doctor
```

The `codeql` line shows the version and where it was found, and warns when the install folder isn't one of its own.
