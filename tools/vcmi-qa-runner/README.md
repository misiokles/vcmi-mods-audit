# VCMI Universal QA Runner 0.4.0 — RUNNER-01–10

Python 3.11+ (tested on 3.12.16, Linux), VCMI 1.8. Offline, read-only static QA plus an explicit restored Debian headless adapter. Windows PowerShell, Linux and CI can use the same commands; Windows was not tested. No PAT, no credentials, no cloning, no game data, no source changes. The audit adapter reads the existing **VCMI-Mods-Audit-Full** artifact (outer ZIP, or its unpacked directory), not a new game database.

## Start

Extract the checkpoint; enter the `vcmi-qa-runner` directory. Python dependencies must be installed once:

```powershell
py -3 -m pip install -r requirements.txt
py -3 -m unittest discover -s tests -v
```

On Linux replace `py -3` with `python3`.

### Local package (preferred if newer than GitHub)

```powershell
py -3 -m qa_runner scan "C:\Mods\forge2k" --mod-id forge2k --out reports/local.json
```

A ZIP works in place of the directory. If no audit is passed, schemas are NOT_RUN; only local inventory and direct syntax checks apply. No old snapshot replaces local files.

### Pair with the weekly audit

Get the latest successful full run on [Actions](https://github.com/misiokles/vcmi-mods-audit/actions/workflows/vcmi-mods-full.yml), main, with the successful **Engine pin** job and unexpired **VCMI-Mods-Audit-Full** artifact. Download that artifact via your existing access, no PAT. Do not select preflight or a failed/partial run. The adapter verifies its internal manifests, three ZIP SHA-256 values, sizes, counts, CRCs, engine identity, aliases and completeness. The internal checks are integrity checks, not cryptographic proof of publisher identity; use GitHub's verified run/artifact metadata when acquiring it.

```powershell
py -3 -m qa_runner audit-list "C:\QA\VCMI-Mods-Audit-Full.zip"
py -3 -m qa_runner scan --audit "C:\QA\VCMI-Mods-Audit-Full.zip" --mod forge2k --out reports/forge2k.json
py -3 -m qa_runner scan "C:\Mods\forge2k" --mod-id forge2k --audit "C:\QA\VCMI-Mods-Audit-Full.zip" --out reports/local-with-reference.json
```

Use `--engine-sha <40-char SHA>` to enforce the expected engine pin; a mismatch is a tool/input failure. Without it, the audit SHA is recorded rather than guessed. Local scan with the audit uses its schema/dependency inventory, **not** older files or asset paths for the local target. For duplicates in the database, add `--category additional --repository owner/name`. Official is preferred by default; ambiguous matches fail rather than picking at random.

Optional: `--luac C:\Lua\luac.exe` uses a trusted compiler to parse Lua (`-p`, never execute). Compiler version enters evidence; omit if unavailable. Use a compiler matching target VCMI Lua when possible. The validation here used TeX Live's Lua 5.3.6 compiler, not a confirmed VCMI interpreter. Optional `--enabled mod1 mod2` supplies explicit enabled IDs; actual engine load order remains untested.

## Outputs and interpretation

- JSON report with input identity and text/inventory hash, engine SHA, Rulebook version, per-check counts, path, JSON pointer, message, severity, and overall static status.
- Exit 0: STATIC_ONLY or REVIEW; exit 1: detected error; exit 2: invalid input/tool failure. REVIEW is not PASS. Output paths must be fresh (protect previous evidence).
- PASS refers **only to a specific executed check**. NOT_RUN denotes unverified work, including Lua behaviour, actual enabled state and headless tests.
- A database binary asset index proves a repository path existed in that snapshot only, not that the animation, image, audio or virtual resource loads in the game. Missing resource warnings consider only the same mod; dependencies and base assets may satisfy them.
- JSON5 accepts comments/trailing commas, rejects duplicate keys, invalid UTF-8 and non-finite numbers. Text-only and binary inventories are explicitly separated.
- Schema approximation uses the reference engine's JSON schemas through Draft7 (engine advertises Draft4 but also uses if/then/const). VCMI-specific formats, custom deprecated keywords, merge, namespace resolution and runtime loader semantics are not emulated. Mod metadata findings can be errors; isolated entity schema findings are review candidates. Split definitions, namespaced patches and spells with levels.base inheritance are NOT_RUN rather than treated as complete entity definitions.
- Config registrations support standard Content mount, case-insensitive lookup and extensionless JSON/JSON5 references. Unresolved custom mounts are warnings. Config files not explicitly registered are counted as NOTICE, not declared dead.
- Deprecation rule currently covers the confirmed COMBAT_EVENT_TRIGGER rename; not a comprehensive migration catalog.
- Translation comparison covers explicitly registered language dictionaries only. Partial translations and fallback are allowed. Full localization/identifier/asset resolution and translation-loss regression are later work.
- No automatically downloaded packages or private repository access in the runner. The opt-in static cache is per mod, not per file; input inventory and audit integrity verification are repeated per invocation. No runtime cache.

## Project structure
- `qa_runner/inputs.py`: ZIP and folder inputs, audited manifests, engine reference, streaming asset index and dependency inventory.
- `qa_runner/static.py`: static rules, schema adapter and structured findings.
- `qa_runner/__main__.py`: CLI, deterministic sorting, evidence and exit codes.
- `tests/test_runner.py`: unit and synthetic integration regressions.
- `evidence/`: real Forge2k scan and test transcript.
- `RUNNER_01_04_AUDIT_PL.md`: source audit, acceptance and next steps.

No publication or merge. This is a local checkpoint, not a new repository or VCMI release.


## RUNNER-05–07 additions

### Scan all installed mods on Windows

`scan-installed` discovers direct child directories with `mod.json` in
`%LOCALAPPDATA%\vcmi\Mods`.
On Linux the default is `$XDG_DATA_HOME/vcmi/Mods`, or `~/.local/share/vcmi/Mods`.
Override with `--mods-root PATH`. Use a fresh report filename per invocation.

```powershell
py -3 runner.py scan-installed --cache-dir .qa-cache --out reports/all-01.json
py -3 runner.py scan-installed --cache-dir .qa-cache --out reports/all-02.json
```

With a fresh audit artifact, add `--audit C:\QA\VCMI-Mods-Audit-Full.zip` for schemas.
The batch dependency inventory refers to actually discovered local paths, **not enabled mod state**. An unreadable or linked mod is reported as an error or skipped; links/junctions are not followed. Each mod is inspected independently and the aggregate reports all executed checks; code 2 means an input/tool error, 1 means at least one mod failed, 0 means no detected error (not runtime PASS). Cache and report paths inside Mods are refused.

### Static cache and report comparison

```powershell
py -3 runner.py scan "$env:LOCALAPPDATA\vcmi\Mods\forge2k" --mod-id forge2k --cache-dir .qa-cache --out reports/forge-a.json
py -3 runner.py scan "$env:LOCALAPPDATA\vcmi\Mods\forge2k" --mod-id forge2k --cache-dir .qa-cache --baseline reports/forge-a.json --out reports/forge-b.json
```

- MISS runs all static rules for that mod. HIT reuses only a verified local static report when the content/path inventory and declared context match. No cached runtime conclusions. A single changed JSON invalidates its whole mod to preserve cross-file checks; unchanged mods are reused. Binary bytes are not hashed because the static checks only test resource path presence.
- Key includes text/inventory SHA, target identity, engine pin, schemas, available and enabled ID sets, asset index paths for snapshot sources, compiler executable hash/version, implementation source hashes and validator package versions.
- The cache envelope checksum detects accidental corruption, not malicious tampering. Keep cache private and trusted; delete the cache directory to force a cold run.
- In the batch, adding/removing installed mod IDs invalidates other mods conservatively; content changes in dependency mods are not interpreted as full dependency loading.
- Prior comparable reports show new/removed/unchanged exact findings; different validation context yields INCOMPARABLE (never claim fixed just because coverage changed).
- Audit ZIP integrity verification and asset inventory reads still occur before static cache lookup. Wall-clock benefit depends on input; cache is not a storage/network optimization of the weekly collector.

### Real headless smoke (Linux Debian 13 amd64)

Restore the authorized private QA environment using its own manifest-verifying restore script, separately from this checkpoint. The runner consumes the resulting trusted `restored` directory and adjacent STATUS_BUILD.json. No binary/game-data download or publishing; do not copy private data into this project. A fresh temporary user home is used per scenario. The input directory is trusted, not a general sandbox for arbitrary executable code.

```bash
python3 runner.py headless --runtime /path/to/private-qa/restored \
  --engine-sha 964577d2965ee50ed26e06db5bb209c670377d3d \
  --scenarios scenarios/core-smoke.json --out reports/core-smoke.json
```

The pin in the example is the **tested QA06F build**, not latest audit SHA; use the full SHA matching your actual restored environment. The full manifest pin must match the requested SHA, the server version must include its prefix, and the tester/server binary hashes are recorded. The selected trusted package was verified during restoration; version prefix is not an independent proof of a full binary's provenance. Do not mix with static reports pinned to another SHA.

Scenario format: JSON list, 1–100 unique IDs, integer seed, mode map or battle. Battle requires namespaced attack/defend identifiers and positive counts, with optional boolean multi/siege and rank 0–10. No arbitrary command or shell syntax. See the bundled suite. No explicit mod install/activation or arbitrary Lua/Map input is supported yet.

PASS requires zero exit code **and** exactly one map completion marker, matching seed, no known failure markers; for battle also exactly one battle completion marker and one valid AI_SUMMARY with positive actions, one result and one applied result. Ranked battle also requires two requested rank markers. Timeout or error cannot PASS. Reports include elapsed time, allowlisted structured values and stdout hash, no raw private logs. Runtime media checks are stubbed by the trusted headless test build. Core smoke is not specific spell/bonus behavior proof, and seed alone did not guarantee deterministic AI action counts on the measured runtime.


## RUNNER-08–10 additions

A report viewer uses one or more JSON evidence files, escaped text, expandable mod details and a restrictive Content Security Policy. It works offline and needs no server or JavaScript; different engine pins are explicitly flagged.

```powershell
py -3 runner.py html reports/all-01.json --out reports/all-01.html
```

Audit multiple public snapshot mods using a single verified artifact and one streaming asset-index read:

```powershell
py -3 runner.py audit-matrix --audit C:\QA\VCMI-Mods-Audit-Full.zip --matrix matrices/reference-mods.json --out reports/matrix.json
py -3 runner.py html reports/matrix.json --out reports/matrix.html
```

The alternative flag `--all-official` selects all official manifest records (potentially slow). Missing/ambiguous selectors are explicit input failures. With `--cache-dir`, individual static reports retain opt-in content-addressed caching. In matrix mode codes: 0 no errors detected, 1 static errors detected, 2 input/tool failure. Warnings are review findings, not runtime failures.

### GitHub integration

Proposed install in **misiokles/vcmi-mods-audit**:
- copy runner project sources under `tools/vcmi-qa-runner/`;
- put `.github/workflows/vcmi-qa-runner.yml` at repository root;
- omit evidence, local paths, private runtime and data.
- Workflow runs a quick self-test for PRs that change runner files. After an eligible successful full audit **on main**, a separate static report job validates run/repository/job/pin metadata and the artifact SHA256, then inspects the reference matrix (13 mods by default). A successful preflight-only run is skipped. Manual dispatch selects an explicit successful main full run ID and can ask for all official mods or strict static error gating.
- Uses repository-scoped ephemeral GITHUB_TOKEN only to read same-repository artifact metadata/ZIP; checkout credentials are not persisted. No PAT, private repositories, external artifact copy, game data or runtime execution in GitHub CI.
- Only small JSON/HTML reports uploaded, 3-day retention. By default static findings produce warning rather than masking them or failing the upstream audit workflow; input/tool errors fail this runner job. Strict manual mode returns failure on static errors.
- No schedule duplication, no production merge by the runner. The proposed workflow still needs a first successful GitHub run after merge, including verification of actual API metadata, artifact download and upload. Local unit tests, real snapshot matrix, and real same-pin private runtime smoke were executed separately. No public headless mod activation or specific scripted gameplay tests are asserted.

## Save compatibility (0.4.0)

For migration QA use one old and one new snapshot of the same mod, with a stable root ID.
Keep the actual previous build when possible. A moving branch may differ from the installed build.

    python runner.py scan new.zip --mod-id ruins-town --save-from old.zip --out migration.json
    python runner.py html migration.json --out migration.html

Both local inputs accept directories or ZIP files. The current snapshot can also come from
the existing scan --audit ... --mod ... command. Use --strict-saves for exit 1 on REVIEW or
INCOMPLETE. Ordinary static failures remain failures. Invalid inputs return 2.
Without a previous snapshot the scan marks both checks NOT_RUN. Scheduled matrix scans
do not fetch historical releases. The ordinary --baseline option compares scan findings.

Review SAVE_* findings across all packaged variants including disabled submods. Scope
matches are candidates only. Removed IDs include possible renames. Explicit patch keys
are compared literally. Numeric id fields, town buildings and object types are included.
Lua changes require manual persistence review. Static checks do not model effective load
order, scripted state, aliases, merged patches or every custom filesystem.
NO_STATIC_SIGNAL never certifies loadability.

Optional private load check for a local target, outside CI, requires a separately supplied
trusted executable adapter configured with the intended engine, mod build and preset.
The bundled map/battle driver does not implement this interface. Append
--save-driver /absolute/adapter --save-file old.vsgm1 --save-timeout 120.
The adapter receives only a temporary copy path and runs in a temporary working directory.
It must verify the engine and active preset, actually load the game, and only then return
zero and print the single line PASS SAVE_LOADED followed by a space and the lowercase
SHA-256 of the original input bytes. Send diagnostics to stderr. Any other outcome fails
the probe, without proving the save itself is corrupt. Only use trusted local software.
The runner records hashes and outcome, never the save or logs. A pass covers that fixture
only and leaves static warnings intact. For release QA repeat with saves exercising each
active edition, built structures, map objects, learned spells and persisted script state.
