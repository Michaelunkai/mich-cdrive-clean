# mich-cdrive-clean

![Rust](https://img.shields.io/badge/Rust-stable-orange) ![Platform](https://img.shields.io/badge/Platform-Windows-blue) ![License](https://img.shields.io/badge/License-MIT-green) ![Dependencies](https://img.shields.io/badge/Dependencies-0_(std_only)-brightgreen) ![Target](https://img.shields.io/badge/Free_space_target-1785_GB-ff69b4)

> **A safe, aggressive, repeatable C: drive cleaner for Windows — pure Rust, zero dependencies, one 386 KB exe.**
> Dry-run by default. `--apply` to clean. Converges to ~nothing on the second run.
> Ends every run by **verifying a hard free-space target** — and tells you exactly what stands between you and it if short.

On the author's heavily-loaded AI workstation it took C: from **1,711 GB free to 1,788 GB free** (77 GB reclaimed, verified across dozens of live runs) while a 500+ process fleet — 40+ Claude sessions, Docker, WSL distros, qBittorrent seeding 60+ torrents, game-install daemons — kept running the whole time. Nothing they use was touched.

---

## What makes it different

| Ordinary cleaners | mich-cdrive-clean |
|---|---|
| "Trust me" black-box scans | **60+ named rules** — nothing is touched that a rule doesn't name |
| One-shot buttons | **Convergent**: run it daily, it harvests whatever regrew (npm/temp caches, update leftovers, stale app versions) |
| Deletes what looks unused | **Locked files are never forced**; app-version dirs are deleted **all-or-nothing** (a dir with any held file is skipped whole — running installs can't be half-deleted) |
| Silent about the ceiling | Prints **`TARGET 1785 GB: HELD (…)`** — or the exact shortfall and the lever that closes it |
| Fake "boost" wins | Real fights: retires qBittorrent staging torrents via the daemon's own marker protocol, purges the 6 GB ACL-locked Delivery-Optimization cache via the supported API, holds the pagefile config against repair suites that keep rewriting it |

## The rule catalog

**Machine temp & OS internals** — `C:\Temp` scratch, `Windows\Temp`, `%TEMP%`, WU download cache, CBS/DISM logs (7d), CbsTemp servicing leftovers (1d), `SoftwareDistribution.old_*` repair leftovers (found 2.58 GB in the wild), `catroot2.bak-*`/`.old`, WDI boot ETLs, archived event logs, WER reports, MEMORY.DMP, minidumps, LiveKernelReports, repair-cycle `configfix` registry snapshots (14d), dead installers (`vc_redist`/`vstor_redist` bundles, AMD chipset extraction caches, Macrium `.BAK`).

**GPU / browser / package caches** — D3DSCache, NVIDIA DX/GLCache, AMD Dx/Dx9/GL/VkCache, Chrome/Edge **cache dirs only** (logins untouched), npm/pip/uv/cargo-registry caches, playwright-mcp profiles.

**Stale app versions (the "Claude" feature)** — AnthropicClaude `app-*` keep-newest + stale `.nupkg` + `claude.exe.old`; claude CLI `.local` versions keep-newest; **Roaming claude-code old versions compared by version string** (mtime lies — a re-extracted old build looks new) with the all-or-nothing in-use guard; Defender platforms keep-newest-2; duplicate gh CLI (stale user-scope copy); Kiri updater msis; ZCode updater caches/crashes/logs; IMDb dataset cache as a 2-hour elastic reserve.

**Recurring space wars, automated** —

- **`qb-c-sources`**: a zero-dependency HTTP client (raw `TcpStream`, no crates) talks to the local qBittorrent WebUI, finds any torrent staged into `C:\qb-moved-sources`, retires it with the GameAutoInstall daemon's own `user-deleted-torrents.txt` marker protocol, deletes torrent + files, sweeps leftovers. E:/F: media libraries are never touched; qB unreachable ⇒ never blind-deletes. (This daemon re-staged 15–50 GB repacks twice; the class is now extinct.)
- **Delivery Optimization**: the file walker is useless here (NetworkService ACLs) — the exe calls `Delete-DeliveryOptimizationCache` and caps the cache at 1 GB by policy. A 5.9 GB pile was found and killed on day one of this rule.
- **Pagefile guard**: asserts *both* `AutomaticManagedPagefile=false` *and* fixed `16384/65536` on every run — compiled, so hostile repair suites can't text-edit it back to 48–96 GB. (Root cause of three mysterious −16 GB drops: the machine's own `addph` profile function flips auto-managed on, under which Windows ignores any fixed config.)
- **`*.reloc-old` sweep**: leftovers of the byte-verified junction-relocation program (VS BuildTools, Windows Kits, Package Cache, dotnet, Python, gradle, Adoptium, WinLibs, rustup, npm, uv, omp, laya, codex, Reference Assemblies… all live on a second drive and work through junctions — zero deletions, zero functional loss).

**v1.5.0 additions (hang-proof + extra rules)** — every rule runs on its own worker thread with a per-rule timeout (`--rule-timeout`, default 300 s) and a global budget (`--max-secs`, default 3600 s); a stuck rule is cancelled and skipped and the run continues. External commands and the qB HTTP call have timeouts and read caps. New `x-*` rules (age-gated / keep-newest): cargo `wu-*-target` dirs in `C:\Temp\claude`, Playwright-MCP snapshots, ZCode artifacts/image-cache/rollout/backups, Plex logs and DB backups, Tailscale logs, `WebCache.old`, NVIDIA ComputeCache, PowerShell/netboost backup files, rustup offline HTML docs. Docker, WSL2, WinSxS, Installer and pagefile are denylisted by a unit test.

**v1.9.0 additions** — new age-gated `x-*` rules: `x-npm-cacache` / `x-npm-cacache-u` (npm `_cacache` > 7d), `x-def-mpcache` / `x-def-mpcache-f` (Defender MpCache > 3d), `x-googleupdater-crx` / `x-googleupdater-crx2` (GoogleUpdater `crx_cache` > 7d), `x-ctx-test` (Git `ctx_test` scratch blob > 2d), `x-openmausbot-upd` (updater installer > 3d). Version bumped to 1.9.0.

Also new in v1.9.0: `x-wer-reportqueue` / `x-wer-reportarch` (WER ReportQueue/ReportArchive under ProgramData only, > 7d); browser caches `x-br-{edge,chrome,brave}-cache` and `x-br-{edge,chrome,brave}-sw-cachestorage` (only dirs named `Cache` / `CacheStorage` > 2d, no profile data); `x-mc-gradle-zip` (gradle zips > 3d); and `x-evtx-clear` (clears Windows event logs via `wevtutil cl`; the Security log is never touched).

**v1.16.1 — safety fixes** — restore points are never deleted or capped any more (`--apply` removed a new point seconds after it was made). Version folders are compared as numbers (2.1.99 < 2.1.358). Files under `C:\Temp\claude` are left to their own rules, `*.bak` files in Documents are not touched, and crash dump settings stay as they are.

**v1.11.0 additions** (deep C: scan 2026-12-10) — `x-nvapp-ota` (NVIDIA App OTA update payloads > 1d, ~0.9 GB), `x-vs-pkgcache` (Visual Studio `Packages` payload cache > 7d, `_*` metadata kept, ~0.6 GB); `--deep` now runs DISM `/StartComponentCleanup /ResetBase` (superseded WinSxS components removed permanently — installed updates can no longer be uninstalled). Scan also confirmed 0 orphaned `Windows\Installer` packages.

**v1.12.0 — generic + fast** — new `src/rules_generic.rs`, rules that need no per-app names: `g-version-stacks` keeps only the newest of any sibling version dirs (`1.2.3`, `v1.2.3`, `app-1.2.3`) under AppData, `.local`, ProgramData and Program Files (numeric compare, idle > 2 d, all-or-nothing in-use guard; side-by-side frameworks like dotnet/PhysX/Python/JDK excluded); `g-stale-installers` (msi/msp/msix/appx and `*setup*`/`*installer*` exe in Downloads/Desktop/home/`C:\`/`C:\Temp` > 3 d); `g-msicache` (vendor `MSICache` duplicate MSIs > 1 d). Rules now run on a worker pool across all cores with live `[n/N] time freed rule` progress, plus a "slowest rules" line; dry run went from 26 s to 4 s (36 Electron-cache walks merged into 6; Windows leftover searches made top-level only). `MICH_VERBOSE=1` lists every version dir targeted.

**v1.13.0 — from a 25-agent parallel deep scan** — new generic rules: `g-pwmcp-profiles` (Playwright-MCP Chrome session profiles idle > 3 d, newest kept; 604 MB on first run), `g-outdated-bins` (`bun.exe.outdated` style self-update leftovers, 110 MB), `g-gradle-dists` (older Gradle wrapper dists idle > 14 d), `g-claude-plugin-versions` (older Claude Code plugin cache versions), `g-npx-cache` (npm `_npx` > 7 d), `g-claude-skill-trash`, `g-claude-pwmcp`, `g-serena-logs`, `g-zcode-backup`, `g-config-bak-dirs` (`~/.config/*.stub-bak-*`), `g-script-baks` (script/config `.bak`/`.bak-*`/`.broken*`/`.before-*` copies whose original exists, newest 3 kept), `g-app-logs` (`*.log`, rotated logs, `*.etl` > 14 d across AppData/ProgramData/tool dirs). Idleness is judged by newest *file* mtime (directory mtimes move when caches inside are pruned). Verified **not** junk and left alone: uv Python patch dirs (targets of uv's own junctions), the Desktop app's bundled `claude-code` version, game saves, qBittorrent state, DriverStore (no duplicate published drivers), `Windows\Installer` (0 orphans).

**v1.14.0 — 40-agent scan, round 3** — `--compress` is now pure Rust: it drives `compact.exe /exe:lzx` over Program Files, Program Files (x86), dev-tool dirs and vendor ProgramData, **only for safe file types and never `.sys` drivers** (nothing deleted; `compact /u` undoes it; first run gained 6.37 GB). The old PowerShell `compress.ps1` path, which compressed every file type, is removed. New rules: `g-test-data-dirs` (`test-data-<timestamp>` test-harness dumps, 896 MB found inside System32), `g-crash-telemetry` (`Saved\Crashes`, `sentry`, Crashpad reports, BrowserMetrics `*.pma` > 14 d), `g-aside-installs` (`<app>.broken`/`.old` renamed-aside app dirs idle > 7 d, only while the live `<app>` folder exists), `g-hiberfil-guard` (a stray `hiberfil.sys` while hibernation is disabled → `powercfg /h off`; an 18.7 GB one was planted by a third-party repair tool).

**v1.15.0 — pagefile hands-off, cold compression** — the pagefile is **never touched by default**: `c-pagefile`, `c-swapfile` and the `PagingFiles`/`AutomaticManagedPagefile` assert run only with `--pagefile`. The fixed 1785 GB target (only reachable by shrinking the pagefile) is gone. Every `--apply` instead prints C: total, the kept pagefile/swapfile size and what everything else uses. `--deep` now keeps update rollback (`StartComponentCleanup` without `/ResetBase`); add `--resetbase` for the irreversible version. New `--compress-cold` (also part of `--compress`) uses NTFS **XPRESS16K** (fast decompress) only on cold data: Corsair iCUE game-SDK effect profiles (`ProgramData\Corsair\CUE5\GameSDKEffects\*.cueprofile`, 1.55 GB, measured 7.3:1, ~1.4 GB back; a 12 MB profile reads in ~6 ms; re-runs cost ~20 ms). Measured and rejected: `Windows\Installer` / `Package Cache` MSIs compress 2 % (not worth it), DriverStore holds no duplicate drivers. The `rustcc` wrapper fix makes no-arg `rustcc` really `--apply`: `$a = if (..) {..} else { @('--apply') }` became the string `--apply`, which splatted as `- - a p p l y`, so every run was a silent dry run.

**v1.16.0: from a review of the 10,000 largest files on C:** These new rules only touch provably dead copies:
- `g-old-renamed-exes`: `<tool>.old-<pid>.exe` self-update renames beside a *newer* live `<tool>.exe`, older than 7 d. Found `claude-mem.old-41252.exe`, 110 MB.
- `g-stale-apks`: downloaded `*.apk`/`*.xapk` in Downloads, Desktop, home, `C:\`, `C:\Temp` and Git's own `home\<user>` (used as `$HOME` by misconfigured shells), older than 14 d. Found a 140 MB YouTube APK.
- `x-pslz-bak-ps5`: the Windows PowerShell twin of `x-pslz-bak`, keeping the newest 3. Freed 13 × 6 MB profile copies.
- `g-offsite-browser-caches`: component and cache dirs only (`component_crx_cache`, `ProvenanceData`, `Cache`, `Code Cache`, `GPUCache` ...) of Chromium user-data dirs found outside AppData, which are automation profiles. They are cleared only when the whole profile is idle for more than 3 d (newest file in the profile). Cookies, logins and the work files around them are never touched. `~\wk\i19531\ud` holds 378 MB.
- `--compress-cold` also covers PSScriptAnalyzer `compatibility_profiles\*.json`: 4 copies × 278 MB, 7.7:1 with XPRESS16K, and a 32 MB profile reads in about 12 ms. Copies still under classic LZNT1 (3.6:1) are recompressed with `/f`, but only while such files exist.

**Bug fix (data safety):** `g-app-logs` no longer treats database write-ahead logs as logs. It skips LevelDB `NNNNNN.log` and any `*.log` in a LevelDB dir (`CURRENT`, `MANIFEST-*`, `*.ldb`, `*.sst`) or an ESE dir (`*.chk`, `*.jrs`: BITS `edb.log`, WebCache `V01.log`). Electron `Session Storage`, `shared_proto_db` and `GCM Store` were reachable before.

**Reviewed and deliberately not deleted:**
- pagefile and swapfile.
- WSL `ext4.vhdx` (2.32 GB in use inside).
- Nod's runtime disk and its pending 0.10.15 update. Nod is installed on F: and ran today.
- Wand `app.asar*.backup`, the revert copy of today's patch.
- The live Edge automation profile `EdgeProf17`.
- Edge's four `msedge.dll` paths: these are hardlinks of one file, so deleting them frees nothing.
- `*.sqlite-wal` / `graph.db-wal`.
- `Security.evtx`.
- Game saves.
- An unsigned "Direct X 13.0.2.4" Advanced Installer bootstrap MSI in `Roaming\Microsoft`. It is not installed and Defender found nothing, but it is suspicious, so it is reported, not auto-deleted.

## Safety model

1. Only rule-named targets are walked. 2. A global **PROTECTED prefix list** (`Windows\Installer`, `Package Cache`, `WinSxS`, `DriverStore`, live session dirs, the tool's own folder) is checked before **every** deletion. 3. Reparse points are never crossed — junction relocations can't be double-counted or broken. 4. Locked files are skipped, never forced — close the app, run again. 5. Age gates everywhere (2 h – 30 d per category) so nothing in-flight dies. 6. App-version dirs: **all-or-nothing** (`tree_in_use` guard). 7. Multi-GB optional wins (Docker app dir, WSL disks, unused venvs) are printed as *your* decision — never taken.

## Install & usage

Download **`mich-cdrive-clean.exe`** from the [latest release](https://github.com/Michaelunkai/mich-cdrive-clean/releases/latest) (~386 KB, static, no runtime).

```text
mich-cdrive-clean                    dry run — reports what WOULD be freed (default, always safe)
mich-cdrive-clean --apply            clean + DO-cache cap; reports C: total / kept pagefile / everything else
mich-cdrive-clean --apply --compress-cold   + XPRESS16K on cold data only (Corsair effect profiles)
mich-cdrive-clean --apply --deep     additionally DISM StartComponentCleanup (rollback kept) + VSS cap (5-20 min)
mich-cdrive-clean --apply --pagefile pagefile/swapfile rules + F: pagefile assert (off by default)
mich-cdrive-clean --tips             only the big optional wins
```

Elevated shell recommended (system rules skip quietly otherwise). Run as often as you like — it converges.

## Campaign diary (all numbers real, 2026-11-05 → 11-08)

| Day | Event |
|---|---|
| 05 | Baseline **1,711 GB** → 1,720 held. Temp, stale Electron/CLI versions, caches, quarantined a cryptominer, 25 GB of dev tooling junctioned to F:. VSS capped. |
| 06 | Daemon re-staged *The Thaumaturge* (15.6 GB) — qb-c-sources rule born. Update-repair leftovers **+2.58 GB**. Live junction wave **+5.99 GB**. Held 1,775.64. First sabotage found: repair suite rewrote the pagefile config before every boot. |
| 07 | Watchdog deployed — and found **edited on disk** (constants swapped). Rewritten tamper-resistant (computed values). |
| 08 | Root cause: profile `addph` sets `AutomaticManagedPagefile` — flag cleared in binary + watchdog. **Delivery-Optimization 5.9 GB** purge + 1 GB cap. Old-version cleanup (claude-code 2.1.317 +322 MB, dup gh, dead installers). Reboot lands 16 GB pagefile. |
| End | **`TARGET 1785 GB: HELD (1,788.67 GB free)`** — margin 13.7 GB, converging runs harvest only megabytes of drift. Docker, WSL, Codex, 60+ torrents, every login and project: intact. |

## Build from source

```text
cargo build --release          # or: cargo test && cargo build --release
```

One file (`src/main.rs`), std-only: wide-string FFI (`GetDiskFreeSpaceExW`, `SHEmptyRecycleBinW`, `IsUserAnAdmin`), a hand-rolled HTTP/1.0 client for the qB WebUI, Hinnant's civil-date algorithm, and a tiny rules engine. 7 unit tests cover wildcards, size formatting, protection prefixes, age arithmetic, JSON parsing and the qB torrent scanner.

## License

MIT — see [LICENSE](LICENSE).
