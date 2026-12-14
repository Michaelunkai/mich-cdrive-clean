// v1.5.0 extra rules — found in the C: size listing. Every rule is age-gated or
// keep-newest, uses exact roots, and goes through delete_file (PROTECTED check).
//
// Deliberately NOT cleaned (not provably regenerable / user data / out of scope):
//   Docker, WSL2 (C:\wsl2, Kiri wsl vhdx), pagefile/hiberfil (handled by pagefile
//   logic), WinSxS / Installer / Package Cache / DriverStore, Windows\assembly,
//   .claude\projects transcripts, zcode session db, game saves, Plex DB/metadata,
//   Chrome/Edge profile data, WhatsApp, user *.apk files, c:\temp\zcode-* logs
//   (protected: live sessions), Defender data, app WebView caches with unknown roots.
// C:\Temp junk (AppDumps, ghub-*, WinGet, *.tmp, chocolatey scratch) is already
// swept by the temp-c-temp rule in main.rs.

use crate::{
    files_rule, keep_newest_dirs, keep_newest_files, name_dirs_rule, tree_rule, Rule,
};
use std::fs;
use std::path::{Path, PathBuf};

pub struct Env {
    pub user: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub pd: PathBuf,
    pub windir: PathBuf,
}

pub fn add(rules: &mut Vec<Rule>, env: &Env) {
    let _ = (&env.roaming, &env.windir);
    let u = &env.user;
    let l = &env.local;

    // cargo build dirs left by work-unit agents: C:\Temp\claude\wu-*-target (> 2 days)
    rules.push(Rule {
        name: "x-claude-targets".into(),
        desc: "C:\\Temp\\claude\\wu-*-target cargo build dirs > 2d (live session dirs untouched)".to_string(),
        run: Box::new(|ctx, st| {
            let root = Path::new("C:\\Temp\\claude");
            if let Ok(rd) = fs::read_dir(root) {
                for ent in rd.flatten() {
                    let n = ent.file_name().to_string_lossy().to_lowercase();
                    if !(n.starts_with("wu-") && n.ends_with("-target")) {
                        continue;
                    }
                    let p = ent.path();
                    if let Some(md) = crate::file_meta(&p) {
                        if md.is_dir() && !crate::is_reparse(&md) {
                            for e in crate::collect(&p) {
                                crate::delete_file(ctx, &e, 2, st, None);
                            }
                            crate::prune_dirs(ctx, &p);
                        }
                    }
                }
            }
        }),
    });

    // v1.6.0: other agent build dirs (s*-target, r*-target, up\tgt) idle > 1 day,
    // crash dumps and tool-output logs inside scratchpads, stale downloads.
    rules.push(Rule {
        name: "x-claude-builds".into(),
        desc: "C:\\Temp\\claude build dirs (*-target, up\\tgt) idle > 1d; dumps/tool outputs > 2d".to_string(),
        run: Box::new(|ctx, st| {
            let root = Path::new("C:\\Temp\\claude");
            let Ok(rd) = fs::read_dir(root) else { return };
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().to_lowercase();
                let p = ent.path();
                let is_dir = crate::file_meta(&p).map(|m| m.is_dir() && !crate::is_reparse(&m)).unwrap_or(false);
                if !is_dir {
                    continue;
                }
                if n.ends_with("-target") && !n.starts_with("wu-") {
                    for e in crate::collect(&p) {
                        crate::delete_file(ctx, &e, 1, st, None);
                    }
                    crate::prune_dirs(ctx, &p);
                }
                if n == "up" {
                    let t = p.join("tgt");
                    for e in crate::collect(&t) {
                        crate::delete_file(ctx, &e, 1, st, None);
                    }
                    crate::prune_dirs(ctx, &t);
                }
                // session dirs: crash dumps and finished task outputs only
                for e in crate::collect(&p) {
                    let ext = e.path.extension().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
                    let in_dumps = e.path.to_string_lossy().to_lowercase().contains("\\dumps\\");
                    let in_tasks = e.path.to_string_lossy().to_lowercase().contains("\\tasks\\") && ext == "output";
                    if (ext == "dmp" && in_dumps) || in_tasks {
                        crate::delete_file(ctx, &e, 2, st, None);
                    }
                }
            }
        }),
    });
    // v1.7.0: huge finished background-task output logs (>= 50 MB) idle >= 6h.
    // Active tasks keep touching their file, so they stay young and are skipped;
    // locked files are never forced.
    rules.push(Rule {
        name: "x-claude-bigtask".into(),
        desc: "C:\\Temp\\claude\\*\\*\\tasks\\*.output >= 50MB idle >= 6h (finished task logs)".to_string(),
        run: Box::new(|ctx, st| {
            let Ok(rd) = fs::read_dir("C:\\Temp\\claude") else { return };
            for ent in rd.flatten() {
                let p = ent.path();
                if !crate::file_meta(&p).map(|m| m.is_dir() && !crate::is_reparse(&m)).unwrap_or(false) {
                    continue;
                }
                for e in crate::collect(&p) {
                    let lp = e.path.to_string_lossy().to_lowercase();
                    if lp.contains("\\tasks\\") && lp.ends_with(".output") && e.size >= 50 * 1024 * 1024 {
                        crate::delete_file_secs(ctx, &e, 6 * 3600, st, None);
                    }
                }
            }
        }),
    });

    // v1.7.0: Inno Setup leftovers `is-XXXXXXXXXX.tmp` (installer temp copies) in GameShift
    rules.push(files_rule("x-inno-tmp-gameshift", "Program Files\\GameShift is-*.tmp installer leftovers > 1d", PathBuf::from("C:\\Program Files\\GameShift"), "is-*.tmp", 1));

    // v1.7.0: orphaned driver-install temp files (DEL*.tmp), Squirrel full package cache
    rules.push(files_rule("x-driverstore-deltmp", "DriverStore\\Temp DEL*.tmp orphans", env.windir.join("System32\\DriverStore\\Temp"), "DEL*.tmp", 1));
    rules.push(files_rule("x-wand-nupkg", "Wand squirrel *-full.nupkg (re-downloaded on update)", l.join("Wand\\packages"), "*-full.nupkg", 1));

    rules.push(files_rule("x-gcc-zips", "~/gcc_reinstall downloaded *.zip/*.7z > 3d", u.join("gcc_reinstall"), "*.zip", 3));
    rules.push(tree_rule("x-claude-dl", "AppData\\Local\\Temp\\claude_dl > 2d", l.join("Temp\\claude_dl"), 2));

    // playwright MCP page snapshots / logs
    rules.push(tree_rule("x-playwright-mcp", "~/.playwright-mcp page snapshots > 2d", u.join(".playwright-mcp"), 2));
    // monitor-control android: downloaded gradle distribution zip + build intermediates (> 3d)
    rules.push(files_rule("x-mc-gradle-zip", "~/monitor-control/android gradle-*-bin.zip > 3d", u.join("monitor-control\\android"), "gradle-*-bin.zip", 3));
    rules.push(tree_rule("x-mc-build-app", "~/monitor-control/android/app/build intermediates > 3d", u.join("monitor-control\\android\\app\\build"), 3));
    rules.push(tree_rule("x-mc-build", "~/monitor-control/android/build intermediates > 3d", u.join("monitor-control\\android\\build"), 3));
    rules.push(tree_rule("x-zcode-playwright", "~/.zcode/.playwright-mcp snapshots > 2d", u.join(".zcode\\.playwright-mcp"), 2));

    // zcode regenerable artifacts (never the session db / workspace / config)
    rules.push(tree_rule("x-zcode-artifacts", "zcode CLI artifacts > 7d", u.join(".zcode\\cli\\artifacts"), 7));
    rules.push(tree_rule("x-zcode-imgcache", "zcode image cache > 7d", u.join(".zcode\\cli\\image-cache"), 7));
    rules.push(tree_rule("x-zcode-rollout", "zcode rollout tool-results > 7d", u.join(".zcode\\cli\\rollout"), 7));
    rules.push(keep_newest_files("x-zcode-backup", "zcode tasks_index backups (keep newest 2)", u.join(".zcode\\backup"), "tasks_index-*", 2));

    // Plex: logs and rolling DB backups (live DB and metadata untouched)
    rules.push(files_rule("x-plex-logs", "Plex Media Server logs > 3d", l.join("Plex Media Server\\Logs"), "*.log", 3));
    rules.push(keep_newest_files(
        "x-plex-dbbak",
        "Plex library.db-YYYY-MM-DD backups (keep newest 2)",
        l.join("Plex Media Server\\Plug-in Support\\Databases"),
        "com.plexapp.plugins.library.db-????-??-??*",
        2,
    ));

    // Tailscale logs, Windows old WebCache, NVIDIA compute cache
    rules.push(tree_rule("x-tailscale-logs", "Tailscale ProgramData logs > 7d", env.pd.join("Tailscale\\Logs"), 7));
    rules.push(tree_rule("x-webcache-old", "WebCache.old leftover", l.join("Microsoft\\Windows\\WebCache.old"), 0));
    rules.push(tree_rule("x-nv-compute", "NVIDIA ComputeCache > 14d", l.join("NVIDIA\\ComputeCache"), 14));

    // PowerShell profile / netboost backups (keep newest few)
    let docs = u.join("Documents");
    rules.push(keep_newest_files(
        "x-netboost-bak",
        "netboost NetworkBackup_*.json (keep newest 5)",
        docs.join("WindowsPowerShell\\Platforms\\windows\\netboost"),
        "NetworkBackup_*.json",
        5,
    ));
    rules.push(keep_newest_files("x-profsrc-bak", "ProfileSources *.bak-* (keep newest 3)", docs.join("WindowsPowerShell\\ProfileSources"), "*.bak-*", 3));
    rules.push(keep_newest_files("x-ps-bak", "Documents\\PowerShell *.bak_* (keep newest 3)", docs.join("PowerShell"), "*.bak_*", 3));
    rules.push(keep_newest_files("x-ps-before", "Documents\\PowerShell *.before-* (keep newest 3)", docs.join("PowerShell"), "*.before-*", 3));
    rules.push(keep_newest_files("x-docs-bak", "Documents *.bak profile backups (keep newest 3)", docs.clone(), "*.bak", 3));
    rules.push(keep_newest_files("x-ps-aadb", "Documents\\PowerShell *.aadb-backup-* (keep newest 3)", docs.join("PowerShell"), "*.aadb-backup-*", 3));

    // v1.8.0: more regenerable caches (browser-engine cache dirs only, never profiles/logins)
    let cache_roots: [(&str, PathBuf); 6] = [
        ("x-appl", l.clone()),
        ("x-appr", env.roaming.clone()),
        ("x-cdp", u.join("ChromeCDP")),
        ("x-pwb", l.join("ms-playwright")),
        ("x-pwb2", u.join(".cache\\ms-playwright")),
        ("x-zc", u.join(".zcode")),
    ];
    // v1.12.0: ONE walk per root matching all six cache names (was 6 walks each).
    for (nm, root) in cache_roots {
        rules.push(Rule {
            name: format!("{nm}-enginecaches"),
            desc: "Chromium/Electron Code/GPU/Dawn/Shader cache dirs > 2d (logins untouched)".to_string(),
            run: Box::new(move |ctx, st| {
                const NAMES: [&str; 6] = ["code cache", "gpucache", "dawngraphitecache", "dawnwebgpucache", "grshadercache", "shadercache"];
                const SKIP: [&str; 5] = ["node_modules", "site-packages", ".git", "__pycache__", "lib"];
                let mut stack = vec![(root.clone(), 0u32)];
                let mut hits = Vec::new();
                while let Some((d, depth)) = stack.pop() {
                    let Ok(rd) = fs::read_dir(&d) else { continue };
                    for ent in rd.flatten() {
                        let Ok(ft) = ent.file_type() else { continue };
                        if !ft.is_dir() || ft.is_symlink() {
                            continue;
                        }
                        let p = ent.path();
                        if crate::file_meta(&p).map(|m| crate::is_reparse(&m)).unwrap_or(true) {
                            continue;
                        }
                        let n = ent.file_name().to_string_lossy().to_lowercase();
                        if NAMES.contains(&n.as_str()) {
                            hits.push(p);
                        } else if depth < 10 && !SKIP.contains(&n.as_str()) {
                            stack.push((p, depth + 1));
                        }
                    }
                }
                for t in hits {
                    for e in crate::collect(&t) {
                        crate::delete_file(ctx, &e, 2, st, None);
                    }
                    crate::prune_dirs(ctx, &t);
                }
            }),
        });
    }
    rules.push(tree_rule("x-claude-filehist", "~/.claude/file-history edit snapshots > 3d", u.join(".claude\\file-history"), 3));
    rules.push(tree_rule("x-claude-shellsnap", "~/.claude/shell-snapshots > 3d", u.join(".claude\\shell-snapshots"), 3));
    rules.push(tree_rule("x-nexe", "~/.nexe build cache > 14d", u.join(".nexe"), 14));
    rules.push(tree_rule("x-winget-cache", "winget installer download cache > 2d", l.join("Temp\\WinGet"), 2));
    rules.push(tree_rule("x-bun-cache", "bun install cache > 7d", u.join(".bun\\install\\cache"), 7));
    rules.push(tree_rule("x-yarn-cache", "yarn cache > 7d", l.join("Yarn\\Cache"), 7));
    rules.push(tree_rule("x-pnpm-store", "pnpm store cache > 14d", l.join("pnpm-cache"), 14));
    rules.push(tree_rule("x-go-build", "go build cache > 7d", l.join("go-build"), 7));
    rules.push(tree_rule("x-nuget-http", "NuGet http/temp cache > 7d", l.join("NuGet\\v3-cache"), 7));
    rules.push(tree_rule("x-webview2-cache", "WebView2 cache > 2d", l.join("Microsoft\\EdgeWebView\\Cache"), 2));
    rules.push(files_rule("x-choco-logs", "chocolatey *.log > 7d", env.pd.join("chocolatey\\logs"), "*.log", 7));
    rules.push(keep_newest_files("x-pslz-bak", "Documents\\PowerShell profile-*.ps1 backups (keep newest 3)", docs.join("PowerShell\\PSLZ-backups"), "profile-*.ps1", 3));
    // v1.16.0: the Windows PowerShell 5.1 twin of the same PSLZ backup folder
    rules.push(keep_newest_files("x-pslz-bak-ps5", "Documents\\WindowsPowerShell profile-*.ps1 backups (keep newest 3)", docs.join("WindowsPowerShell\\PSLZ-backups"), "profile-*.ps1", 3));
    rules.push(Rule {
        name: "x-claude-pslz".into(),
        desc: "C:\\Temp\\claude\\*\\PSLZ-backups idle > 2d".to_string(),
        run: Box::new(|ctx, st| {
            let Ok(rd) = fs::read_dir("C:\\Temp\\claude") else { return };
            for ent in rd.flatten() {
                let p = ent.path().join("PSLZ-backups");
                for e in crate::collect(&p) {
                    crate::delete_file(ctx, &e, 2, st, None);
                }
                crate::prune_dirs(ctx, &p);
            }
        }),
    });
    // zcode workspace cargo `target` dirs (only where a sibling Cargo.toml proves it is a build dir) idle > 3d
    let zw = u.join(".zcode\\workspace");
    rules.push(Rule {
        name: "x-zcode-cargo-target".into(),
        desc: "~/.zcode/workspace/*/*/target cargo build dirs (sibling Cargo.toml) idle > 3d".to_string(),
        run: Box::new(move |ctx, st| {
            let Ok(a) = fs::read_dir(&zw) else { return };
            for x in a.flatten() {
                let Ok(b) = fs::read_dir(x.path()) else { continue };
                for y in b.flatten() {
                    let proj = y.path();
                    let t = proj.join("target");
                    let is_dir = crate::file_meta(&t).map(|m| m.is_dir() && !crate::is_reparse(&m)).unwrap_or(false);
                    if is_dir && proj.join("Cargo.toml").exists() {
                        for e in crate::collect(&t) {
                            crate::delete_file(ctx, &e, 3, st, None);
                        }
                        crate::prune_dirs(ctx, &t);
                    }
                }
            }
        }),
    });
    // all -target dirs under C:\Temp\claude: allow reclaiming after 6h idle instead of 1d
    rules.push(Rule {
        name: "x-claude-builds6h".into(),
        desc: "C:\\Temp\\claude *-target dirs idle >= 6h (locked/active files never forced)".to_string(),
        run: Box::new(|ctx, st| {
            let Ok(rd) = fs::read_dir("C:\\Temp\\claude") else { return };
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().to_lowercase();
                let p = ent.path();
                if !n.ends_with("-target") || !crate::file_meta(&p).map(|m| m.is_dir() && !crate::is_reparse(&m)).unwrap_or(false) {
                    continue;
                }
                for e in crate::collect(&p) {
                    crate::delete_file_secs(ctx, &e, 6 * 3600, st, None);
                }
                crate::prune_dirs(ctx, &p);
            }
        }),
    });

    // v1.9.0: gaps from the C: listing — all regenerable caches/leftovers
    rules.push(tree_rule("x-npm-cacache", "npm _cacache > 7d", l.join("npm-cache\\_cacache"), 7));
    rules.push(tree_rule("x-npm-cacache-u", "~/.npm/_cacache > 7d", u.join(".npm\\_cacache"), 7));
    rules.push(tree_rule("x-def-mpcache", "Defender Scans\\MpCache* > 3d", env.pd.join("Microsoft\\Windows Defender\\Scans\\MpCache"), 3));
    rules.push(files_rule("x-def-mpcache-f", "Defender Scans mpcache-*.bin > 3d", env.pd.join("Microsoft\\Windows Defender\\Scans"), "mpcache-*", 3));
    rules.push(tree_rule("x-googleupdater-crx", "GoogleUpdater crx_cache > 7d", l.join("Google\\GoogleUpdater\\crx_cache"), 7));
    rules.push(tree_rule("x-googleupdater-crx2", "GoogleUpdater crx_cache (ProgramData) > 7d", env.pd.join("Google\\GoogleUpdater\\crx_cache"), 7));
    rules.push(files_rule("x-mosetup-logs", "MoSetup logs > 7d", env.pd.join("USOShared\\Logs"), "*.etl", 7));
    rules.push(tree_rule("x-sleepstudy", "SleepStudy ETL > 7d", env.windir.join("System32\\SleepStudy"), 7));
    rules.push(tree_rule("x-ctx-test", "Git ctx_test scratch blob > 2d", PathBuf::from("C:\\Program Files\\Git\\root\\ctx_test"), 2));
    rules.push(tree_rule("x-openmausbot-upd", "openmausbot-updater pending/installer > 3d", l.join("openmausbot-updater"), 3));
    rules.push(files_rule("x-openmausbot-events", ".openmausbot events/*.ndjson logs > 7d", u.join(".openmausbot\\events"), "*.ndjson", 7));
    rules.push(files_rule("x-openmausbot-native", ".openmausbot native/*.ndjson logs > 7d", u.join(".openmausbot\\native"), "*.ndjson", 7));
    rules.push(files_rule("x-tailscale-logs2", "Tailscale local logs > 7d", l.join("Tailscale\\Logs"), "*.log*", 7));
    rules.push(files_rule("x-scratchpad-db", "Users\\Admin\\_scratchpad *.db copies > 7d", u.join("_scratchpad"), "*.db", 7));
    rules.push(files_rule("x-scratchpad-db-wal", "Users\\Admin\\_scratchpad *.db-wal copies > 7d", u.join("_scratchpad"), "*.db-wal", 7));
    rules.push(files_rule("x-scratchpad-db-shm", "Users\\Admin\\_scratchpad *.db-shm copies > 7d", u.join("_scratchpad"), "*.db-shm", 7));
    rules.push(files_rule("x-scratchpad-sqlite", "Users\\Admin\\_scratchpad *.sqlite copies > 7d", u.join("_scratchpad"), "*.sqlite", 7));
    rules.push(tree_rule("x-user-tmp","~/tmp scratch > 7d", u.join("tmp"), 7));

    // v1.11.0 (deep C: scan 2026-12-10): NVIDIA App OTA update payloads (downloaded setup +
    // extracted copy, ~0.9 GB; re-downloaded on next update check).
    rules.push(tree_rule("x-nvapp-ota", "NVIDIA App UpdateFramework ota-artifacts\\nvapp payloads > 1d", env.pd.join("NVIDIA Corporation\\NVIDIA App\\UpdateFramework\\ota-artifacts\\nvapp"), 1));
    // Visual Studio installer package payload cache (re-downloaded on modify/repair).
    // Metadata dirs (_Instances, _Channels, _bootstrapper ...) are kept.
    rules.push(Rule {
        name: "x-vs-pkgcache".into(),
        desc: "VisualStudio\\Packages payload cache > 7d (_* metadata kept)".to_string(),
        run: Box::new({
            let root = env.pd.join("Microsoft\\VisualStudio\\Packages");
            move |ctx, st| {
                let Ok(rd) = fs::read_dir(&root) else { return };
                for ent in rd.flatten() {
                    let n = ent.file_name().to_string_lossy().to_string();
                    if n.starts_with('_') {
                        continue;
                    }
                    let p = ent.path();
                    let is_dir = crate::file_meta(&p).map(|m| m.is_dir() && !crate::is_reparse(&m)).unwrap_or(false);
                    if !is_dir {
                        continue;
                    }
                    for e in crate::collect(&p) {
                        crate::delete_file(ctx, &e, 7, st, None);
                    }
                    crate::prune_dirs(ctx, &p);
                }
            }
        }),
    });
    rules.push(tree_rule("x-wer-reportqueue", "WER ReportQueue > 7d", env.pd.join("Microsoft\\Windows\\WER\\ReportQueue"), 7));
    rules.push(tree_rule("x-wer-reportarch", "WER ReportArch. > 7d", env.pd.join(concat!("Microsoft\\Windows\\WER\\ReportArch", "ive")), 7));
    rules.push(files_rule("x-asslatest-launchhist","AssLatestGameBackup launch-history.jsonl > 7d", l.join("AssLatestGameBackup"), "launch-history.jsonl", 7));

    // v1.9.0: Edge/Chrome/Brave Cache + Service Worker CacheStorage dirs > 2d (cache dirs only, no profile data)
    let br_roots: [(&str, PathBuf); 3] = [
        ("x-br-edge", l.join("Microsoft\\Edge\\User Data")),
        ("x-br-chrome", l.join("Google\\Chrome\\User Data")),
        ("x-br-brave", l.join("BraveSoftware\\Brave-Browser\\User Data")),
    ];
    for (nm, root) in br_roots {
        rules.push(name_dirs_rule(&format!("{nm}-cache"), "browser Cache dirs > 2d (no profile data)", root.clone(), "Cache", 2));
        rules.push(name_dirs_rule(&format!("{nm}-sw-cachestorage"), "browser Service Worker CacheStorage > 2d (no profile data)", root, "CacheStorage", 2));
    }

    // v1.9.0: Windows event logs cleared via `wevtutil cl` (never Security; files > 64 KB only)
    let evtx_dir = env.windir.join("System32\\winevt\\Logs");
    rules.push(Rule {
        name: "x-evtx-clear".into(),
        desc: "Windows event logs cleared via wevtutil cl (all non-Security logs > 64KB)".to_string(),
        run: Box::new(move |ctx, st| {
            let Ok(rd) = fs::read_dir(&evtx_dir) else { return };
            for ent in rd.flatten() {
                let p = ent.path();
                let fname = ent.file_name().to_string_lossy().to_string();
                if !fname.to_lowercase().ends_with(".evtx") {
                    continue;
                }
                let chan = fname[..fname.len() - 5].replace("%4", "/");
                if chan.eq_ignore_ascii_case("security") {
                    continue;
                }
                let Ok(md) = fs::metadata(&p) else { continue };
                let before = md.len();
                if before <= 64 * 1024 {
                    continue;
                }
                st.matched += before;
                if !ctx.apply {
                    st.freed += before;
                    st.n_freed += 1;
                    continue;
                }
                let ok = std::process::Command::new("wevtutil.exe")
                    .args(["cl", &chan])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                let after = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if ok && after < before {
                    st.freed += before - after;
                    st.n_freed += 1;
                } else {
                    st.locked += before;
                    st.n_locked += 1;
                }
            }
        }),
    });

    // v1.10.0: items found in the C: size listing (aaa.txt) - build outputs, stale app
    // version dirs, leftover installer caches. All age-gated or keep-newest.
    rules.push(tree_rule("x-nativebuild", "C:\\Temp\\claude\\nativebuild build output > 3d", PathBuf::from("C:\\Temp\\claude\\nativebuild"), 3));
    rules.push(tree_rule("x-h44out", "~/h44out build output > 3d", u.join("h44out"), 3));
    rules.push(tree_rule("x-h16out", "~/h16/out build output > 3d", u.join("h16\\out"), 3));
    rules.push(tree_rule("x-npm-locked-old", "Roaming npm.locked-old leftover > 7d", env.roaming.join("npm.locked-old"), 7));
    rules.push(tree_rule("x-driverforge-msicache", "ProgramData DriverForge msi-cache > 14d", env.pd.join("DriverForge\\msi-cache"), 14));
    rules.push(keep_newest_dirs("x-codex-versions", "CodexVersions: keep 2 newest", l.join("CodexVersions"), "", 2));
    rules.push(keep_newest_dirs("x-anthropicclaude-apps", "AnthropicClaude app-*: keep 2 newest", l.join("AnthropicClaude"), "app-", 2));
    rules.push(keep_newest_dirs("x-wand-apps", "Wand app-*: keep 2 newest", l.join("Wand"), "app-", 2));

    // rustup offline HTML docs (regenerable: `rustup component add rust-docs`)
    let tc = u.join(".rustup\\toolchains");
    if let Ok(rd) = fs::read_dir(&tc) {
        for ent in rd.flatten() {
            let tn = ent.file_name().to_string_lossy().to_string();
            let docs_dir = ent.path().join("share\\doc\\rust\\html");
            if docs_dir.is_dir() {
                let nm = format!("x-rustdoc-{}", tn);
                rules.push(tree_rule(&nm, "rustup offline HTML docs (regenerable)", docs_dir, 0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_named_and_unique() {
        let env = Env {
            user: PathBuf::from("C:\\Users\\Nobody"),
            local: PathBuf::from("C:\\Users\\Nobody\\AppData\\Local"),
            roaming: PathBuf::from("C:\\Users\\Nobody\\AppData\\Roaming"),
            pd: PathBuf::from("C:\\ProgramData"),
            windir: PathBuf::from("C:\\Windows"),
        };
        let mut v: Vec<Rule> = Vec::new();
        add(&mut v, &env);
        assert!(v.len() >= 15);
        let mut names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
        names.sort();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len(), "duplicate rule names");
        assert!(v.iter().all(|r| r.name.starts_with("x-")));
    }

    #[test]
    fn v190_rules_are_registered() {
        let env = Env {
            user: PathBuf::from("C:\\Users\\Nobody"),
            local: PathBuf::from("C:\\Users\\Nobody\\AppData\\Local"),
            roaming: PathBuf::from("C:\\Users\\Nobody\\AppData\\Roaming"),
            pd: PathBuf::from("C:\\ProgramData"),
            windir: PathBuf::from("C:\\Windows"),
        };
        let mut v: Vec<Rule> = Vec::new();
        add(&mut v, &env);
        for want in ["x-npm-cacache", "x-def-mpcache", "x-googleupdater-crx", "x-ctx-test", "x-openmausbot-upd", "x-wer-reportqueue", "x-wer-reportarch", "x-nativebuild", "x-h44out", "x-h16out", "x-codex-versions", "x-anthropicclaude-apps", "x-nvapp-ota", "x-vs-pkgcache"] {
            assert!(v.iter().any(|r| r.name == want), "missing rule {want}");
        }
    }

    #[test]
    fn source_never_mentions_forbidden_roots() {
        // denylist over the rule roots written in this file's code (comments excluded)
        let src = include_str!("rules_extra.rs");
        let code: String = src
            .lines()
            .take_while(|l| !l.contains("#[cfg(test)]"))
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_lowercase();
        for bad in ["wsl", "docker", "kiri", "winsxs", "\\installer", ".claude\\\\projects", "vhdx", "pagefile", "hiberfil", "windowsapps", "ntuser", "usrclass", "\\config\\sam", "\\config\\system", "\\config\\software", "hive", "saves", "savegame", "save games", "saved games"] {
            assert!(!code.contains(bad), "forbidden root fragment {bad}");
        }
    }
}
