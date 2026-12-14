// v1.12.0 generic, future-proof rules (no per-app names needed):
//
//   g-version-stacks  any dir holding >= 2 sibling version dirs (1.2.3 / v1.2.3 /
//                     app-1.2.3 / version-1.2) under the app roots: keep the NEWEST
//                     (numeric compare, not mtime), delete the rest whole — only if
//                     idle > 2 d and no file in the tree is held (all-or-nothing).
//                     Side-by-side frameworks (dotnet, SDKs, Python, JDK, tcl, PhysX,
//                     Reference Assemblies ...) are excluded: apps pin those majors.
//   g-stale-installers top level of Downloads / Desktop / home / C:\ / C:\Temp:
//                     *.msi *.msp *.msix* *.appx* and *setup*/*install* .exe > 3 d.
//   g-msicache        ProgramData\<vendor>\MSICache\*.msi > 1 d (a second copy;
//                     Windows keeps the registered one under its own cache).

use crate::Rule;
use std::fs;
use std::path::{Path, PathBuf};

pub struct Env {
    pub user: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub pd: PathBuf,
}

/// Parse a version-like dir name into numeric parts. None if not version-like.
pub fn parse_ver(name: &str) -> Option<Vec<u64>> {
    let l = name.to_ascii_lowercase();
    let mut s = l.as_str();
    for p in ["app-", "version-", "ver", "v"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r;
            break;
        }
    }
    let core: &str = s
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()
        .unwrap_or("");
    let parts: Vec<&str> = core.split('.').filter(|x| !x.is_empty()).collect();
    if parts.len() < 2 || !s.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    // the remainder after the numeric core must be a short tag (-beta, _x64, +build)
    let rest = &s[core.len()..];
    if !rest.is_empty() && !rest.starts_with(['-', '_', '+', '.']) {
        return None;
    }
    parts.iter().map(|p| p.parse::<u64>().ok()).collect()
}

const STACK_EXCLUDE: &[&str] = &[
    "dotnet", "reference assemblies", "physx", "contracts", "msbuild", "tcl", "\\sdk",
    "sdk-manifests", "workloads", "windows defender", "\\user data", "python", "\\uv\\",
    ".nuget", ".cargo", "rustup", "\\deno\\", "nodejs", "node_modules", "gradle", ".m2",
    "\\jdk", "java", "onesettings", "common files", "\\windows kits", "microsoft sdks",
    "visualstudio", "packages", "site-packages", "\\lib\\", "\\include\\", "steam",
    "epic games", "gog", "\\games", "saves", "nvidia\\ngx", "mingw", "\\git\\", "winget",
];

fn excluded(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    STACK_EXCLUDE.iter().any(|x| s.contains(x))
}

fn is_real_dir(p: &Path) -> bool {
    crate::file_meta(p)
        .map(|m| m.is_dir() && !crate::is_reparse(&m))
        .unwrap_or(false)
}

/// Find parents (depth-bounded) that hold >= 2 version-named sibling dirs.
pub fn find_stacks(root: &Path, max_depth: u32, out: &mut Vec<(PathBuf, Vec<(Vec<u64>, PathBuf)>)>) {
    let mut stack = vec![(root.to_path_buf(), 0u32)];
    while let Some((dir, d)) = stack.pop() {
        if excluded(&dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut vers: Vec<(Vec<u64>, PathBuf)> = Vec::new();
        for ent in rd.flatten() {
            let p = ent.path();
            if !is_real_dir(&p) {
                continue;
            }
            let n = ent.file_name().to_string_lossy().to_string();
            if let Some(v) = parse_ver(&n) {
                vers.push((v, p));
            } else if d < max_depth {
                stack.push((p, d + 1));
            }
        }
        if vers.len() >= 2 {
            out.push((dir, vers));
        }
    }
}

pub fn add(rules: &mut Vec<Rule>, env: &Env) {
    let u = env.user.clone();
    let roots: Vec<(PathBuf, u32)> = vec![
        (env.local.clone(), 3),
        (env.roaming.clone(), 3),
        (u.join(".local"), 4),
        (env.pd.clone(), 3),
        (PathBuf::from("C:\\Program Files"), 3),
        (PathBuf::from("C:\\Program Files (x86)"), 3),
    ];
    rules.push(Rule {
        name: "g-version-stacks".into(),
        desc: "any app's older sibling version dirs (keep newest, idle > 2d, all-or-nothing)".to_string(),
        run: Box::new(move |ctx, st| {
            let mut stacks = Vec::new();
            for (r, d) in &roots {
                find_stacks(r, *d, &mut stacks);
            }
            for (_parent, mut vers) in stacks {
                vers.sort_by(|a, b| b.0.cmp(&a.0)); // newest first
                for (_, p) in vers.into_iter().skip(1) {
                    if excluded(&p) || crate::is_protected(ctx, &p) {
                        continue;
                    }
                    let files = crate::collect(&p);
                    let newest = files.iter().map(|e| e.mtime).max().unwrap_or(0);
                    if ctx.now.saturating_sub(newest) < 2 * 86400 {
                        st.young += files.iter().map(|e| e.size).sum::<u64>();
                        continue;
                    }
                    if ctx.apply && crate::tree_in_use(&p) {
                        st.locked += files.iter().map(|e| e.size).sum::<u64>();
                        continue;
                    }
                    if std::env::var_os("MICH_VERBOSE").is_some() {
                        eprintln!("  g-version-stacks -> {}", p.display());
                    }
                    for e in &files {
                        crate::delete_file(ctx, e, 0, st, None);
                    }
                    crate::prune_dirs(ctx, &p);
                }
            }
        }),
    });

    let dirs: Vec<PathBuf> = vec![
        u.join("Downloads"),
        u.join("Desktop"),
        u.clone(),
        PathBuf::from("C:\\"),
        PathBuf::from("C:\\Temp"),
    ];
    rules.push(Rule {
        name: "g-stale-installers".into(),
        desc: "installer files (msi/msp/msix/appx, *setup*/*install*.exe) in Downloads/Desktop/home/C:\\/C:\\Temp > 3d".to_string(),
        run: Box::new(move |ctx, st| {
            for d in &dirs {
                let Ok(rd) = fs::read_dir(d) else { continue };
                for ent in rd.flatten() {
                    let p = ent.path();
                    let Some(md) = crate::file_meta(&p) else { continue };
                    if md.is_dir() || crate::is_reparse(&md) {
                        continue;
                    }
                    let n = ent.file_name().to_string_lossy().to_lowercase();
                    if !is_installer_name(&n) {
                        continue;
                    }
                    let e = crate::Entry { path: p, size: md.len(), mtime: crate::mtime_of(&md) };
                    crate::delete_file(ctx, &e, 3, st, None);
                }
            }
        }),
    });

    let pd = env.pd.clone();
    rules.push(Rule {
        name: "g-msicache".into(),
        desc: "ProgramData\\<vendor>\\MSICache duplicate *.msi > 1d".to_string(),
        run: Box::new(move |ctx, st| {
            let Ok(rd) = fs::read_dir(&pd) else { return };
            for ent in rd.flatten() {
                let c = ent.path().join("MSICache");
                if !is_real_dir(&c) {
                    continue;
                }
                for e in crate::collect(&c) {
                    let n = e.path.to_string_lossy().to_lowercase();
                    if n.ends_with(".msi") {
                        crate::delete_file(ctx, &e, 1, st, None);
                    }
                }
            }
        }),
    });
}

/// Delete whole child dirs of `parent` (filtered by `pred` on lowercase name) that are
/// idle > `idle_days`, keeping the `keep` newest (by newest file mtime). All-or-nothing:
/// a dir with any held file is skipped whole. Junction children are never touched.
fn idle_child_dirs(
    ctx: &crate::Ctx,
    st: &mut crate::Stats,
    parent: &Path,
    pred: &dyn Fn(&str) -> bool,
    idle_days: u64,
    keep: usize,
) {
    let Ok(rd) = fs::read_dir(parent) else { return };
    let mut items: Vec<(u64, PathBuf, Vec<crate::Entry>)> = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        let n = ent.file_name().to_string_lossy().to_lowercase();
        if !pred(&n) || !is_real_dir(&p) {
            continue;
        }
        let files = crate::collect(&p);
        // newest FILE mtime (dir mtimes move when a cache subdir is pruned);
        // empty dirs fall back to the dir's own mtime.
        let newest = files
            .iter()
            .map(|e| e.mtime)
            .max()
            .unwrap_or_else(|| crate::file_meta(&p).map(|m| crate::mtime_of(&m)).unwrap_or(0));
        items.push((newest, p, files));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    for (newest, p, files) in items.into_iter().skip(keep) {
        let sz: u64 = files.iter().map(|e| e.size).sum();
        if crate::is_protected(ctx, &p) {
            st.prot += sz;
            continue;
        }
        if ctx.now.saturating_sub(newest) < idle_days * 86400 {
            st.young += sz;
            continue;
        }
        if ctx.apply && crate::tree_in_use(&p) {
            st.locked += sz;
            continue;
        }
        if std::env::var_os("MICH_VERBOSE").is_some() {
            eprintln!("  idle-dir -> {}", p.display());
        }
        for e in &files {
            crate::delete_file(ctx, e, 0, st, None);
        }
        crate::prune_dirs(ctx, &p);
    }
}

fn is_log_name(n: &str) -> bool {
    if n.ends_with(".log") || n.ends_with(".etl") || n.ends_with(".log.old") || n.ends_with(".log.bak") {
        return true;
    }
    // rotated: foo.log.1 / foo.log.2026-12-01
    if let Some(i) = n.rfind(".log.") {
        return n[i + 5..].chars().all(|c| c.is_ascii_digit() || c == '-' || c == '_');
    }
    false
}

/// v1.13.0 rules from the 25-agent deep scan (2026-12-10).
pub fn add_v113(rules: &mut Vec<Rule>, env: &Env) {
    let u = env.user.clone();
    let l = env.local.clone();

    // Playwright-MCP throwaway Chrome profiles (one per session; 600+ MB found).
    let pw = l.join("ms-playwright-mcp");
    rules.push(Rule {
        name: "g-pwmcp-profiles".into(),
        desc: "ms-playwright-mcp mcp-chrome-* session profiles idle > 3d (newest kept)".to_string(),
        run: Box::new(move |ctx, st| {
            idle_child_dirs(ctx, st, &pw, &|n| n.starts_with("mcp-chrome-"), 3, 1)
        }),
    });

    // Gradle wrapper distributions: keep newest, older idle > 14d (re-downloaded on demand).
    let gd = u.join(".gradle\\wrapper\\dists");
    rules.push(Rule {
        name: "g-gradle-dists".into(),
        desc: "~/.gradle/wrapper/dists older gradle-* idle > 14d (newest kept)".to_string(),
        run: Box::new(move |ctx, st| idle_child_dirs(ctx, st, &gd, &|n| n.starts_with("gradle-"), 14, 1)),
    });

    // Claude Code plugin cache: per plugin keep only the newest version dir.
    let pc = u.join(".claude\\plugins\\cache");
    rules.push(Rule {
        name: "g-claude-plugin-versions".into(),
        desc: "~/.claude/plugins/cache older plugin version dirs idle > 7d (newest kept)".to_string(),
        run: Box::new(move |ctx, st| {
            let Ok(mk) = fs::read_dir(&pc) else { return };
            for m in mk.flatten() {
                let Ok(pl) = fs::read_dir(m.path()) else { continue };
                for p in pl.flatten() {
                    if is_real_dir(&p.path()) {
                        idle_child_dirs(ctx, st, &p.path(), &|_| true, 7, 1);
                    }
                }
            }
        }),
    });

    // Self-update leftovers: bun.exe.outdated etc.
    let bins = vec![u.join(".bun\\bin"), u.join(".local\\bin"), env.roaming.join("npm")];
    rules.push(Rule {
        name: "g-outdated-bins".into(),
        desc: "*.outdated / *.exe.old self-update leftovers in tool bin dirs > 1d".to_string(),
        run: Box::new(move |ctx, st| {
            for d in &bins {
                let Ok(rd) = fs::read_dir(d) else { continue };
                for ent in rd.flatten() {
                    let n = ent.file_name().to_string_lossy().to_lowercase();
                    if !(n.ends_with(".outdated") || n.ends_with(".exe.old")) {
                        continue;
                    }
                    let p = ent.path();
                    let Some(md) = crate::file_meta(&p) else { continue };
                    if md.is_dir() || crate::is_reparse(&md) {
                        continue;
                    }
                    let e = crate::Entry { path: p, size: md.len(), mtime: crate::mtime_of(&md) };
                    crate::delete_file(ctx, &e, 1, st, None);
                }
            }
        }),
    });

    rules.push(crate::tree_rule("g-npx-cache", "npm-cache\\_npx one-shot package installs > 7d", l.join("npm-cache\\_npx"), 7));
    rules.push(crate::tree_rule("g-claude-skill-trash", "~/.claude/skills/.trash > 7d", u.join(".claude\\skills\\.trash"), 7));
    rules.push(crate::tree_rule("g-claude-pwmcp", "~/.claude/.playwright-mcp snapshots/downloads > 3d", u.join(".claude\\.playwright-mcp"), 3));
    rules.push(crate::tree_rule("g-serena-logs", "~/.serena/logs > 14d", u.join(".serena\\logs"), 14));
    rules.push(crate::tree_rule("g-zcode-backup", "~/.zcode/backup > 30d", u.join(".zcode\\backup"), 30));

    // Backup copies of tool config dirs (e.g. ~/.config/opencode.stub-bak-YYYYMMDD) idle > 7d.
    let cfg = u.join(".config");
    rules.push(Rule {
        name: "g-config-bak-dirs".into(),
        desc: "~/.config/*.stub-bak-* / *.bak-* backup dirs idle > 7d".to_string(),
        run: Box::new(move |ctx, st| {
            idle_child_dirs(ctx, st, &cfg, &|n| n.contains(".stub-bak-") || n.contains(".bak-"), 7, 0)
        }),
    });

    // Stray hiberfil.sys: hibernation is OFF in the registry but the file exists (an 18.7 GB
    // one appeared on 2026-12-10, created by a third-party repair tool). `powercfg /h off`
    // keeps hibernation off and makes Windows delete the file. Never runs when HibernateEnabled=1.
    rules.push(Rule {
        name: "g-hiberfil-guard".into(),
        desc: "C:\\hiberfil.sys while hibernation is disabled -> powercfg /h off removes it".to_string(),
        run: Box::new(|ctx, st| {
            let hf = Path::new("C:\\hiberfil.sys");
            let Some(md) = crate::file_meta(hf) else { return };
            let q = std::process::Command::new("C:\\Windows\\System32\\reg.exe")
                .args(["query", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power", "/v", "HibernateEnabled"])
                .output();
            let off = q
                .map(|o| hibernate_disabled(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or(false);
            if !off {
                st.prot += md.len();
                return;
            }
            st.matched += md.len();
            if !ctx.apply {
                st.freed += md.len();
                st.n_freed += 1;
                return;
            }
            let _ = std::process::Command::new("C:\\Windows\\System32\\powercfg.exe")
                .args(["/h", "off"])
                .output();
            if hf.exists() {
                st.locked += md.len();
                st.n_locked += 1;
            } else {
                st.freed += md.len();
                st.n_freed += 1;
            }
        }),
    });

    // Test-harness output dirs "test-data-<timestamp>" (896 MB found dumped into System32 by a
    // test run whose cwd was System32). Exact name shape only; idle > 7d.
    let troots = vec![
        PathBuf::from("C:\\Windows\\System32"),
        PathBuf::from("C:\\Windows"),
        PathBuf::from("C:\\"),
        PathBuf::from("C:\\Temp"),
        u.clone(),
    ];
    rules.push(Rule {
        name: "g-test-data-dirs".into(),
        desc: "test-data-<timestamp> test-harness output dirs idle > 7d (System32, C:\\, C:\\Temp, home)".to_string(),
        run: Box::new(move |ctx, st| {
            for r in &troots {
                idle_child_dirs(ctx, st, r, &|n| is_test_data_name(n), 7, 0);
            }
        }),
    });

    // Crash reports and browser telemetry: Saved\Crashes, sentry, Crashpad\reports|completed
    // dirs and *.pma BrowserMetrics files, > 14d (never saves: only these exact dir names).
    let croots = vec![l.clone(), env.roaming.clone(), u.join("AppData\\LocalLow"), u.join("Documents\\My Games")];
    rules.push(Rule {
        name: "g-crash-telemetry".into(),
        desc: "Saved\\Crashes, sentry, Crashpad reports, BrowserMetrics *.pma > 14d".to_string(),
        run: Box::new(move |ctx, st| {
            for r in &croots {
                let mut stack = vec![(r.clone(), 0u32)];
                while let Some((d, depth)) = stack.pop() {
                    if excluded_logs(&d) && !d.to_string_lossy().to_lowercase().contains("\\user data") {
                        continue;
                    }
                    let Ok(rd) = fs::read_dir(&d) else { continue };
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let Some(md) = crate::file_meta(&p) else { continue };
                        if crate::is_reparse(&md) {
                            continue;
                        }
                        let n = ent.file_name().to_string_lossy().to_lowercase();
                        if md.is_dir() {
                            let parent = d.file_name().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                            let crashy = (n == "crashes" && parent == "saved")
                                || n == "sentry"
                                || ((n == "reports" || n == "completed") && parent == "crashpad")
                                || n == "browsermetrics";
                            if crashy {
                                for e in crate::collect(&p) {
                                    crate::delete_file(ctx, &e, 14, st, None);
                                }
                                crate::prune_dirs(ctx, &p);
                            } else if depth < 5 {
                                stack.push((p, depth + 1));
                            }
                        } else if n.ends_with(".pma") {
                            let e = crate::Entry { path: p, size: md.len(), mtime: crate::mtime_of(&md) };
                            crate::delete_file(ctx, &e, 14, st, None);
                        }
                    }
                }
            }
        }),
    });

    // Renamed-aside app installs (e.g. AppData\Local\AnthropicClaude.broken from a repair):
    // dirs named <x>.broken / <x>.old / <x>.bak-* whose live sibling <x> exists, idle > 7d.
    let aside_roots = vec![l.clone(), env.roaming.clone(), l.join("Programs")];
    rules.push(Rule {
        name: "g-aside-installs".into(),
        desc: "AppData <app>.broken / .old / .bak-* renamed-aside app dirs idle > 7d (live <app> must exist)".to_string(),
        run: Box::new(move |ctx, st| {
            for r in &aside_roots {
                let r2 = r.clone();
                idle_child_dirs(
                    ctx,
                    st,
                    r,
                    &move |n| {
                        aside_original(n)
                            .map(|o| is_real_dir(&r2.join(o)))
                            .unwrap_or(false)
                    },
                    7,
                    0,
                );
            }
        }),
    });

    // Hand-made backup copies of scripts/configs (profile.ps1.bak-xyz, *.broken-*, *.before-*):
    // only when the original still exists; newest 3 copies per original kept; > 7d.
    let bdirs: Vec<(PathBuf, u32)> = vec![
        (u.join("Documents\\PowerShell"), 3),
        (u.join("Documents\\WindowsPowerShell"), 3),
        (u.join(".local\\bin"), 0),
        (u.join(".zcode"), 3),
        (u.join(".claude"), 2),
        (u.join(".claude-mem"), 1),
        (u.clone(), 0),
        (env.roaming.join("Claude"), 0),
    ];
    rules.push(Rule {
        name: "g-script-baks".into(),
        desc: "*.bak / *.bak-* / *.broken* / *.before-* copies > 7d whose original exists (newest 3 kept)".to_string(),
        run: Box::new(move |ctx, st| {
            for (root, maxd) in &bdirs {
                let mut stack = vec![(root.clone(), 0u32)];
                while let Some((d, depth)) = stack.pop() {
                    let ds = d.to_string_lossy().to_lowercase();
                    if ["\\projects", "save", "node_modules", "\\.git", "\\plugins\\cache"].iter().any(|x| ds.contains(x)) {
                        continue;
                    }
                    let Ok(rd) = fs::read_dir(&d) else { continue };
                    let mut groups: std::collections::HashMap<String, Vec<crate::Entry>> = Default::default();
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let Some(md) = crate::file_meta(&p) else { continue };
                        if crate::is_reparse(&md) {
                            continue;
                        }
                        if md.is_dir() {
                            if depth < *maxd {
                                stack.push((p, depth + 1));
                            }
                            continue;
                        }
                        let n = ent.file_name().to_string_lossy().to_string();
                        if let Some(orig) = backup_original(&n) {
                            if d.join(&orig).exists() {
                                groups.entry(orig.to_lowercase()).or_default().push(crate::Entry {
                                    path: p,
                                    size: md.len(),
                                    mtime: crate::mtime_of(&md),
                                });
                            }
                        }
                    }
                    for (_, mut v) in groups {
                        v.sort_by(|a, b| b.mtime.cmp(&a.mtime));
                        for e in v.iter().skip(3) {
                            crate::delete_file(ctx, e, 7, st, None);
                        }
                    }
                }
            }
        }),
    });

    // Old logs anywhere in app data: *.log / *.log.N / *.etl > 14d (never user data).
    let roots: Vec<PathBuf> = vec![
        l.clone(),
        env.roaming.clone(),
        u.join("AppData\\LocalLow"),
        env.pd.clone(),
        u.join(".t3"),
        u.join(".local\\share"),
        u.join(".openmausbot"),
        u.join(".omo"),
        u.join(".codex"),
        u.join(".zcode"),
        PathBuf::from("C:\\Temp"),
    ];
    rules.push(Rule {
        name: "g-app-logs".into(),
        desc: "*.log / *.log.N / *.etl files > 14d under AppData, ProgramData, tool dirs".to_string(),
        run: Box::new(move |ctx, st| {
            for r in &roots {
                let mut stack = vec![(r.clone(), 0u32)];
                while let Some((d, depth)) = stack.pop() {
                    if excluded_logs(&d) {
                        continue;
                    }
                    let Ok(rd) = fs::read_dir(&d) else { continue };
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let Some(md) = crate::file_meta(&p) else { continue };
                        if crate::is_reparse(&md) {
                            continue;
                        }
                        if md.is_dir() {
                            if depth < 7 {
                                stack.push((p, depth + 1));
                            }
                            continue;
                        }
                        let n = ent.file_name().to_string_lossy().to_lowercase();
                        if is_log_name(&n) {
                            let e = crate::Entry { path: p, size: md.len(), mtime: crate::mtime_of(&md) };
                            crate::delete_file(ctx, &e, 14, st, None);
                        }
                    }
                }
            }
        }),
    });
}

/// "x.ps1.bak-s2" -> "x.ps1"; "x.ps1.broken-crlf-1" -> "x.ps1"; "a.json.bak" -> "a.json";
/// "p.ps1.before-fix" -> "p.ps1". None if not a backup-copy name.
pub fn backup_original(n: &str) -> Option<String> {
    let l = n.to_lowercase();
    for tag in [".bak-", ".broken-", ".broken", ".before-", ".bak."] {
        if let Some(i) = l.find(tag) {
            if i > 0 {
                return Some(n[..i].to_string());
            }
        }
    }
    if l.ends_with(".bak") && l.len() > 4 {
        return Some(n[..n.len() - 4].to_string());
    }
    None
}

/// File types LZX-compressed by --compress. Never .sys (boot drivers must stay readable
/// before the NTFS decompressor is up), never media/archives (already compressed).
pub const COMPRESS_TYPES: &[&str] = &[
    "*.exe", "*.dll", "*.pak", "*.asar", "*.node", "*.js", "*.mjs", "*.cjs", "*.json", "*.map",
    "*.pdb", "*.xml", "*.txt", "*.md", "*.html", "*.css", "*.py", "*.pyd", "*.pyc", "*.ts",
    "*.tsx", "*.dat", "*.bin", "*.qml", "*.ttf", "*.otf", "*.lib", "*.a", "*.h", "*.jar",
    "*.wasm", "*.mui", "*.cfg", "*.ini", "*.ps1", "*.so",
];

/// Folders compressed by --compress (transparent NTFS LZX; nothing deleted; `compact /u` undoes).
/// Excluded on purpose: Windows, WindowsApps, Package Cache, Defender, Docker/WSL disks,
/// databases and browser profiles (written constantly), games (heavy I/O, on other drives).
pub fn compress_targets(user: &Path, local: &Path, pd: &Path) -> Vec<PathBuf> {
    let mut v = vec![
        PathBuf::from("C:\\Program Files"),
        PathBuf::from("C:\\Program Files (x86)"),
        local.join("Programs"),
        local.join("AnthropicClaude"),
        local.join("CodexVersions"),
        local.join("Microsoft\\dotnet10"),
        pd.join("chocolatey"),
        pd.join("mingw64"),
        pd.join("NVIDIA Corporation"),
        pd.join("Lian-Li"),
        pd.join("Corsair"),
    ];
    for d in [".codex", ".omo", ".t3", ".zcode", ".serena", ".local", ".bun", ".dotnet", ".xkcode"] {
        v.push(user.join(d));
    }
    v
}

/// Run compact.exe on each target (skips reparse points and in-use files by itself).
pub fn run_compress(user: &Path, local: &Path, pd: &Path) {
    let free0 = crate::free_bytes_c();
    println!("\n--compress: NTFS LZX on program/tool dirs (nothing deleted; undo with compact /u)...");
    for d in compress_targets(user, local, pd) {
        if !is_real_dir(&d) {
            continue;
        }
        let s = d.to_string_lossy().to_lowercase();
        if ["windowsapps", "windows defender", "package cache", "\\wsl", "docker"].iter().any(|x| s.contains(x)) {
            continue;
        }
        let t0 = std::time::Instant::now();
        let mut args: Vec<String> = vec!["/c".into(), format!("/s:{}", d.display()), "/i".into(), "/q".into(), "/exe:lzx".into()];
        args.extend(COMPRESS_TYPES.iter().map(|x| x.to_string()));
        let st = std::process::Command::new("C:\\Windows\\System32\\compact.exe")
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        eprintln!(
            "  compressed {:<60} {:>6.1}s  (C: free now {})",
            d.display(),
            t0.elapsed().as_secs_f64(),
            crate::gb(crate::free_bytes_c())
        );
        let _ = st;
    }
    let free1 = crate::free_bytes_c();
    println!("--compress gained {}", crate::gb(free1.saturating_sub(free0)));
}

/// Cold data for --compress-cold: (dir, file pattern). Only files apps read rarely and
/// that compress very well, so there is no measurable slowdown. Corsair iCUE game-SDK
/// effect profiles: 1.55 GB of *.cueprofile, 7.3:1 with XPRESS16K (measured 2026-12-14),
/// a 12 MB profile reads back in ~6 ms.
pub fn compress_cold_targets(pd: &Path) -> Vec<(PathBuf, &'static str)> {
    vec![(pd.join("Corsair\\CUE5\\GameSDKEffects"), "*.cueprofile")]
}

/// XPRESS16K (fast decompress, unlike LZX) on cold data only; nothing deleted, undo: compact /u.
/// Idempotent: an already-compressed tree costs ~20 ms.
pub fn run_compress_cold(pd: &Path) {
    let free0 = crate::free_bytes_c();
    println!("\n--compress-cold: NTFS XPRESS16K on cold data (nothing deleted; undo with compact /u)...");
    for (d, pat) in compress_cold_targets(pd) {
        if !is_real_dir(&d) {
            continue;
        }
        let st = std::process::Command::new("C:\\Windows\\System32\\compact.exe")
            .args(["/c".to_string(), format!("/s:{}", d.display()), "/i".into(), "/q".into(), "/exe:xpress16k".into(), pat.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = st;
    }
    let free1 = crate::free_bytes_c();
    println!("--compress-cold gained {}", crate::gb(free1.saturating_sub(free0)));
}

/// Parse `reg query ... /v HibernateEnabled` output: true only for an explicit 0x0.
pub fn hibernate_disabled(out: &str) -> bool {
    out.lines()
        .find(|l| l.contains("HibernateEnabled") && l.contains("REG_DWORD"))
        .and_then(|l| l.split_whitespace().last())
        .map(|v| v.eq_ignore_ascii_case("0x0"))
        .unwrap_or(false)
}

/// "test-data-20261201004042357" (lowercase) -> true; needs >= 12 trailing digits.
pub fn is_test_data_name(n: &str) -> bool {
    n.strip_prefix("test-data-")
        .map(|d| d.len() >= 12 && d.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
}

/// "anthropicclaude.broken" -> "anthropicclaude"; "foo.old" -> "foo"; "foo.bak-1208" -> "foo".
pub fn aside_original(n: &str) -> Option<&str> {
    for tag in [".broken", ".old", ".bak-", ".bak"] {
        if let Some(i) = n.rfind(tag) {
            let rest = &n[i + tag.len()..];
            let ok = rest.is_empty() || (tag.ends_with('-') || rest.starts_with(['-', '_', '.'])) || rest.chars().all(|c| c.is_ascii_digit());
            if i > 0 && ok {
                return Some(&n[..i]);
            }
        }
    }
    None
}

/// Trees never walked by g-app-logs (live DBs that use *.log as journals, VCS, saves).
fn excluded_logs(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    [
        "\\.git", "node_modules", "\\packages\\", "saves", "save games", "\\microsoft\\windows defender",
        "\\microsoft\\crypto", "\\microsoft\\search", "indexeddb", "local storage", "leveldb",
        "\\user data\\", "\\profiles\\", "\\docker", "\\wsl", "\\plex media server\\plug-in support\\databases",
        "\\temp\\claude", "\\windowsapps", "\\package cache",
        // big trees with no logs worth walking (speed)
        "npm-cache", "\\uv\\", "site-packages", "\\python", "\\pnpm", "\\.cache", "\\_cacache",
        "\\ms-playwright", "\\chocolatey\\lib", "\\mingw", "\\nvidia\\ngx", "\\corsair\\cue5",
        "\\dotnet", "\\npm\\node_modules", "\\deno", "\\codexversions", "\\toolchains",
        "\\language_servers", "\\claude-code-sessions", "\\windows defender",
    ]
    .iter()
    .any(|x| s.contains(x))
}

pub fn is_installer_name(n: &str) -> bool {
    let ext_pkg = [".msi", ".msp", ".msix", ".msixbundle", ".appx", ".appxbundle"];
    if ext_pkg.iter().any(|x| n.ends_with(x)) {
        return true;
    }
    n.ends_with(".exe")
        && (n.contains("setup") || n.contains("installer") || n.contains("install_") || n.contains("-install"))
        && !n.contains("uninstall")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing() {
        assert_eq!(parse_ver("2.1.337"), Some(vec![2, 1, 337]));
        assert_eq!(parse_ver("app-18.57950.1"), Some(vec![18, 57950, 1]));
        assert_eq!(parse_ver("v2.0.31"), Some(vec![2, 0, 31]));
        assert_eq!(parse_ver("4.18.26100.4-0"), Some(vec![4, 18, 26100, 4]));
        assert_eq!(parse_ver("152.0.7933.0"), Some(vec![152, 0, 7933, 0]));
        assert_eq!(parse_ver("Cache"), None);
        assert_eq!(parse_ver("2026"), None);
        assert_eq!(parse_ver("v8"), None);
        assert_eq!(parse_ver("1.2abc"), None);
        assert!(parse_ver("2.1.9") < parse_ver("2.1.10")); // numeric, not lexical
    }

    #[test]
    fn compress_cold_is_narrow() {
        // cold set: only the Corsair game-effect profiles, never binaries/.sys/whole trees
        let t = compress_cold_targets(Path::new("C:\\ProgramData"));
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].0, PathBuf::from("C:\\ProgramData\\Corsair\\CUE5\\GameSDKEffects"));
        assert_eq!(t[0].1, "*.cueprofile");
        for (_, pat) in &t {
            assert!(!pat.contains(".sys") && !pat.contains(".exe") && !pat.contains(".dll") && *pat != "*");
        }
    }

    #[test]
    fn hibernate_parse() {
        let off = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Power\r\n    HibernateEnabled    REG_DWORD    0x0\r\n";
        let on = "    HibernateEnabled    REG_DWORD    0x1\r\n";
        assert!(hibernate_disabled(off));
        assert!(!hibernate_disabled(on));
        assert!(!hibernate_disabled("ERROR: not found"));
    }

    #[test]
    fn test_data_names() {
        assert!(is_test_data_name("test-data-20261201004042357"));
        assert!(!is_test_data_name("test-data"));
        assert!(!is_test_data_name("test-data-final"));
        assert!(!is_test_data_name("test-data-2026"));
    }

    #[test]
    fn aside_names() {
        assert_eq!(aside_original("anthropicclaude.broken"), Some("anthropicclaude"));
        assert_eq!(aside_original("foo.old"), Some("foo"));
        assert_eq!(aside_original("foo.bak-1208"), Some("foo"));
        assert_eq!(aside_original("foo.broken-2"), Some("foo"));
        assert_eq!(aside_original("oldschool"), None);
        assert_eq!(aside_original("foo.older"), None);
        assert_eq!(aside_original(".old"), None);
    }

    #[test]
    fn backup_names() {
        assert_eq!(backup_original("ol.ps1.bak-s2").as_deref(), Some("ol.ps1"));
        assert_eq!(backup_original("profile.ps1.broken-crlf-20261112").as_deref(), Some("profile.ps1"));
        assert_eq!(backup_original("a.json.bak").as_deref(), Some("a.json"));
        assert_eq!(backup_original("p.ps1.before-fix").as_deref(), Some("p.ps1"));
        assert_eq!(backup_original("notes.txt"), None);
        assert_eq!(backup_original(".bak"), None);
    }

    #[test]
    fn log_names() {
        assert!(is_log_name("updater.log"));
        assert!(is_log_name("app.log.1"));
        assert!(is_log_name("app.log.2026-12-01"));
        assert!(is_log_name("boot.etl"));
        assert!(!is_log_name("catalog.json"));
        assert!(!is_log_name("blog.html"));
        assert!(!is_log_name("x.log.db"));
        assert!(excluded_logs(Path::new("C:\\Users\\A\\AppData\\Local\\Google\\Chrome\\User Data\\Default")));
        assert!(excluded_logs(Path::new("C:\\proj\\.git\\logs")));
    }

    #[test]
    fn v113_rules_registered() {
        let env = Env {
            user: PathBuf::from("C:\\Users\\Nobody"),
            local: PathBuf::from("C:\\Users\\Nobody\\AppData\\Local"),
            roaming: PathBuf::from("C:\\Users\\Nobody\\AppData\\Roaming"),
            pd: PathBuf::from("C:\\ProgramData"),
        };
        let mut v = Vec::new();
        add(&mut v, &env);
        add_v113(&mut v, &env);
        for want in ["g-pwmcp-profiles", "g-gradle-dists", "g-claude-plugin-versions", "g-outdated-bins", "g-app-logs", "g-config-bak-dirs"] {
            assert!(v.iter().any(|r| r.name == want), "missing {want}");
        }
        let mut n: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
        let len = n.len();
        n.sort();
        n.dedup();
        assert_eq!(len, n.len());
    }

    #[test]
    fn installer_names() {
        assert!(is_installer_name("python-installer.exe"));
        assert!(is_installer_name("claudesetup.exe"));
        assert!(is_installer_name("foo.msi"));
        assert!(!is_installer_name("unins000.exe"));
        assert!(!is_installer_name("uninstall.exe"));
        assert!(!is_installer_name("claude.exe"));
    }

    #[test]
    fn frameworks_excluded() {
        assert!(excluded(Path::new("C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App")));
        assert!(excluded(Path::new("C:\\Program Files (x86)\\NVIDIA Corporation\\PhysX\\Engine")));
        assert!(!excluded(Path::new("C:\\Users\\A\\AppData\\Local\\Programs\\AutoHotkey")));
        assert!(!excluded(Path::new("C:\\Users\\A\\AppData\\Roaming\\Claude\\claude-code")));
    }
}
