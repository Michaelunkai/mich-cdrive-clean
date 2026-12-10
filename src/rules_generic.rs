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
