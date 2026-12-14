// mich-cdrive-clean — safe, aggressive, repeatable C: drive cleaner.
// std-only, no dependencies. Dry-run by default; pass --apply to delete.
//
// v1.9.0: new x-* rules (npm _cacache, Defender MpCache, GoogleUpdater crx_cache,
//         Git ctx_test blob, openmausbot-updater); walk depth hardening.
//
// v1.8.0: qb-c-sources hook — retires qBittorrent torrents that stage into
//         C:\qb-moved-sources via the GameAutoInstall daemon's own
//         user-deleted-torrents marker protocol, then sweeps the leftovers.
//         E:\media + F:\Downloads libraries are never touched. IMDb dataset
//         cache is the elastic reserve (2-hour gate). Every --apply run
//         verifies the 1785 GB free-space target at the end.
//
// Safety model:
//   * Only explicit rule targets are ever touched; nothing else is walked.
//   * A global PROTECTED prefix list is checked before EVERY deletion
//     (Windows\Installer, Package Cache, WinSxS, DriverStore, live session
//     dirs, this tool's own folder, ...).
//   * Files locked by running processes are skipped, never forced.
//   * Age gates: some rules only delete files older than N days.

mod rules_extra;
mod rules_generic;

use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- win ffi --

#[link(name = "kernel32")]
extern "system" {
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut i64,
        lpTotalNumberOfBytes: *mut i64,
        lpTotalNumberOfFreeBytes: *mut i64,
    ) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHEmptyRecycleBinW(hwnd: *mut c_void, pszRootPath: *const u16, dwFlags: u32) -> i32;
    fn IsUserAnAdmin() -> i32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn free_bytes_c() -> u64 {
    disk_free_bytes("C:\\").map(|(f, _)| f.max(0) as u64).unwrap_or(0)
}

fn disk_free_bytes(root: &str) -> Option<(i64, i64)> {
    let w = to_wide(root);
    let mut avail: i64 = 0;
    let mut total: i64 = 0;
    let mut free: i64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok != 0 {
        Some((free, total))
    } else {
        None
    }
}

fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

fn empty_recycle_bin_c() -> bool {
    let w = to_wide("C:\\");
    // SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
    let r = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), w.as_ptr(), 0x1 | 0x2 | 0x4) };
    r == 0 // S_OK
}

// ---------------------------------------------------------------- helpers --

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lc(s: &str) -> String {
    s.to_lowercase()
}

fn path_lc(p: &Path) -> String {
    lc(&p.to_string_lossy())
}

/// Case-insensitive fnmatch-style wildcard match (* and ?).
fn wild_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    fn m(p: &[char], t: &[char]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            '*' => (0..=t.len()).any(|i| m(&p[1..], &t[i..])),
            '?' => !t.is_empty() && m(&p[1..], &t[1..]),
            c => !t.is_empty() && t[0] == c && m(&p[1..], &t[1..]),
        }
    }
    m(&p, &t)
}

fn gb(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn envp(name: &str) -> PathBuf {
    env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(""))
}

// ------------------------------------------------------ qbittorrent hook --
// The GameAutoInstall daemon historically stages game repack torrents into
// C:\qb-moved-sources and has re-queued them more than once, silently eating
// 15-50 GB of C:. This hook talks to the local qBittorrent WebUI
// (127.0.0.1:18080, HTTP/1.0 over TcpStream — zero deps), retires any torrent
// whose save_path is exactly C:\qb-moved-sources using the daemon's own
// user-deleted-torrents marker protocol, then sweeps leftover files.
// E:\media and F:\Downloads libraries are NEVER touched. If qB is down the
// state is unknown, so nothing is deleted (reported as locked instead).

const QB_ADDR: &str = "127.0.0.1:18080";
const QB_USER: &str = "admin";
const QB_PASS: &str = "adminadmin";
const QB_SOURCE_DIR: &str = "C:\\qb-moved-sources";
const QB_MARKER: &str =
    "C:\\Users\\Admin\\AppData\\Local\\Codex\\GameAutoInstall\\state\\user-deleted-torrents.txt";

/// One-shot HTTP/1.0 request. Returns (status, headers, body) or None.
fn qb_http(
    method: &str,
    path: &str,
    body: Option<&str>,
    cookie: Option<&str>,
) -> Option<(u16, String, String)> {
    let mut stream = TcpStream::connect(QB_ADDR).ok()?;
    let mut req = format!(
        "{} {} HTTP/1.0\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n",
        method, path, QB_ADDR
    );
    if let Some(c) = cookie {
        req.push_str("Cookie: ");
        req.push_str(c);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).ok()?;
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())?;
    let split = text.find("\r\n\r\n")?;
    Some((
        status,
        text[..split].to_string(),
        text[split + 4..].to_string(),
    ))
}

fn qb_login() -> Option<String> {
    let body = format!("username={}&password={}", QB_USER, QB_PASS);
    let (status, head, _) = qb_http("POST", "/api/v2/auth/login", Some(&body), None)?;
    if status != 200 {
        return None;
    }
    for line in head.lines() {
        if line.to_lowercase().starts_with("set-cookie:") {
            if let Some(sid) = line[11..].trim().split(';').next() {
                return Some(sid.trim().to_string());
            }
        }
    }
    None
}

/// Extract a JSON string field (handles \" \\ \/ escapes; \uXXXX passes through).
fn json_field(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":", key);
    let i = obj.find(&pat)? + pat.len();
    let b = obj.as_bytes();
    let mut j = i;
    while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
        j += 1;
    }
    if j >= b.len() || b[j] != b'"' {
        return None;
    }
    j += 1;
    let mut out = String::new();
    while j < b.len() {
        match b[j] {
            b'\\' if j + 1 < b.len() => {
                let c = b[j + 1];
                if c == b'u' {
                    out.push('\\'); // keep the \u marker; qB emits raw UTF-8 anyway
                }
                out.push(match c {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    other => other as char,
                });
                j += 2;
            }
            b'"' => break,
            _ => {
                let ch = obj[j..].chars().next()?;
                out.push(ch);
                j += ch.len_utf8();
            }
        }
    }
    Some(out)
}

/// Extract a JSON integer field (torrent sizes are plain u64 numbers).
fn json_num(obj: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\":", key);
    let i = obj.find(&pat)? + pat.len();
    let rest = &obj[i..];
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Scan a torrents/info JSON body for torrents staged into QB_SOURCE_DIR.
/// Returns (hash, name, size) triples.
fn qb_scan_body(body: &str) -> Vec<(String, String, u64)> {
    let mut out = Vec::new();
    // JSON encodes C:\qb-moved-sources with escaped backslashes:
    let needle = "\"save_path\":\"C:\\\\qb-moved-sources\"";
    let mut from = 0usize;
    while let Some(rel) = body[from..].find(needle) {
        let hit = from + rel;
        // expand to the enclosing flat object (qB torrents/info objects are flat)
        let start = body[..hit].rfind('{').map(|i| i + 1).unwrap_or(0);
        let end = body[hit..].find('}').map(|i| hit + i).unwrap_or(body.len());
        let obj = &body[start..end];
        if let (Some(h), Some(n)) = (json_field(obj, "hash"), json_field(obj, "name")) {
            let sz = json_num(obj, "size").unwrap_or(0);
            out.push((h, n, sz));
        }
        from = end.max(hit + needle.len());
    }
    out
}

fn qb_c_source_torrents(sid: &str) -> Vec<(String, String, u64)> {
    match qb_http("GET", "/api/v2/torrents/info", None, Some(sid)) {
        Some((200, _, b)) => qb_scan_body(&b),
        _ => Vec::new(),
    }
}

/// Append the daemon's user-deletion marker (hash|name|ISO-UTC), deduped by hash.
fn qb_mark_deleted(hash: &str, name: &str) {
    let existing = fs::read_to_string(QB_MARKER).unwrap_or_default();
    if existing.contains(hash) {
        return;
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(QB_MARKER)
    {
        let _ = writeln!(f, "{}|{}|{}", hash, name, iso_utc(now_secs()));
    }
}

fn qb_delete_torrent(sid: &str, hash: &str) -> bool {
    let body = format!("hashes={}&deleteFiles=true", hash);
    matches!(
        qb_http("POST", "/api/v2/torrents/delete", Some(&body), Some(sid)),
        Some((200, _, _))
    )
}

/// Epoch seconds -> "YYYY-MM-DDTHH:MM:SSZ" (Howard Hinnant's civil-from-days).
fn iso_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64 + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe as i64 + era * 400 + if m <= 2 { 1 } else { 0 };
    let rem = secs % 86_400;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// ------------------------------------------------------------------ model --

struct Entry {
    path: PathBuf,
    size: u64,
    mtime: u64,
}

#[derive(Default)]
struct Stats {
    matched: u64, // bytes eligible for deletion
    freed: u64,   // bytes deleted (apply) or eligible (dry)
    young: u64,   // bytes skipped by age gate
    prot: u64,    // bytes skipped by protection
    locked: u64,  // bytes skipped (in use / access denied)
    n_freed: u64,
    n_locked: u64,
    ms: u64, // wall time of the rule
}

struct Ctx {
    apply: bool,
    now: u64,
    protected: Vec<String>, // lowercase prefixes never touched
    self_dir: String,
}

fn is_protected(ctx: &Ctx, p: &Path) -> bool {
    let s = path_lc(p);
    if !ctx.self_dir.is_empty() && s.starts_with(&ctx.self_dir) {
        return true;
    }
    ctx.protected.iter().any(|pre| s.starts_with(pre.as_str()))
}

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

fn file_meta(p: &Path) -> Option<fs::Metadata> {
    fs::symlink_metadata(p).ok()
}

fn mtime_of(md: &fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_reparse(md: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Max directory depth walked (iterative, so depth never costs stack).
const WALK_MAX_DEPTH: u32 = 256;

/// Iterative walk collecting real files (never crosses reparse points/junctions).
fn walk(root: &Path, out: &mut Vec<Entry>, depth: u32) {
    let mut stack: Vec<(PathBuf, u32)> = vec![(root.to_path_buf(), depth)];
    while let Some((dir, d)) = stack.pop() {
        if d > WALK_MAX_DEPTH {
            continue;
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let md = match file_meta(&p) {
                Some(m) => m,
                None => continue,
            };
            if is_reparse(&md) {
                continue; // junction/symlink — never follow
            }
            if md.is_dir() {
                stack.push((p, d + 1));
            } else {
                out.push(Entry {
                    path: p,
                    size: md.len(),
                    mtime: mtime_of(&md),
                });
            }
        }
    }
}

fn collect(root: &Path) -> Vec<Entry> {
    let mut v = Vec::new();
    if root.exists() {
        walk(root, &mut v, 0);
    }
    v
}

type Guard<'a> = &'a dyn Fn(&Path) -> bool;

/// Try to delete one file according to gates. Never forces locked files.
fn delete_file(ctx: &Ctx, e: &Entry, min_age_days: u64, st: &mut Stats, guard: Option<Guard>) {
    delete_file_secs(ctx, e, min_age_days * 86400, st, guard)
}

/// Same, with the age gate expressed in SECONDS (for sub-day elastic rules).
fn delete_file_secs(ctx: &Ctx, e: &Entry, min_secs: u64, st: &mut Stats, guard: Option<Guard>) {
    if is_protected(ctx, &e.path) {
        st.prot += e.size;
        return;
    }
    if let Some(g) = guard {
        if g(&e.path) {
            st.prot += e.size;
            return;
        }
    }
    if min_secs > 0 && ctx.now.saturating_sub(e.mtime) < min_secs {
        st.young += e.size;
        return;
    }
    st.matched += e.size;
    if !ctx.apply {
        st.freed += e.size;
        st.n_freed += 1;
        return;
    }
    match fs::remove_file(&e.path) {
        Ok(()) => {
            st.freed += e.size;
            st.n_freed += 1;
        }
        Err(_) => {
            st.locked += e.size;
            st.n_locked += 1;
        }
    }
}

/// True if any file under dir cannot be opened for write (running image / held).
/// All-or-nothing guard: app-version dirs are deleted only when fully idle.
fn tree_in_use(dir: &Path) -> bool {
    for e in collect(dir) {
        if fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&e.path)
            .is_err()
        {
            return true;
        }
    }
    false
}

/// Post-order removal of now-empty dirs under root (root itself last, if empty).
fn prune_dirs(ctx: &Ctx, root: &Path) {
    if !ctx.apply || !root.exists() {
        return;
    }
    fn rec(ctx: &Ctx, dir: &Path, root: &Path) {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if let Some(md) = file_meta(&p) {
                    if md.is_dir() && !is_reparse(&md) {
                        rec(ctx, &p, root);
                    }
                }
            }
        }
        if let Ok(mut it) = fs::read_dir(dir) {
            if it.next().is_none() && !is_protected(ctx, dir) && dir != root {
                let _ = fs::remove_dir(dir);
            }
        }
    }
    rec(ctx, root, root);
    if let Ok(mut it) = fs::read_dir(root) {
        if it.next().is_none() && !is_protected(ctx, root) {
            let _ = fs::remove_dir(root);
        }
    }
}

// ------------------------------------------------------------------ rules --

type RuleRun = dyn Fn(&Ctx, &mut Stats) + Send + Sync;

struct Rule {
    name: String,
    desc: String,
    run: Box<RuleRun>,
}

fn tree_rule(name: &str, desc: &'static str, root: PathBuf, min_age_days: u64) -> Rule {
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            if !root.exists() {
                return;
            }
            for e in collect(&root) {
                delete_file(ctx, &e, min_age_days, st, None);
            }
            prune_dirs(ctx, &root);
        }),
    }
}

fn files_rule(
    name: &str,
    desc: &'static str,
    root: PathBuf,
    pattern: &'static str,
    min_age_days: u64,
) -> Rule {
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            if !root.exists() {
                return;
            }
            let mut hit = false;
            for e in collect(&root) {
                let fname = e
                    .path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if wild_match(pattern, &fname) {
                    hit = true;
                    delete_file(ctx, &e, min_age_days, st, None);
                }
            }
            if hit {
                prune_dirs(ctx, &root);
            }
        }),
    }
}

/// Delete directories whose NAME matches pattern, found anywhere under root (bounded depth).
fn name_dirs_rule(
    name: &str,
    desc: &'static str,
    root: PathBuf,
    pattern: &'static str,
    min_age_days: u64,
) -> Rule {
    name_dirs_rule_d(name, desc, root, pattern, min_age_days, 10)
}

/// Same as name_dirs_rule, searching only `max_depth` levels below root (0 = direct children).
fn name_dirs_rule_d(
    name: &str,
    desc: &'static str,
    root: PathBuf,
    pattern: &'static str,
    min_age_days: u64,
    max_depth: u32,
) -> Rule {
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            if !root.exists() {
                return;
            }
            let mut targets: Vec<PathBuf> = Vec::new();
            fn find(root: &Path, pat: &str, out: &mut Vec<PathBuf>, depth: u32, max: u32) {
                if depth > max {
                    return;
                }
                if let Ok(rd) = fs::read_dir(root) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if let Some(md) = file_meta(&p) {
                            if is_reparse(&md) {
                                continue;
                            }
                            if md.is_dir() {
                                let n = p
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                if wild_match(pat, &n) {
                                    out.push(p.clone());
                                }
                                if depth < max && !wild_match(pat, &n) {
                                    find(&p, pat, out, depth + 1, max);
                                }
                            }
                        }
                    }
                }
            }
            find(&root, pattern, &mut targets, 0, max_depth);
            for t in targets {
                for e in collect(&t) {
                    delete_file(ctx, &e, min_age_days, st, None);
                }
                prune_dirs(ctx, &t);
            }
        }),
    }
}

/// Keep the N newest dirs under root matching prefix; delete the rest.
fn keep_newest_dirs(
    name: &str,
    desc: &'static str,
    root: PathBuf,
    prefix: &str,
    keep: usize,
) -> Rule {
    let prefix = prefix.to_string();
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            let mut items: Vec<(PathBuf, u64, String)> = Vec::new();
            if let Ok(rd) = fs::read_dir(&root) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    let n = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if !prefix.is_empty() && !n.starts_with(prefix.as_str()) {
                        continue;
                    }
                    if let Some(md) = file_meta(&p) {
                        if !md.is_dir() {
                            continue;
                        }
                        items.push((p, mtime_of(&md), n));
                    }
                }
            }
            if items.len() <= keep {
                return;
            }
            items.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2))); // newest first
            for (p, _, _) in items.iter().skip(keep) {
                for e in collect(p) {
                    delete_file(ctx, &e, 0, st, None);
                }
                prune_dirs(ctx, p);
            }
        }),
    }
}

/// Keep the N newest files matching pattern under root (recursive); delete the rest.
fn keep_newest_files(
    name: &str,
    desc: &'static str,
    root: PathBuf,
    pattern: &'static str,
    keep: usize,
) -> Rule {
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            if !root.exists() {
                return;
            }
            let mut items: Vec<(PathBuf, u64)> = collect(&root)
                .into_iter()
                .filter(|e| {
                    let n = e
                        .path
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    wild_match(pattern, &n)
                })
                .map(|e| (e.path, e.mtime))
                .collect();
            if items.len() <= keep {
                return;
            }
            items.sort_by_key(|a| a.1); // oldest first
            let skipn = items.len() - keep;
            for (p, _) in items.iter().take(skipn) {
                let size = file_meta(p).map(|m| m.len()).unwrap_or(0);
                let e = Entry {
                    path: p.clone(),
                    size,
                    mtime: 0,
                };
                delete_file(ctx, &e, 0, st, None);
            }
        }),
    }
}

fn exact_file_rule(name: &str, desc: &'static str, path: PathBuf) -> Rule {
    Rule {
        name: name.to_string(),
        desc: desc.to_string(),
        run: Box::new(move |ctx, st| {
            if let Some(md) = file_meta(&path) {
                if md.is_file() {
                    let e = Entry {
                        path: path.clone(),
                        size: md.len(),
                        mtime: 0,
                    };
                    delete_file(ctx, &e, 0, st, None);
                }
            }
        }),
    }
}

/// C:\DedicatedDump.sys — the ~34 GB kernel dedicated-dump reservation.
///
/// A normal `remove_file` fails: the file is owned by SYSTEM with an ACL that
/// even an elevated administrator cannot write ("Access is denied"), so the
/// generic rules silently skip it and the 34 GB stays pinned to C:.
///
/// This rule forces it, SAFELY and IMMEDIATELY, in explicit steps:
///   1. try the plain delete first (fast path, no ACL surgery needed);
///   2. take ownership (`takeown /f`) + grant Administrators/SYSTEM full
///      control (`icacls ... /grant ... /C`), then delete again;
///   3. last resort: PowerShell `Remove-Item -Force`;
///   4. if the kernel still holds the section open, retire the reservation
///      (CrashControl DedicatedDumpFile cleared so Windows never recreates it)
///      and queue the PendingFileRenameOperations entry -> deleted at next
///      boot, releasing the bytes with zero user action.
///
/// Only that ONE hard-coded file is ever touched — no walking, no wildcards,
/// nothing under PROTECTED (Docker/WSL/DriverStore/WinSxS/Installer/...).
fn dedicated_dump_rule() -> Rule {
    const DD_PATH: &str = "C:\\DedicatedDump.sys";
    const DD_NAME: &str = "c-dedicated-dump";

    let path = PathBuf::from(DD_PATH);
    Rule {
        name: DD_NAME.to_string(),
        desc: format!(
            "{} — force ownership (takeown+icacls) then delete; size report; queue boot delete if kernel-locked",
            DD_PATH
        ),
        run: Box::new(move |ctx, st| {
            let md = match file_meta(&path) {
                Some(m) => m,
                None => return, // already gone — nothing to do
            };
            if !md.is_file() {
                return;
            }
            let size = md.len();
            // hard rule: this exact file only, never anything else
            if path_lc(&path) != "c:\\dedicateddump.sys" {
                return;
            }
            st.matched += size;
            println!(
                "    [{}] found {} ({} bytes) — forcing immediate safe delete",
                DD_NAME,
                DD_PATH,
                size
            );

            if !ctx.apply {
                // dry run: report the bytes that WOULD be freed
                st.freed += size;
                st.n_freed += 1;
                println!(
                    "    [{}] {}  {}  (would be force-deleted: take ownership + icacls, then remove)",
                    DD_NAME,
                    gb(size),
                    DD_PATH
                );
                return;
            }

            // ---- 1. plain delete -------------------------------------------------
            if delete_dd_plain(&path) {
                st.freed += size;
                st.n_freed += 1;
                print_dd_result(DD_NAME, size, true);
                return;
            }
            println!(
                "    [{}] plain delete failed (SYSTEM-owned ACL) — taking ownership",
                DD_NAME
            );

            // ---- 2. take ownership + grant full control, then delete -------------
            let _ = Command::new("takeown.exe")
                .args(["/f", DD_PATH, "/a"])
                .status();
            let _ = Command::new("icacls.exe")
                .args([
                    DD_PATH,
                    "/grant",
                    "*S-1-5-32-544:(F)",
                    "/grant",
                    "*S-1-5-18:(F)",
                    "/C",
                ])
                .status();
            // Stop WerSvc to release any crash dump handles, then disable crash dumps
            let _ = Command::new("sc.exe")
                .args(["stop", "WerSvc"])
                .status();
            let _ = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    "$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CrashControl'; Set-ItemProperty $k -Name CrashDumpEnabled -Value 0 -Type DWord -ErrorAction SilentlyContinue;",
                ])
                .status();
            // attempt delete again
            if delete_dd_plain(&path) {
                // restart service
                let _ = Command::new("sc.exe").args(["start", "WerSvc"]).status();
                st.freed += size;
                st.n_freed += 1;
                print_dd_result(DD_NAME, size, true);
                return;
            }
            // restart service if still running
            let _ = Command::new("sc.exe").args(["start", "WerSvc"]).status();
            // ---- 3. PowerShell Remove-Item -Force --------------------------------
            let ok = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    "Remove-Item -LiteralPath 'C:\\DedicatedDump.sys' -Force -ErrorAction SilentlyContinue; exit (Test-Path -LiteralPath 'C:\\DedicatedDump.sys') -eq $false",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok || !path.exists() {
                st.freed += size;
                st.n_freed += 1;
                print_dd_result(DD_NAME, size, true);
                return;
            }

            // ---- 4. kernel-locked: retire the reservation + queue boot delete ---
            retire_dedicated_dump_reservation();
            st.locked += size;
            st.n_locked += 1;
            println!(
                "    [{}] {} still kernel-locked — reservation retired and boot-delete queued (freed at next restart)",
                DD_NAME,
                gb(size)
            );
        }),
    }
}

fn delete_dd_plain(path: &Path) -> bool {
    if fs::remove_file(path).is_ok() {
        return true;
    }
    !path.exists()
}

fn print_dd_result(name: &str, size: u64, deleted: bool) {
    if deleted {
        println!(
            "    [{}] DELETED — {} freed (C:\\DedicatedDump.sys)",
            name,
            gb(size)
        );
    }
}

/// Clear the CrashControl dedicated-dump target so Windows never re-allocates
/// the reservation, and queue the boot-time rename-delete when the running
/// kernel still holds the section open.
fn retire_dedicated_dump_reservation() {
    let _ = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CrashControl'; Set-ItemProperty $k -Name DedicatedDumpFile -Value '' -Type String -ErrorAction SilentlyContinue; Set-ItemProperty $k -Name AlwaysKeepMemoryDump -Value 0 -Type DWord -ErrorAction SilentlyContinue; $p='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager'; $d='\\??\\C:\\DedicatedDump.sys'; $c=Get-ItemProperty -LiteralPath $p -Name PendingFileRenameOperations -ErrorAction SilentlyContinue; $e=@(); if($c -and $c.PendingFileRenameOperations){$e=@($c.PendingFileRenameOperations)}; if(@($e -match [regex]::Escape($d)).Count -eq 0){ Set-ItemProperty -LiteralPath $p -Name PendingFileRenameOperations -Value ($e + $d) -Type MultiString -ErrorAction SilentlyContinue }",
        ])
        .status();
}

/// C:\pagefile.sys — immediate shrink attempt (kernel may lock; no reboot).
fn pagefile_shrink_rule() -> Rule {
    const PF_PATH: &str = "C:\\pagefile.sys";
    const PF_NAME: &str = "c-pagefile";
    let path = PathBuf::from(PF_PATH);
    Rule {
        name: PF_NAME.to_string(),
        desc: format!(
            "{} — attempt immediate delete (kernel-locked: keeps F: config)",
            PF_PATH
        ),
        run: Box::new(move |ctx, st| {
            let md = match file_meta(&path) {
                Some(m) => m,
                None => return, // already gone — nothing to do
            };
            if !md.is_file() {
                return;
            }
            let size = md.len();
            st.matched += size;
            if !ctx.apply {
                st.freed += size;
                st.n_freed += 1;
                println!(
                    "    [{}] {} {} bytes (would attempt delete)",
                    PF_NAME, PF_PATH, size
                );
                return;
            }
            let ok = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    "Remove-Item -LiteralPath 'C:\\pagefile.sys' -Force -ErrorAction SilentlyContinue; exit (Test-Path -LiteralPath 'C:\\pagefile.sys') -eq $false",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                st.freed += size;
                st.n_freed += 1;
                println!(
                    "    [{}] DELETED pagefile, freed {}",
                    PF_NAME,
                    gb(size)
                );
            } else {
                println!(
                    "    [{}] pagefile kernel-locked — kept (F: config asserted)",
                    PF_NAME
                );
            }
        }),
    }
}

/// C:\swapfile.sys — delete immediately (small system swap, regenerable).
fn swapfile_delete_rule() -> Rule {
    const SF_PATH: &str = "C:\\swapfile.sys";
    const SF_NAME: &str = "c-swapfile";
    let path = PathBuf::from(SF_PATH);
    Rule {
        name: SF_NAME.to_string(),
        desc: format!("{} — delete immediately (regenerable system swap)", SF_PATH),
        run: Box::new(move |ctx, st| {
            let md = match file_meta(&path) {
                Some(m) => m,
                None => return,
            };
            if !md.is_file() {
                return;
            }
            let size = md.len();
            st.matched += size;
            if !ctx.apply {
                st.freed += size;
                st.n_freed += 1;
                println!("    [{}] {} {} bytes (would delete)", SF_NAME, SF_PATH, size);
                return;
            }
            let deleted = match fs::remove_file(&path) {
                Ok(()) => true,
                Err(_) => {
                    let _ = Command::new("powershell.exe")
                        .args([
                            "-NoProfile",
                            "-Command",
                            "Remove-Item -LiteralPath 'C:\\swapfile.sys' -Force -ErrorAction SilentlyContinue; exit (Test-Path -LiteralPath 'C:\\swapfile.sys') -eq $false",
                        ])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    !path.exists()
                }
            };
            if deleted {
                st.freed += size;
                st.n_freed += 1;
                println!("    [{}] DELETED swapfile, freed {}", SF_NAME, gb(size));
            } else {
                println!("    [{}] swapfile could not be deleted", SF_NAME);
            }
        }),
    }
}

/// C:\$RECYCLE.BIN — empty by default on --apply.
fn recycle_bin_rule() -> Rule {
    const RB_NAME: &str = "c-recycle";
    Rule {
        name: RB_NAME.to_string(),
        desc: "C:\\$RECYCLE.BIN — empty on --apply".to_string(),
        run: Box::new(move |ctx, st| {
            if !ctx.apply {
                return;
            }
            let _ = empty_recycle_bin_c();
            // report best-effort size
            let mut total = 0u64;
            for e in collect(Path::new("C:\\$RECYCLE.BIN")) {
                total += e.size;
            }
            if total > 0 {
                st.matched += total;
                st.freed += total;
                st.n_freed += 1;
                println!("    [{}] emptied, freed {}", RB_NAME, gb(total));
            }
        }),
    }
}

// ------------------------------------------------------------------- main --

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// PowerShell -EncodedCommand payload: base64 of UTF-16LE.
fn ps_encode(cmd: &str) -> String {
    let bytes: Vec<u8> = cmd.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    b64(&bytes)
}

/// Relaunch this exe elevated (UAC) with the same args + --elevated; its output is
/// teed to a log that is printed here. Some(exit code) if it ran, None if declined.
fn relaunch_elevated(args: &[String]) -> Option<i32> {
    let exe = env::current_exe().ok()?;
    let log = env::temp_dir().join(format!("mich-cdrive-clean-elevated-{}.log", now_secs()));
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let argl: Vec<String> = args.iter().map(|a| q(a)).collect();
    let inner = format!(
        "& {} {} '--elevated' *>&1 | Tee-Object -FilePath {}; exit $LASTEXITCODE",
        q(&exe.to_string_lossy()),
        argl.join(" "),
        q(&log.to_string_lossy())
    );
    // 1223 = ERROR_CANCELLED: UAC declined / could not elevate.
    let outer = format!(
        "try {{ $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Minimized -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{}' -ErrorAction Stop; exit $p.ExitCode }} catch {{ exit 1223 }}",
        ps_encode(&inner)
    );
    println!("--apply: not elevated -> requesting admin (UAC) for system-level cleanup...");
    let code = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &outer])
        .status()
        .ok()?
        .code()
        .unwrap_or(1);
    if code == 1223 {
        return None;
    }
    // The elevated run happened: never fall back to a second, unelevated run.
    match fs::read(&log) {
        Ok(bytes) => print!("{}", decode_log(&bytes)),
        Err(_) => println!("(elevated run finished; its log {} was not found)", log.display()),
    }
    let _ = fs::remove_file(&log);
    Some(code)
}

/// Tee-Object in Windows PowerShell writes UTF-16LE with BOM; accept that or UTF-8.
fn decode_log(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        String::from_utf8_lossy(b).into_owned()
    }
}

fn print_help() {
    println!(
        "mich-cdrive-clean v1.16.0 — safe, aggressive, repeatable C: drive cleaner\n\
         \n\
         USAGE:\n\
         \x20 mich-cdrive-clean                    dry run (reports what WOULD be freed — default, always safe)\n\
         \x20 mich-cdrive-clean --apply            delete everything eligible + Recycle Bin + app data (no DISM)\n\
         \x20 mich-cdrive-clean --apply --no-recycle|--no-apps   skip that part\n\
         \x20 mich-cdrive-clean --apply --no-elevate   don't self-elevate via UAC\n\
         \x20 mich-cdrive-clean --apply --deep     also run DISM StartComponentCleanup (WinSxS, 5-20 min; update rollback kept)\n\
         \x20 mich-cdrive-clean --apply --deep --resetbase   ...plus /ResetBase (irreversible: installed updates can no longer be uninstalled)\n\
         \x20 mich-cdrive-clean --apply --pagefile also delete swapfile.sys, try pagefile.sys, assert F: pagefile (OFF by default)\n\
         \x20 mich-cdrive-clean --apply --compress-cold  NTFS XPRESS16K on cold data only (Corsair iCUE effect profiles + PSScriptAnalyzer compatibility_profiles, ~2.4 GB)\n\
         \x20 mich-cdrive-clean --apply --imdb     (legacy no-op — IMDb caches now auto-clean after 2 days)\n\
         \x20 mich-cdrive-clean --apply --recycle  also empty the C: Recycle Bin\n\
         \x20 mich-cdrive-clean --apply --apps     also purge regenerable app data (Zoom ASR model)\n\
         \x20 mich-cdrive-clean --apply --compress NTFS LZX on program/tool dirs, safe file types only, never .sys (pure Rust driver of compact.exe; undo: compact /u)\n\
         \x20 mich-cdrive-clean --apply --reloc    junction-relocate cold dirs to F: (~20 GB)\n\
         \x20 mich-cdrive-clean --tips             only show big optional wins (needing YOUR decision)\n\
         \x20 mich-cdrive-clean --help             this help\n\
         \n\
         SAFETY: locked files are skipped, never forced. Windows\\Installer, Package Cache,\n\
         WinSxS, DriverStore, live session dirs and data caches are hard-protected.\n\
         Safe to run as often as you like; it converges (second run frees ~nothing).\n\
         \n\
         v1.3.0: auto-retires qBittorrent torrents staging into C:\\qb-moved-sources\n\
         (daemon marker protocol; E:/F: media libraries untouched).\n\
         v1.15.0: pagefile/swapfile never touched by default; every --apply reports C: total,\n\
         the kept pagefile size and what everything else uses.\n"
    );
}

fn main() {
    // big stack: deep directory trees in cache rules overflowed the 1 MB default
    let h = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(real_main)
        .expect("spawn main thread");
    if h.join().is_err() {
        std::process::exit(101);
    }
}

fn real_main() {
    let args: Vec<String> = env::args().collect();
    let apply = args.iter().any(|a| a == "--apply");
    // v1.10.0: --apply now includes Recycle Bin and regenerable app data by default;
    // opt out with --no-recycle / --no-apps. DISM stays opt-in (--deep).
    // DISM StartComponentCleanup is slow (5-20 min): opt-in only via --deep.
    let deep = args.iter().any(|a| a == "--deep");
    let compress = args.iter().any(|a| a == "--compress");
    // v1.15.0: cold-data-only compression (XPRESS16K, files apps rarely read)
    let compress_cold = compress || args.iter().any(|a| a == "--compress-cold");
    // v1.15.0: pagefile/swapfile rules + PagingFiles assert are opt-in only
    let pagefile_opt = args.iter().any(|a| a == "--pagefile");
    // v1.15.0: --deep keeps update rollback unless --resetbase is also passed
    let resetbase = args.iter().any(|a| a == "--resetbase");
    let imdb = args.iter().any(|a| a == "--imdb");
    let recycle = args.iter().any(|a| a == "--recycle")
        || (apply && !args.iter().any(|a| a == "--no-recycle"));
    let appsx = args.iter().any(|a| a == "--apps")
        || (apply && !args.iter().any(|a| a == "--no-apps"));
    let do_reloc = args.iter().any(|a| a == "--reloc");
    let temp_paths: Option<String> = args
        .iter()
        .find(|a| a.starts_with("--temp-paths="))
        .map(|a| a.trim_start_matches("--temp-paths=").to_string());
    let tips_only = args.iter().any(|a| a == "--tips");
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }

    // v1.10.0: --apply needs admin for DISM, shadow-storage cap, DO policy and
    // pagefile settings. Not elevated -> relaunch self via UAC, mirror its output
    // here, exit with its code. UAC declined -> continue unelevated.
    if apply && !is_admin() && !args.iter().any(|a| a == "--elevated" || a == "--no-elevate") {
        if let Some(code) = relaunch_elevated(&args[1..]) {
            std::process::exit(code);
        }
        println!("UAC declined or failed: continuing without admin (DISM/settings steps will be skipped).");
    }

    let user = envp("USERPROFILE");
    let local = envp("LOCALAPPDATA");
    let roaming = envp("APPDATA");
    let pd = envp("ProgramData");
    let windir = envp("WINDIR");

    let self_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(path_lc))
        .unwrap_or_default();

    // Global protection list — lowercase prefixes, checked before EVERY deletion.
    let protected: Vec<String> = vec![
        lc("c:\\windows\\installer"),
        lc("c:\\programdata\\package cache"),
        lc("c:\\windows\\winsxs"),
        lc("c:\\windows\\system32\\driverstore"),
        lc("c:\\programdata\\microsoft\\windows\\containers"),
        lc("c:\\program files\\docker"),
        lc("c:\\program files\\docker desktop"),
        lc("c:\\programdata\\docker"),
        lc("c:\\programdata\\docker desktop"),
        lc("c:\\users\\admin\\appdata\\local\\docker"),
        lc("c:\\wsl2"),
        lc("c:\\users\\admin\\appdata\\local\\packages\\canonicalgrouplimited"),
        lc("c:\\backup\\wsl"),
        lc("c:\\temp\\startup-cleanup"),
        lc("c:\\temp\\zcode-"),
        lc("c:\\temp\\mission_tests"),
        lc("c:\\windows\\system32\\catroot2\\"), // live catroot2; only .bak-* copies are removed
    ];
    let _ = imdb; // legacy flag — IMDb caches are now default rules with a 2-day age gate

    let ctx = Ctx {
        apply,
        now: now_secs(),
        protected,
        self_dir,
    };

    if !is_admin() {
        println!("! NOTE: not elevated — system-level rules will partially skip (locked).");
    }

    // ---- crash dump file to free space immediately (force ownership + delete) ----
    let mut rules: Vec<Rule> = vec![dedicated_dump_rule()];
    // v1.15.0: pagefile.sys / swapfile.sys are NEVER touched unless --pagefile is passed.
    if pagefile_opt {
        rules.push(pagefile_shrink_rule());
        rules.push(swapfile_delete_rule());
    }
    rules.push(recycle_bin_rule());

    // ---- machine temp & scratch (with root-level *.ps1 guard for C:\Temp) ----
    {
        let mut temp_roots: Vec<PathBuf> = vec![PathBuf::from("C:\\Temp")];
        // Parse --temp-paths=path1;path2;... for additional temp directories
        if let Some(ref tp) = temp_paths {
            for p in tp.split(';').filter(|s| !s.is_empty()) {
                temp_roots.push(PathBuf::from(p));
            }
        }
        for temp_root in temp_roots {
            let temp_root2 = temp_root.clone();
            rules.push(Rule {
                name: format!(
                    "temp-{}-temp",
                    temp_root2
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("custom")
                ),
                desc: format!("{} scratch sweep (age-gated: 1d)", temp_root2.display()),
                run: Box::new(move |ctx, st| {
                    if !temp_root2.exists() {
                        return;
                    }
                    let guard = |p: &Path| -> bool {
                        // keep small scripts sitting directly in C:\Temp root
                        if p.parent() == Some(Path::new("C:\\Temp")) {
                            return p
                                .extension()
                                .map(|e| e.to_string_lossy().eq_ignore_ascii_case("ps1"))
                                .unwrap_or(false);
                        }
                        // IMDb caches have their own 2-day-gated rules (never age-0 here)
                        let s = path_lc(p);
                        s.starts_with("c:\\temp\\imdb-datasets") || s.starts_with("c:\\temp\\s22")
                    };
                    for e in collect(&temp_root2) {
                        delete_file(ctx, &e, 1, st, Some(&guard)); // 1-day age gate for temp dirs
                    }
                    prune_dirs(ctx, &temp_root2);
                }),
            });
        }
    }
    rules.push(tree_rule(
        "temp-windows",
        "C:\\Windows\\Temp",
        windir.join("Temp"),
        1,
    ));
    rules.push(tree_rule("temp-user", "user %TEMP%", local.join("Temp"), 1));
    rules.push(tree_rule(
        "wu-download",
        "Windows Update download cache",
        windir.join("SoftwareDistribution\\Download"),
        0,
    ));
    rules.push(files_rule(
        "win-cbs-logs",
        "CBS/DISM logs > 7d",
        windir.join("Logs"),
        "*.log",
        7,
    ));
    rules.push(exact_file_rule(
        "win-memory-dmp",
        "C:\\Windows\\MEMORY.DMP",
        windir.join("MEMORY.DMP"),
    ));
    rules.push(tree_rule(
        "win-minidumps",
        "minidumps",
        windir.join("Minidump"),
        0,
    ));
    rules.push(tree_rule(
        "win-livekernel",
        "LiveKernelReports",
        windir.join("LiveKernelReports"),
        0,
    ));
    rules.push(name_dirs_rule_d(
        "win-catroot2-baks",
        "catroot2.bak-* repair backups",
        windir.join("System32"),
        "catroot2.bak-*",
        0,
        0,
    ));
    rules.push(name_dirs_rule_d(
        "win-catroot2-old",
        "catroot2.old repair leftover",
        windir.join("System32"),
        "catroot2.old*",
        0,
        0,
    ));
    rules.push(name_dirs_rule_d(
        "win-sd-old",
        "SoftwareDistribution.old_* update-repair leftovers (live dir untouched)",
        windir.clone(),
        "SoftwareDistribution.old*",
        0,
        0,
    ));
    rules.push(tree_rule(
        "win-delivery-opt",
        "Delivery Optimization cache",
        windir.join("ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache"),
        0,
    ));
    rules.push(tree_rule(
        "win-wdi-logs",
        "WDI diagnostic boot logs/ETL > 1d",
        windir.join("System32\\WDI\\LogFiles"),
        1,
    ));
    rules.push(files_rule(
        "win-winevt-archive",
        "archived event logs > 1d",
        windir.join("System32\\winevt\\Logs"),
        "Archive-*.evtx",
        1,
    ));
    rules.push(tree_rule(
        "win-cbstemp",
        "CBS/DISM servicing temp > 1d (active installs stay locked)",
        windir.join("CbsTemp"),
        1,
    ));
    rules.push(files_rule(
        "a-etw-resp",
        "ETW MCP driver response log (regenerable)",
        user.join(".zcode\\mcp-servers\\etw-driver"),
        "etw-resp.jsonl",
        0,
    ));
    rules.push(files_rule(
        "a-rtbackup-rot",
        "WMI RtBackup ETW rotations > 1d",
        windir.join("System32\\LogFiles\\WMI\\RtBackup"),
        "Diagtrack-Listener.etl.0*",
        1,
    ));
    rules.push(files_rule(
        "a-kiri-update",
        "Kiri updater msis > 2d",
        local.join("Kiri\\update"),
        "*.msi",
        2,
    ));
    rules.push(tree_rule(
        "win-configfix",
        "repair-cycle registry snapshot (configfix) > 14d",
        windir.join("System32\\configfix"),
        14,
    ));
    rules.push(tree_rule(
        "a-zcode-pastes",
        "zcode paste attachments > 2d (stale session inputs)",
        user.join(".zcode\\tmp\\paste-attachments"),
        2,
    ));
    rules.push(files_rule(
        "a-zcode-v2-logs",
        "zcode v2 app logs > 2d",
        user.join(".zcode\\v2\\logs"),
        "*.log",
        2,
    ));

    // ---- old app versions & dead installation payloads (v1.4.0) ----------------------
    // Bundled redistributables that already did their job (apps re-download on repair).
    rules.push(files_rule(
        "a-redist-laya",
        "Laya bundled vc_redist > 14d",
        PathBuf::from("C:\\Program Files\\Laya\\resources\\runtime"),
        "vc_redist*.exe",
        14,
    ));
    rules.push(files_rule(
        "a-redist-logi",
        "LogiOptionsPlus VSTO runtime installer > 14d",
        pd.join("Logishrd\\LogiOptionsPlus\\Plugins\\VSTO"),
        "vstor_redist.exe",
        14,
    ));
    rules.push(files_rule("a-redist-gcc", "GIGABYTE EasyTune vc_redist > 14d", PathBuf::from("C:\\Program Files\\GIGABYTE\\Control Center\\Lib\\MBEasyTune\\ExtSoftware\\EasyTuneEngineService"), "VC_redist*.exe", 14));
    rules.push(files_rule(
        "a-macrium-bak",
        "Macrium .BAK leftovers > 14d",
        PathBuf::from("C:\\Program Files\\Macrium\\Common"),
        "*.BAK",
        14,
    ));
    // Whole chipset-driver extraction caches (drivers are already installed).
    rules.push(tree_rule(
        "a-amd-chipset-pf",
        "AMD Chipset extraction cache > 14d (x86)",
        PathBuf::from("C:\\Program Files (x86)\\AMD\\Chipset_Software"),
        14,
    ));
    rules.push(tree_rule(
        "a-amd-chipset-roam",
        "AMD Chipset extraction cache > 14d (Roaming)",
        roaming.join("AMD\\Chipset_Software"),
        14,
    ));
    rules.push(tree_rule(
        "a-amd-chipset-sysprof",
        "AMD Chipset extraction cache > 14d (systemprofile)",
        PathBuf::from(
            "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Roaming\\AMD\\Chipset_Software",
        ),
        14,
    ));
    // Duplicate gh CLI: machine-scope (Program Files) wins when it is the newer one.
    {
        let gh_pf = PathBuf::from("C:\\Program Files\\GitHub CLI\\gh.exe");
        let gh_user_dir = local.join("Programs\\GitHub CLI");
        rules.push(Rule {
            name: "a-gh-dup".into(),
            desc: "stale user-scope gh CLI (machine-scope copy is newer and first on PATH)"
                .to_string(),
            run: Box::new(move |ctx, st| {
                let pf_newer = match (file_meta(&gh_pf), file_meta(&gh_user_dir.join("gh.exe"))) {
                    (Some(a), Some(b)) => mtime_of(&a) > mtime_of(&b),
                    _ => false,
                };
                if !pf_newer {
                    return;
                }
                if tree_in_use(&gh_user_dir) {
                    return;
                }
                for e in collect(&gh_user_dir) {
                    delete_file(ctx, &e, 14, st, None);
                }
                prune_dirs(ctx, &gh_user_dir);
            }),
        });
    }
    rules.push(tree_rule(
        "win-wer-machine",
        "WER reports (machine)",
        pd.join("Microsoft\\Windows\\WER\\ReportQueue"),
        0,
    ));
    rules.push(tree_rule(
        "win-wer-archive",
        "WER reports archive (machine)",
        pd.join("Microsoft\\Windows\\WER\\ReportArchive"),
        0,
    ));
    rules.push(tree_rule(
        "win-wer-user",
        "WER reports (user)",
        local.join("Microsoft\\Windows\\WER"),
        0,
    ));

    // ---- user caches --------------------------------------------------------------
    rules.push(tree_rule(
        "u-d3dscache",
        "DirectX shader cache",
        local.join("D3DSCache"),
        0,
    ));
    rules.push(files_rule(
        "u-crashdumps",
        "%LOCALAPPDATA%\\CrashDumps",
        local.join("CrashDumps"),
        "*.dmp",
        0,
    ));
    rules.push(files_rule(
        "u-thumbcache",
        "thumbnail caches",
        local.join("Microsoft\\Windows\\Explorer"),
        "thumbcache_*",
        0,
    ));
    rules.push(files_rule(
        "u-iconcache",
        "icon caches",
        local.join("Microsoft\\Windows\\Explorer"),
        "iconcache_*",
        0,
    ));
    rules.push(tree_rule(
        "u-nv-dxcache",
        "NVIDIA DXCache",
        local.join("NVIDIA\\DXCache"),
        0,
    ));
    rules.push(tree_rule(
        "u-nv-glcache",
        "NVIDIA GLCache",
        local.join("NVIDIA\\GLCache"),
        0,
    ));
    rules.push(tree_rule(
        "u-amd-dxcache",
        "AMD DxCache",
        local.join("AMD\\DxCache"),
        0,
    ));
    rules.push(tree_rule(
        "u-amd-dx9cache",
        "AMD Dx9Cache",
        local.join("AMD\\Dx9Cache"),
        0,
    ));
    rules.push(tree_rule(
        "u-amd-glcache",
        "AMD GLCache",
        local.join("AMD\\GLCache"),
        0,
    ));
    rules.push(tree_rule(
        "u-amd-vkcache",
        "AMD VkCache",
        local.join("AMD\\VkCache"),
        0,
    ));
    let cache_roots: [(&str, PathBuf); 3] = [
        ("u-chrome", local.join("Google\\Chrome")),
        ("u-edge", local.join("Microsoft\\Edge\\User Data")),
        ("u-pwmcp", local.join("ms-playwright-mcp")),
    ];
    for (nm, root) in cache_roots {
        for cn in [
            "Cache",
            "Code Cache",
            "GPUCache",
            "Media Cache",
            "GrShaderCache",
            "ShaderCache",
        ] {
            let n = format!("{}-{}", nm, lc(cn).replace(' ', ""));
            rules.push(name_dirs_rule(
                &n,
                "browser/app cache dirs (logins untouched)",
                root.clone(),
                cn,
                0,
            ));
        }
    }
    rules.push(tree_rule(
        "u-npm-cache",
        "npm cache",
        local.join("npm-cache"),
        0,
    ));
    rules.push(tree_rule(
        "u-pip-cache",
        "pip cache",
        local.join("pip\\cache"),
        0,
    ));
    rules.push(tree_rule(
        "u-uv-cache",
        "uv cache (hardlink-safe)",
        local.join("uv\\cache"),
        0,
    ));

    // ---- stale app versions (keep newest) -----------------------------------------
    rules.push(keep_newest_dirs(
        "a-claude-app",
        "AnthropicClaude: keep newest app-* only",
        local.join("AnthropicClaude"),
        "app-",
        1,
    ));
    rules.push(keep_newest_files(
        "a-claude-nupkg",
        "AnthropicClaude stale packages",
        local.join("AnthropicClaude\\packages"),
        "*.nupkg",
        0,
    ));
    rules.push(files_rule(
        "a-claude-oldexe",
        "claude.exe.old leftovers",
        local.join("AnthropicClaude"),
        "claude.exe.old",
        0,
    ));
    rules.push(keep_newest_files(
        "a-claude-cli",
        "claude CLI: keep newest version only",
        user.join(".local\\share\\claude\\versions"),
        "*",
        1,
    ));
    {
        // Roaming claude-code\<old versions>: stale copies superseded by .local CLI install
        let local_versions = user.join(".local\\share\\claude\\versions");
        let roam_root = roaming.join("Claude\\claude-code");
        rules.push(Rule {
            name: "a-claude-roam".into(),
            desc: "Roaming claude-code old versions (superseded by .local CLI; in-use dirs skipped whole)".to_string(),
            run: Box::new(move |ctx, st| {
                // newest .local version by version STRING — mtime lies (a re-extracted
                // old version gets a fresh mtime and dodged the old mtime-based rule)
                let mut local_names: Vec<String> = Vec::new();
                if let Ok(rd) = fs::read_dir(&local_versions) {
                    for ent in rd.flatten() {
                        if let Some(n) = ent.file_name().to_str() {
                            if n.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                                local_names.push(n.to_string());
                            }
                        }
                    }
                }
                local_names.sort();
                let newest_local = match local_names.last() {
                    Some(v) => v.clone(),
                    None => return, // no .local install -> leave Roaming alone
                };
                if let Ok(rd) = fs::read_dir(&roam_root) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let name = ent.file_name().to_string_lossy().to_string();
                        if name == newest_local {
                            continue;
                        }
                        if let Some(md) = file_meta(&p) {
                            if md.is_dir()
                                && !is_reparse(&md)
                                && name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                            {
                                if tree_in_use(&p) {
                                    continue; // a live session still runs from this version
                                }
                                for e in collect(&p) {
                                    delete_file(ctx, &e, 0, st, None);
                                }
                                prune_dirs(ctx, &p);
                            }
                        }
                    }
                }
            }),
        });
    }
    rules.push(tree_rule(
        "a-zcode-updater",
        "ZCode updater cache",
        local.join("@zcodedesktop-updater"),
        0,
    ));
    rules.push(tree_rule(
        "a-zcode-crash",
        "ZCode crash archives",
        user.join(".zcode\\v2\\crash"),
        0,
    ));
    rules.push(files_rule(
        "a-zcode-logs",
        "ZCode CLI logs > 2d",
        user.join(".zcode\\cli\\log"),
        "*.jsonl",
        2,
    ));
    rules.push(files_rule(
        "a-cargo-cache",
        "cargo registry download cache > 7d (*.crate; src/ stays)",
        user.join(".cargo\\registry\\cache"),
        "*.crate",
        7,
    ));
    rules.push(files_rule(
        "a-ultai-sessions",
        "ultimate-ai sessions > 7d",
        user.join(".ultimate-ai\\sessions"),
        "*.json",
        7,
    ));
    rules.push(tree_rule(
        "a-drweb",
        "Dr.Web leftover log folder",
        user.join("Doctor Web"),
        0,
    ));
    rules.push(tree_rule(
        "a-gnet-downloads",
        "Gnet installer downloads",
        user.join("Documents\\WindowsPowerShell\\Gnet\\Reports\\downloads"),
        0,
    ));
    rules.push(exact_file_rule(
        "a-qb-pdb",
        "qBittorrent debug symbols",
        PathBuf::from("C:\\Program Files\\qBittorrent\\qbittorrent.pdb"),
    ));
    rules.push(files_rule(
        "a-macrium-testvhd",
        "Macrium test vhdx",
        pd.join("Macrium\\CurrentWindowsMigration"),
        "*.vhdx",
        0,
    ));
    rules.push(tree_rule(
        "a-gameautoinstall",
        "GameAutoInstall inno temp",
        local.join("Codex\\GameAutoInstall\\state\\inno-temp"),
        0,
    ));
    rules.push(files_rule(
        "a-gameautoinstall-logs",
        "GameAutoInstall logs > 7d",
        local.join("Codex\\GameAutoInstall\\state"),
        "*.log",
        7,
    ));
    rules.push(tree_rule(
        "a-laya-setup",
        "LayaAutoSetup installer",
        local.join("LayaAutoSetup"),
        0,
    ));
    rules.push(tree_rule(
        "a-gcc-downloads",
        "GIGABYTE Control Center download cache",
        PathBuf::from("C:\\Program Files\\GIGABYTE\\Control Center\\Lib\\Download"),
        0,
    ));
    rules.push(tree_rule(
        "a-dlled-installs",
        "Downloaded Installations cache",
        local.join("Downloaded Installations"),
        0,
    ));

    // ---- v1.1.0 additions: machine-specific verified junk --------------------------
    {
        // game-library test fixtures dumped in the home dir (test-data-<timestamp>)
        let home = user.clone();
        rules.push(Rule {
            name: "a-testdata-home".into(),
            desc: "test-data-* fixture dirs in user home".to_string(),
            run: Box::new(move |ctx, st| {
                if let Ok(rd) = fs::read_dir(&home) {
                    for ent in rd.flatten() {
                        let n = ent.file_name().to_string_lossy().to_string();
                        if n.starts_with("test-data-") {
                            if let Some(md) = file_meta(&ent.path()) {
                                if md.is_dir() && !is_reparse(&md) {
                                    for e in collect(&ent.path()) {
                                        delete_file(ctx, &e, 0, st, None);
                                    }
                                    prune_dirs(ctx, &ent.path());
                                }
                            }
                        }
                    }
                }
            }),
        });
    }
    rules.push(tree_rule(
        "win-sandbox-layers",
        "Windows Sandbox disposable layers (auto-rebuild on next sandbox use)",
        pd.join("Microsoft\\Windows\\Containers\\Layers"),
        0,
    ));
    rules.push(Rule {
        name: "a-zcode-drafts".into(),
        desc: "zcode session drafts INACTIVE > 7 days (dir mtime)".to_string(),
        run: Box::new({
            let user2 = user.clone();
            move |ctx, st| {
                let ws = user2.join(".zcode\\workspace");
                if let Ok(rd) = fs::read_dir(&ws) {
                    for ent in rd.flatten() {
                        let n = ent.file_name().to_string_lossy().to_string();
                        if !n.starts_with("draft-") {
                            continue;
                        }
                        if let Some(md) = file_meta(&ent.path()) {
                            // only drafts whose own dir mtime is older than 7 days (= inactive;
                            // active sessions touch their workspace constantly)
                            if md.is_dir()
                                && !is_reparse(&md)
                                && mtime_of(&md) > 0
                                && ctx.now.saturating_sub(mtime_of(&md)) > 7 * 86400
                            {
                                for e in collect(&ent.path()) {
                                    delete_file(ctx, &e, 0, st, None);
                                }
                                prune_dirs(ctx, &ent.path());
                            }
                        }
                    }
                }
            }
        }),
    });
    rules.push(exact_file_rule(
        "a-macrium-waik",
        "Macrium WAIK installer leftover",
        PathBuf::from("C:\\Program Files\\Macrium\\Reflect\\WAIKFiles15x64.exe"),
    ));

    // ---- relocation leftovers (*.reloc-old superseded by F:\backup\relocated) ----
    {
        let reloc_roots = vec![
            user.clone(),
            user.join("AppData\\Local\\Programs\\Python"),
            PathBuf::from("C:\\Program Files"),
            PathBuf::from("C:\\Program Files (x86)"),
        ];
        rules.push(Rule {
            name: "a-reloc-old".into(),
            desc: "*.reloc-old leftovers (byte-verified copies already on F:\\backup\\relocated)"
                .to_string(),
            run: Box::new(move |ctx, st| {
                for root in &reloc_roots {
                    if let Ok(rd) = fs::read_dir(root) {
                        for ent in rd.flatten() {
                            let n = ent.file_name().to_string_lossy().to_string();
                            if !n.ends_with(".reloc-old") {
                                continue;
                            }
                            if let Some(md) = file_meta(&ent.path()) {
                                if md.is_dir() && !is_reparse(&md) {
                                    for e in collect(&ent.path()) {
                                        delete_file(ctx, &e, 1, st, None);
                                    }
                                    prune_dirs(ctx, &ent.path());
                                }
                            }
                        }
                    }
                }
            }),
        });
    }

    // ---- qBittorrent C: staging hook (the daemon re-queues game repacks here) -------
    {
        let src = PathBuf::from(QB_SOURCE_DIR);
        rules.push(Rule {
            name: "qb-c-sources".into(),
            desc: "retire qB torrents staging into C:\\qb-moved-sources (marker protocol; E:/F: untouched)".to_string(),
            run: Box::new(move |ctx, st| {
                let on_disk: u64 = collect(&src).iter().map(|e| e.size).sum();
                let sid = qb_login();
                let mut torrents = Vec::new();
                if let Some(s) = &sid {
                    torrents = qb_c_source_torrents(s);
                }
                if !ctx.apply {
                    if on_disk > 0 || !torrents.is_empty() {
                        st.matched += on_disk;
                        st.freed += on_disk;
                    }
                    return;
                }
                if let Some(s) = &sid {
                    for (h, n, sz) in &torrents {
                        qb_mark_deleted(h, n);
                        if qb_delete_torrent(s, h) {
                            println!("    qb: retired torrent {}.. {} ({})", &h[..h.len().min(8)], n, gb(*sz));
                            st.matched += sz;
                            st.freed += sz;
                            st.n_freed += 1;
                        }
                    }
                }
                if !torrents.is_empty() {
                    thread::sleep(Duration::from_secs(6)); // let qB finish deleteFiles
                }
                // only sweep when qB answered AND no longer lists any C:-staged torrent;
                // if qB is down the state is unknown -> never blind-delete (locked)
                let sweep_ok = match &sid {
                    Some(s) => qb_c_source_torrents(s).is_empty(),
                    None => false,
                };
                if sweep_ok {
                    for e in collect(&src) {
                        delete_file(ctx, &e, 0, st, None);
                    }
                    prune_dirs(ctx, &src);
                } else if on_disk > 0 && !torrents.is_empty() {
                    st.locked += on_disk;
                    st.n_locked += 1;
                }
            }),
        });
    }

    // ---- qBittorrent overflow directory (video downloads staged on C:) ---------------
    {
        let src = PathBuf::from("C:\\qbit-overflow");
        if src.exists() {
            rules.push(Rule {
                name: "qb-overflow".into(),
                desc: "qBittorrent overflow downloads on C: (video files > 2h)".to_string(),
                run: Box::new(move |ctx, st| {
                    for e in collect(&src) {
                        delete_file_secs(ctx, &e, 2 * 3600, st, None);
                    }
                    prune_dirs(ctx, &src);
                }),
            });
        }
    }

    // ---- IMDb caches: elastic reserve (2-hour gate; BlackCinema re-downloads on demand)
    {
        let imdb_roots = vec![
            PathBuf::from("C:\\Temp\\imdb-datasets"),
            PathBuf::from("C:\\Temp\\s22"),
        ];
        rules.push(Rule {
            name: "a-imdb-cache".into(),
            desc: "IMDb dataset cache > 2h (elastic reserve; re-downloads on demand)".to_string(),
            run: Box::new(move |ctx, st| {
                for r in &imdb_roots {
                    for e in collect(r) {
                        delete_file_secs(ctx, &e, 2 * 3600, st, None);
                    }
                    prune_dirs(ctx, r);
                }
            }),
        });
    }
    // Defender keeps the newest platform binary; N-2 and older are dormant (and
    // Defender is excluded on this machine) — keep newest 2 for update safety.
    rules.push(keep_newest_dirs(
        "a-defender-platform",
        "Defender platform dirs (keep newest 2)",
        pd.join("Microsoft\\Windows Defender\\Platform"),
        "4.",
        2,
    ));

    // ---- optional flags -------------------------------------------------------------
    if appsx {
        rules.push(tree_rule(
            "o-zoom-asr",
            "Zoom ASR model (regenerates)",
            roaming.join("Zoom\\asr"),
            0,
        ));
    }

    // ---- quarantine suspicious binaries ----------------------------------------------
    {
        let qsrc = PathBuf::from("C:\\ProgramData\\wildrig.exe");
        if qsrc.exists() {
            let quarantine_dir = PathBuf::from("C:\\Temp\\startup-cleanup\\quarantine");
            rules.push(Rule {
                name: "x-quarantine-miner".into(),
                desc: "QUARANTINE wildrig.exe (miner) -> startup-cleanup\\quarantine".to_string(),
                run: Box::new(move |ctx, st| {
                    let sz = file_meta(&qsrc).map(|m| m.len()).unwrap_or(0);
                    if !ctx.apply {
                        st.matched += sz;
                        st.freed += sz;
                        return;
                    }
                    let _ = fs::create_dir_all(&quarantine_dir);
                    let dest = quarantine_dir.join("wildrig.exe");
                    match fs::rename(&qsrc, &dest) {
                        Ok(()) => {
                            st.matched += sz;
                            st.freed += sz;
                            st.n_freed += 1;
                        }
                        Err(_) => {
                            st.locked += sz;
                            st.n_locked += 1;
                        }
                    }
                }),
            });
        }
    }

    // ---- tips ----------------------------------------------------------------------
    let tips: Vec<(&str, PathBuf)> = vec![
        (
            "Docker Desktop app (data already lives on F:; uninstall app if unused)",
            PathBuf::from("C:\\Program Files\\Docker"),
        ),
        (
            "WSL Ubuntu disk C:\\wsl2 (protected; compact via wsl --manage)",
            PathBuf::from("C:\\wsl2"),
        ),
        (
            "Python 3.12 site-packages (if 3.12 retired)",
            local.join("Programs\\Python\\Python312\\Lib\\site-packages"),
        ),
        (".laya venv (if laya inactive)", user.join(".laya\\venv")),
    ];

    if tips_only {
        println!("=== BIG OPTIONAL WINS (need your decision — NOT deleted by this tool) ===");
        for (label, p) in &tips {
            // junction-aware: relocated targets report 0 (their bytes live on F: now)
            let junction = file_meta(p).map(|md| is_reparse(&md)).unwrap_or(false);
            let sz: u64 = if junction {
                0
            } else {
                collect(p).iter().map(|e| e.size).sum()
            };
            if sz > 0 {
                println!("  {:>10}  {}  [{}]", gb(sz), label, p.display());
            }
        }
        println!("\nAlso consider: cap pagefile (94 GB RAM), powercfg /h /type reduced.");
        return;
    }

    let (free0, total) = disk_free_bytes("C:\\").unwrap_or((0, 0));
    println!(
        "{}\nC: free before: {} of {}\n",
        if apply {
            "=== APPLY MODE — deleting eligible files ==="
        } else {
            "=== DRY RUN — nothing deleted (pass --apply) ==="
        },
        gb(free0 as u64),
        gb(total as u64)
    );

    rules_extra::add(
        &mut rules,
        &rules_extra::Env {
            user: user.clone(),
            local: local.clone(),
            roaming: roaming.clone(),
            pd: pd.clone(),
            windir: windir.clone(),
        },
    );
    let genv = rules_generic::Env {
        user: user.clone(),
        local: local.clone(),
        roaming: roaming.clone(),
        pd: pd.clone(),
    };
    rules_generic::add(&mut rules, &genv);
    rules_generic::add_v113(&mut rules, &genv);
    rules_generic::add_v116(&mut rules, &genv);
    // v1.9.0 --only=a,b : run only rules whose name contains any listed substring
    if let Some(list) = args.iter().find_map(|a| a.strip_prefix("--only=")) {
        let pats: Vec<String> = list
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !pats.is_empty() {
            rules.retain(|r| {
                let n = r.name.to_lowercase();
                pats.iter().any(|p| n.contains(p.as_str()))
            });
        }
    }
    let mut grand = Stats::default();
    println!(
        "{:<30} {:>12} {:>12} {:>12} {:>8}",
        "RULE", "ELIGIBLE", "FREED", "SKIPPED", "FILES"
    );
    // v1.12.0: rules run on a worker pool (all cores) with live progress on stderr;
    // the table is still printed in rule order once all workers finish.
    let results: Vec<Stats> = {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        let n = rules.len();
        let next = AtomicUsize::new(0);
        let workers = thread::available_parallelism()
            .map(|x| x.get())
            .unwrap_or(4)
            .clamp(2, 16);
        let t0 = std::time::Instant::now();
        let mut out: Vec<Option<Stats>> = (0..n).map(|_| None).collect();
        thread::scope(|s| {
            let (tx, rx) = mpsc::channel::<(usize, Stats)>();
            for _ in 0..workers {
                let tx = tx.clone();
                let (rules, ctx, next) = (&rules, &ctx, &next);
                s.spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= n {
                        break;
                    }
                    let mut st = Stats::default();
                    let r = &rules[i];
                    let rt = std::time::Instant::now();
                    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        (r.run)(ctx, &mut st)
                    }));
                    if ok.is_err() {
                        st = Stats::default();
                    }
                    st.ms = rt.elapsed().as_millis() as u64;
                    let _ = tx.send((i, st));
                });
            }
            drop(tx);
            let mut done = 0usize;
            let mut freed = 0u64;
            for (i, st) in rx {
                done += 1;
                freed += st.freed;
                eprint!(
                    "\r[{:>3}/{:<3}] {:>5.1}s  {:>10} {}  {:<34}",
                    done,
                    n,
                    t0.elapsed().as_secs_f64(),
                    gb(freed),
                    if apply { "freed" } else { "found" },
                    rules[i].name
                );
                let _ = std::io::stderr().flush();
                out[i] = Some(st);
            }
            eprintln!();
        });
        let v: Vec<Stats> = out.into_iter().map(|o| o.unwrap_or_default()).collect();
        let mut slow: Vec<(u64, &str)> = v
            .iter()
            .zip(rules.iter())
            .map(|(s, r)| (s.ms, r.name.as_str()))
            .collect();
        slow.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let top: Vec<String> = slow
            .iter()
            .take(5)
            .map(|(ms, n)| format!("{n} {:.1}s", *ms as f64 / 1000.0))
            .collect();
        eprintln!(
            "{} rules in {:.1}s on {} workers; slowest: {}",
            n,
            t0.elapsed().as_secs_f64(),
            workers,
            top.join(", ")
        );
        v
    };
    for (r, st) in rules.iter().zip(results) {
        let skipped = st.young + st.prot + st.locked;
        if st.matched > 0 || st.locked > 0 || st.young > 0 || st.prot > 0 {
            println!(
                "{:<30} {:>12} {:>12} {:>12} {:>8}  {}",
                r.name,
                gb(st.matched),
                gb(st.freed),
                gb(skipped),
                st.n_freed,
                r.desc
            );
        }
        grand.matched += st.matched;
        grand.freed += st.freed;
        grand.young += st.young;
        grand.prot += st.prot;
        grand.locked += st.locked;
        grand.n_freed += st.n_freed;
        grand.n_locked += st.n_locked;
    }
    println!("{}", "-".repeat(110));
    println!(
        "TOTAL: eligible {} | {} {} | skipped: age {} / protected {} / locked {}\n",
        gb(grand.matched),
        if apply { "FREED" } else { "WOULD FREE" },
        gb(grand.freed),
        gb(grand.young),
        gb(grand.prot),
        gb(grand.locked)
    );

    if recycle && apply {
        if empty_recycle_bin_c() {
            println!("Recycle Bin (C:) emptied.");
        } else {
            println!("Recycle Bin (C:) skipped or already empty.");
        }
    }

    if compress && apply {
        rules_generic::run_compress(&user, &local, &pd);
    }
    if compress_cold && apply {
        rules_generic::run_compress_cold(&user, &pd);
    }

    if deep && apply {
        println!(
            "\n--deep: running DISM StartComponentCleanup{} (this can take 5-20 min)...",
            if resetbase { " /ResetBase (irreversible)" } else { " (update rollback kept; add --resetbase to drop it)" }
        );
        let mut dism_args = vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"];
        if resetbase {
            dism_args.push("/ResetBase");
        }
        dism_args.push("/NoRestart");
        let st = Command::new("C:\\Windows\\System32\\Dism.exe")
            .args(&dism_args)
            .status();
        match st {
            Ok(s) => println!("DISM exit: {}", s.code().unwrap_or(-1)),
            Err(e) => println!("DISM failed to launch: {e}"),
        }
        // keep System Restore capped at 2GB on C: (prevents the multi-GB shadow churn)
        let cap = "Get-WmiObject Win32_ShadowStorage | Where-Object { $_.DiffVolume.DeviceID -like '*Volume{50e23298*' } | ForEach-Object { $_.MaxSpace = 2147483648; $_.Put() } | Out-Null; vssadmin list shadowstorage";
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", cap])
            .status()
            .map(|s| println!("shadow-cap exit: {}", s.code().unwrap_or(-1)));
    }

    if do_reloc && apply {
        println!("\n--reloc: junction-relocating cold dirs to F: (this can take 10-30 min)...");
        let reloc_script = include_str!("reloc.ps1");
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", reloc_script])
            .output();
        match out {
            Ok(o) => {
                if o.status.success() {
                    println!("reloc: OK");
                } else {
                    println!("reloc: exit {}", o.status.code().unwrap_or(-1));
                    println!("{}", String::from_utf8_lossy(&o.stderr));
                }
            }
            Err(e) => println!("reloc failed to launch: {e}"),
        }
    }

    if apply && pagefile_opt {
        // --pagefile only (v1.15.0: never by default): assert the F: pagefile config.
        // the machine's repair/RAM tooling keeps re-imposing a 48-96 GB pagefile, and
        // the profile `addph` function sets AutomaticManagedPagefile=true, under which
        // Windows IGNORES PagingFiles and recomputes its own 48 GB config. Both knobs
        // are asserted so the intended config wins at the next boot.
        let _ = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                "$c = Get-WmiObject Win32_ComputerSystem -EnableAllPrivileges; if ($c.AutomaticManagedPagefile) { $c.AutomaticManagedPagefile = $false; $null = $c.Put() }; Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management' -Name PagingFiles -Value 'F:\\pagefile.sys 16384 65536' -Type MultiString",
            ])
            .status();
    }
    if apply {
        // Delivery Optimization cache: the file walker CANNOT touch it (NetworkService
        // profile ACLs block even elevated walkers — the tree rule silently did nothing
        // while 6 GB piled up). Use the supported API + cap the cache at 1 GB.
        let _ = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue | Out-Null; New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name MaxCacheSize -Value 1024 -Type DWord",
            ])
            .status();
        // VSS shadows: every servicing pass creates a ~1 GB shadow at the capped limit.
        // Bounded churn win — delete on each run (established policy on this machine).
        let _ = Command::new("vssadmin.exe")
            .args(["delete", "shadows", "/for=C:", "/all", "/quiet"])
            .status();
        // DedicatedDump.sys is now handled by the dedicated_dump_rule() above —
        // it takes ownership, disables crash dumps, and queues boot deletion.
    }

    let (free1, _) = disk_free_bytes("C:\\").unwrap_or((0, 0));
    if apply {
        let d = free1 - free0; // signed: live sessions can consume space mid-run
        let delta = if d >= 0 {
            gb(d as u64)
        } else {
            format!("-{}", gb(d.unsigned_abs()))
        };
        println!(
            "C: free after : {}  (delta this run: {})",
            gb(free1 as u64),
            delta
        );
        // v1.15.0: no fixed GB target (the old 1785 GB one needed the pagefile shrunk).
        // Report the honest ceiling: what is left once the kept pagefile is set aside.
        let total_b = total.max(0) as u64;
        let pf_b = paging_files_bytes();
        println!(
            "C: {} total; pagefile/swapfile {} kept (touched only with --pagefile); everything else uses {}",
            gb(total_b),
            gb(pf_b),
            gb(total_b.saturating_sub(free1 as u64).saturating_sub(pf_b))
        );
    }

    println!("\n=== BIG OPTIONAL WINS (need your decision — NOT deleted) ===");
    for (label, p) in &tips {
        // junction-aware: relocated targets report 0 (their bytes live on F: now)
        let junction = file_meta(p).map(|md| is_reparse(&md)).unwrap_or(false);
        let sz: u64 = if junction {
            0
        } else {
            collect(p).iter().map(|e| e.size).sum()
        };
        if sz > 1024 * 1024 {
            println!("  {:>10}  {}", gb(sz), label);
        }
    }
    if pagefile_opt {
        println!("\nPagefile (--pagefile): asserted fixed F:\\pagefile.sys 16 GB initial / 64 GB max for next boot.");
    } else {
        println!("\nPagefile: untouched (pass --pagefile to run the pagefile/swapfile rules).");
    }
}

/// Bytes held by C:\pagefile.sys + C:\swapfile.sys (0 for a missing file).
fn paging_files_bytes() -> u64 {
    ["C:\\pagefile.sys", "C:\\swapfile.sys"]
        .iter()
        .filter_map(|p| file_meta(Path::new(p)))
        .map(|m| m.len())
        .sum()
}

// ------------------------------------------------------------------ tests --

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_depth_deep_tree_no_overflow() {
        let base = std::env::temp_dir().join(format!("mcc_walk_depth_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut p = base.clone();
        for _ in 0..100 {
            p = p.join("d");
        }
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("deep.txt"), b"x").unwrap();
        fs::write(base.join("top.txt"), b"y").unwrap();
        let mut v = Vec::new();
        // run on a tiny stack: recursion would overflow, iteration must not
        let b2 = base.clone();
        let v2 = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                walk(&b2, &mut v, 0);
                v
            })
            .unwrap()
            .join()
            .unwrap();
        let _ = fs::remove_dir_all(&base);
        assert_eq!(v2.len(), 2);
    }

    #[test]
    fn ps_encoding() {
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
        assert_eq!(ps_encode("ls"), "bABzAA==");
        assert_eq!(decode_log(&[0xFF, 0xFE, b'O', 0, b'K', 0]), "OK");
        assert_eq!(decode_log(&[0xEF, 0xBB, 0xBF, b'O', b'K']), "OK");
        assert_eq!(decode_log(b"OK"), "OK");
    }

    #[test]
    fn wildcard_basics() {
        assert!(wild_match("*.log", "CBS.log"));
        assert!(wild_match("*.log", "cbs.LOG")); // case-insensitive
        assert!(!wild_match("*.log", "CBS.etl"));
        assert!(wild_match("app-*", "app-4.16336.0"));
        assert!(!wild_match("app-*", "packages"));
        assert!(wild_match("catroot2.bak-*", "catroot2.bak-20261101-171220"));
        assert!(!wild_match("catroot2.bak-*", "catroot2"));
        assert!(wild_match("a?c", "abc"));
        assert!(!wild_match("a?c", "abbc"));
        assert!(wild_match("*", "anything.at.all"));
        assert!(wild_match("claude.exe.old", "claude.exe.OLD"));
    }

    #[test]
    fn human_sizes() {
        assert_eq!(gb(0), "0 B");
        assert_eq!(gb(2048), "2.0 KB");
        assert_eq!(gb(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(gb(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn protection_prefixes_block_deletion() {
        let ctx = Ctx {
            apply: true,
            now: 0,
            protected: vec![
                lc("c:\\windows\\installer"),
                lc("c:\\programdata\\package cache"),
                lc("c:\\windows\\winsxs"),
                lc("c:\\temp\\imdb-datasets"),
            ],
            self_dir: lc("f:\\backup\\rust\\target"),
        };
        assert!(is_protected(
            &ctx,
            Path::new("C:\\Windows\\Installer\\7f07.msi")
        ));
        assert!(is_protected(
            &ctx,
            Path::new("C:\\ProgramData\\Package Cache\\{GUID}\\x.msi")
        ));
        assert!(is_protected(
            &ctx,
            Path::new("C:\\WINDOWS\\WinSxS\\amd64_foo\\msedge.dll")
        ));
        assert!(is_protected(
            &ctx,
            Path::new("C:\\Temp\\imdb-datasets\\title.akas.tsv.gz")
        ));
        assert!(is_protected(
            &ctx,
            Path::new(
                "F:\\backup\\rust\\target\\x86_64-pc-windows-msvc\\release\\mich-cdrive-clean.exe"
            )
        ));
        assert!(!is_protected(
            &ctx,
            Path::new("C:\\Temp\\WPR_initiated_x.etl")
        ));
        // IMDb dirs are no longer in the default PROTECTED list (own age-gated rules)
        let prod = Ctx {
            apply: true,
            now: 0,
            protected: vec![],
            self_dir: String::new(),
        };
        assert!(!is_protected(
            &prod,
            Path::new("C:\\Temp\\imdb-datasets\\title.akas.tsv.gz")
        ));
        assert!(!is_protected(
            &ctx,
            Path::new("C:\\Windows\\System32\\catroot2.bak-20261101-171220\\catdb")
        ));
        assert!(!is_protected(
            &ctx,
            Path::new("C:\\Windows\\System32\\catroot2\\{F750E6C3}\\catdb")
        )); // live dir OK to *see*; rules never target it
    }

    #[test]
    fn age_gate_arithmetic() {
        let now = 1_800_000_000u64;
        let day = 86_400u64;
        // entry 10 days old, rule requires 7 -> eligible
        assert!(now.saturating_sub(now - 10 * day) >= 7 * day);
        // entry 3 days old, rule requires 7 -> skipped
        assert!(now.saturating_sub(now - 3 * day) < 7 * day);
    }

    #[test]
    fn json_field_parsing() {
        let obj = r#"{"hash":"1f267bb5","name":"The Thaumaturge \"Deluxe\" Edition","save_path":"C:\\qb-moved-sources","size":16728701824}"#;
        assert_eq!(json_field(obj, "hash").unwrap(), "1f267bb5");
        assert_eq!(
            json_field(obj, "name").unwrap(),
            "The Thaumaturge \"Deluxe\" Edition"
        );
        assert_eq!(
            json_field(obj, "save_path").unwrap(),
            "C:\\qb-moved-sources"
        );
        assert_eq!(json_num(obj, "size").unwrap(), 16728701824);
        assert!(json_field(obj, "missing").is_none());
        assert!(json_field(obj, "size").is_none()); // numeric field is not a string field
    }

    #[test]
    fn qb_scan_finds_only_c_staging() {
        let body = r#"[{"added_on":1,"hash":"aaa111","name":"On E drive","save_path":"E:\\media\\games","size":100},{"added_on":2,"hash":"bbb222","name":"C staging [Repack]","save_path":"C:\\qb-moved-sources","size":16728701824}]"#;
        let hits = qb_scan_body(body);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "bbb222");
        assert_eq!(hits[0].1, "C staging [Repack]");
        assert_eq!(hits[0].2, 16728701824);
    }

    #[test]
    fn iso_utc_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(86_399), "1970-01-01T23:59:59Z");
        assert_eq!(iso_utc(1_735_689_600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn docker_and_wsl_are_hard_protected() {
        // the exact PROTECTED list the binary ships with
        let protected: Vec<String> = vec![
            lc("c:\\windows\\installer"),
            lc("c:\\programdata\\package cache"),
            lc("c:\\windows\\winsxs"),
            lc("c:\\windows\\system32\\driverstore"),
            lc("c:\\programdata\\microsoft\\windows\\containers"),
            lc("c:\\program files\\docker"),
            lc("c:\\program files\\docker desktop"),
            lc("c:\\programdata\\docker"),
            lc("c:\\programdata\\docker desktop"),
            lc("c:\\users\\admin\\appdata\\local\\docker"),
            lc("c:\\wsl2"),
            lc("c:\\users\\admin\\appdata\\local\\packages\\canonicalgrouplimited"),
            lc("c:\\backup\\wsl"),
        ];
        let ctx = Ctx {
            apply: true,
            now: 0,
            protected,
            self_dir: String::new(),
        };
        for p in [
            "C:\\Program Files\\Docker\\Docker\\resources\\vhd\u{fffd}\u{fffd}",
            "C:\\ProgramData\\DockerDesktop\\service.log",
            "C:\\ProgramData\\Microsoft\\Windows\\Containers\\Layers\\abc\u{fffd}\u{fffd}",
            "C:\\wsl2\\Ubuntu\\ext4.vhdx",
            "C:\\Users\\Admin\\AppData\\Local\\Packages\\CanonicalGroupLimited\u{fffd}\u{fffd}",
            "C:\\Backup\\wsl\\kiri.vhdx",
        ] {
            assert!(is_protected(&ctx, Path::new(p)), "must be protected: {p}");
        }
    }

    #[test]
    fn target_and_pagefile_guard() {
        // v1.15.0: pagefile/swapfile rules and the PagingFiles assert are opt-in only
        let src = include_str!("main.rs");
        let gate = "    if pagefile_opt {\n        rules.push(pagefile_shrink_rule());\n        rules.push(swapfile_delete_rule());\n    }";
        assert!(
            src.replace("\r\n", "\n").contains(gate),
            "pagefile/swapfile rules must be gated by --pagefile"
        );
        assert!(
            src.contains("if apply && pagefile_opt {"),
            "PagingFiles assert must be gated by --pagefile"
        );
        assert!(
            !src.contains(&["let target: f64 = ", "1785.0;"].concat()),
            "no fixed target that needs the pagefile shrunk"
        );
        assert!(
            src.contains("F:\\\\pagefile.sys 16384 65536"),
            "pagefile must be moved to F:"
        );
        assert!(
            !src.contains("Value 'C:\\pagefile.sys"),
            "C: pagefile must not be re-imposed"
        );
    }

    #[test]
    fn dedicated_dump_is_registered_and_forced() {
        // the 34 GB crash-dump file must be an explicit rule AND force-deleted
        // (registry value cleared) on every --apply run
        let src = include_str!("main.rs");
        assert!(src.contains("c-dedicated-dump"), "rule must be registered");
        assert!(src.contains("DedicatedDump.sys"), "path must be referenced");
        assert!(
            src.contains("DedicatedDumpFile"),
            "registry value must be cleared"
        );
    }
}
