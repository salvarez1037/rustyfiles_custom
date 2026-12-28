//! The archive password vault: passwords of encrypted archives kept on disk, encrypted for the Windows user (DPAPI), so they need
//! not be typed again after a restart. Only the password assigned to an archive's path is ever tried by itself; the others are
//! picked by hand in the password box (the user's choice: no trying every saved password on an archive).
//! Off by default (`archive_password_vault`); outside Windows there is no DPAPI and it stays off.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The vault's file in the settings folder: the whole JSON encrypted with DPAPI, never the passwords as they are.
const FILE: &str = "archive-passwords.bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RouteKind {
    /// This archive file.
    File,
    /// Every archive in this folder and in its subfolders.
    Folder,
}

/// Where a password is used by itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Route {
    pub path: PathBuf,
    pub kind: RouteKind,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub id: u64,
    pub label: String,
    pub password: String,
    #[serde(default)]
    pub routes: Vec<Route>,
}

// By hand, without the password: a `{:?}` in a log or a panic message must never carry it.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry").field("id", &self.id).field("label", &self.label).field("routes", &self.routes).finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Vault {
    pub version: u32,
    pub entries: Vec<Entry>,
}

impl Default for Vault {
    fn default() -> Self {
        Vault { version: 1, entries: Vec::new() }
    }
}

/// A path as Windows compares it: one kind of separator, no separator at the end, case ignored.
fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

impl Vault {
    /// The entry whose route covers `archive`: a file route that is this archive beats any folder, and among folders the deepest
    /// wins (a password given to one subfolder is meant to override its parent's). A folder holds what is under `folder\`, so
    /// `C:\fotos` does not hold `C:\fotos2\a.zip`.
    pub fn routed(&self, archive: &Path) -> Option<&Entry> {
        let a = norm(archive);
        let mut best: Option<(usize, &Entry)> = None;
        for e in &self.entries {
            for r in &e.routes {
                let p = norm(&r.path);
                let score = match r.kind {
                    RouteKind::File if p == a => usize::MAX,
                    RouteKind::Folder if a.starts_with(&format!("{p}\\")) => p.len(),
                    _ => continue,
                };
                if best.is_none_or(|(s, _)| score > s) {
                    best = Some((score, e));
                }
            }
        }
        best.map(|(_, e)| e)
    }

    /// Keeps `password`, giving it `route` too. A password already in the vault is not kept twice: its entry gets the route (and
    /// keeps its label). Returns the entry's id.
    pub fn remember(&mut self, password: &str, label: &str, route: Option<Route>) -> u64 {
        let ix = match self.entries.iter().position(|e| e.password == password) {
            Some(ix) => ix,
            None => {
                let id = self.entries.iter().map(|e| e.id).max().unwrap_or(0) + 1;
                self.entries.push(Entry { id, label: label.to_string(), password: password.to_string(), routes: Vec::new() });
                self.entries.len() - 1
            }
        };
        if let Some(r) = route {
            // a path answers to one password: assigning it again (after the old one stopped working) takes it from the old one, or
            // the old one would keep winning and keep failing
            let same = |x: &Route| x.kind == r.kind && norm(&x.path) == norm(&r.path);
            for (i, other) in self.entries.iter_mut().enumerate() {
                if i != ix {
                    other.routes.retain(|x| !same(x));
                }
            }
            let e = &mut self.entries[ix];
            if !e.routes.iter().any(same) {
                e.routes.push(r);
            }
        }
        self.entries[ix].id
    }

    pub fn remove(&mut self, id: u64) {
        self.entries.retain(|e| e.id != id);
    }

    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn update(&mut self, id: u64, label: String, password: String, routes: Vec<Route>) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.label = label;
            e.password = password;
            e.routes = routes;
        }
    }
}

#[cfg(windows)]
fn protect(plain: &[u8]) -> anyhow::Result<Vec<u8>> {
    rf_win::secret::protect(plain)
}
#[cfg(windows)]
fn unprotect(blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    rf_win::secret::unprotect(blob)
}
#[cfg(not(windows))]
fn protect(_: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("no DPAPI outside Windows")
}
#[cfg(not(windows))]
fn unprotect(_: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("no DPAPI outside Windows")
}

pub(crate) enum Loaded {
    Ok(Vault),
    /// No file yet: an empty vault.
    Missing,
    /// A file that cannot be decrypted or read (another user's, another computer's, damaged). It is left as it is: writing over
    /// it would lose passwords the user may still get back on the right account.
    Unreadable,
}

pub(crate) fn load_from(path: &Path) -> Loaded {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Missing,
        Err(_) => return Loaded::Unreadable,
    };
    let Ok(mut plain) = unprotect(&blob) else { return Loaded::Unreadable };
    let v = serde_json::from_slice::<Vault>(&plain);
    plain.iter_mut().for_each(|b| *b = 0);
    match v {
        Ok(v) => Loaded::Ok(v),
        Err(_) => Loaded::Unreadable,
    }
}

/// Writes the vault encrypted, through a temporary file renamed over the old one, so a crash mid-write never leaves half a file.
pub(crate) fn save_to(path: &Path, v: &Vault) -> anyhow::Result<()> {
    let mut plain = serde_json::to_vec(v)?;
    let blob = protect(&plain);
    plain.iter_mut().for_each(|b| *b = 0);
    let blob = blob?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("bin.tmp");
    std::fs::write(&tmp, &blob)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

struct State {
    enabled: bool,
    /// `None` until it has been read (or while it is off).
    vault: Option<Vault>,
    unreadable: bool,
    /// Goes up with each change, so whoever keeps something about the vault knows it has changed.
    generation: u64,
    /// A test's vault: kept in memory, never read from or written to disk.
    test: bool,
}

static STATE: Mutex<State> = Mutex::new(State { enabled: false, vault: None, unreadable: false, generation: 0, test: false });
/// One write at a time, each of the latest vault: two quick changes must not land on disk in the wrong order.
static SAVING: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn file() -> Option<PathBuf> {
    crate::settings::app_dir().map(|d| d.join(FILE))
}

/// Follows the setting. Turning it off forgets the passwords kept in memory but leaves the file (turning a switch off must not
/// destroy data; Settings has "Delete all" for that). Turning it on reads the file in the background.
pub(crate) fn set_enabled(on: bool) {
    let on = on && cfg!(windows);
    {
        let mut s = state();
        if s.enabled == on {
            return;
        }
        s.enabled = on;
        if !on {
            s.vault = None;
            s.unreadable = false;
            s.generation += 1;
            return;
        }
    }
    std::thread::spawn(ensure_loaded);
}

pub(crate) fn enabled() -> bool {
    state().enabled
}

pub(crate) fn unreadable() -> bool {
    state().unreadable
}

pub(crate) fn generation() -> u64 {
    state().generation
}

/// Reads the file once, if the vault is on and has not been read. Disk access: never on the interface thread.
fn ensure_loaded() {
    {
        let s = state();
        if !s.enabled || s.vault.is_some() || s.unreadable || s.test {
            return;
        }
    }
    let loaded = match file() {
        Some(f) => load_from(&f),
        None => Loaded::Missing,
    };
    let mut s = state();
    if !s.enabled || s.vault.is_some() {
        return;
    }
    match loaded {
        Loaded::Ok(v) => s.vault = Some(v),
        Loaded::Missing => s.vault = Some(Vault::default()),
        Loaded::Unreadable => s.unreadable = true,
    }
    s.generation += 1;
}

/// The saved passwords' labels, from memory only (empty until the file has been read).
pub(crate) fn labels() -> Vec<(u64, String)> {
    state().vault.as_ref().map(|v| v.entries.iter().map(|e| (e.id, e.label.clone())).collect()).unwrap_or_default()
}

pub(crate) fn password_of(id: u64) -> Option<String> {
    state().vault.as_ref().and_then(|v| v.get(id)).map(|e| e.password.clone())
}

/// A copy of the vault as it is in memory, for Settings to list.
pub(crate) fn snapshot() -> Option<Vault> {
    state().vault.clone()
}

/// The password assigned to `archive`'s path, if any. May read the file: call it off the interface thread.
pub(crate) fn routed_password(archive: &Path) -> Option<Zeroizing<String>> {
    if !enabled() {
        return None;
    }
    ensure_loaded();
    state().vault.as_ref().and_then(|v| v.routed(archive)).map(|e| Zeroizing::new(e.password.clone()))
}

/// Changes the vault and writes it in the background. Nothing happens while it is off, not read yet, or unreadable (a change
/// would be written over the file that could not be read).
pub(crate) fn change(f: impl FnOnce(&mut Vault)) {
    let test = {
        let mut s = state();
        if !s.enabled || s.unreadable {
            return;
        }
        let Some(v) = s.vault.as_mut() else { return };
        f(v);
        s.generation += 1;
        s.test
    };
    if !test {
        std::thread::spawn(save_latest);
    }
}

fn save_latest() {
    let _one = SAVING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(v) = state().vault.clone() else { return };
    if let Some(f) = file() {
        if let Err(e) = save_to(&f, &v) {
            // (the error says what failed on disk; it never carries the vault's content)
            log::warn!("archive password vault: could not be written: {e}");
        }
    }
}

/// Keeps `password` (and its route) once it has opened `archive`: a wrong password is never saved. Runs in the background; if the
/// vault was turned off in the meantime nothing is saved.
pub(crate) fn save_after_check(archive: PathBuf, password: Zeroizing<String>, label: String, route: Option<Route>) {
    std::thread::spawn(move || {
        let opts = rf_archive::Options { password: Some(password.clone()), ..Default::default() };
        if rf_archive::check_password(&archive, &opts).is_ok() && enabled() {
            change(|v| {
                v.remember(&password, &label, route);
            });
        }
    });
}

/// Renames `path` to the first free `.bak`, `.bak2`, `.bak3`… beside it: a file set aside earlier is never written over (Windows'
/// rename replaces an existing file). Returns the new name.
pub(crate) fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut n = 1;
    loop {
        let bak = path.with_file_name(if n == 1 { format!("{name}.bak") } else { format!("{name}.bak{n}") });
        if !bak.exists() {
            std::fs::rename(path, &bak)?;
            return Ok(bak);
        }
        n += 1;
    }
}

/// For an unreadable file: puts it aside (see [`set_aside`]) and starts an empty vault. Disk access: call it off the interface
/// thread. The state's lock is not held while the disk is asked.
pub(crate) fn start_over() {
    {
        let s = state();
        if !s.enabled || !s.unreadable {
            return;
        }
    }
    if let Some(f) = file() {
        if f.exists() && set_aside(&f).is_err() {
            return;
        }
    }
    let mut s = state();
    s.unreadable = false;
    s.vault = Some(Vault::default());
    s.generation += 1;
}

pub(crate) fn clear_all() {
    change(|v| v.entries.clear());
}

/// Turns the vault on with `v` in memory (`None`: off), for tests: nothing is read from or written to disk.
#[cfg(test)]
pub(crate) fn set_for_test(v: Option<Vault>) {
    let mut s = state();
    s.test = true;
    s.enabled = v.is_some();
    s.vault = v;
    s.unreadable = false;
    s.generation += 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(p: &str) -> Route {
        Route { path: PathBuf::from(p), kind: RouteKind::File }
    }
    fn folder(p: &str) -> Route {
        Route { path: PathBuf::from(p), kind: RouteKind::Folder }
    }
    fn vault(entries: Vec<(&str, Vec<Route>)>) -> Vault {
        let mut v = Vault::default();
        for (pw, routes) in entries {
            let id = v.remember(pw, pw, None);
            for r in routes {
                v.remember(pw, pw, Some(r));
            }
            assert!(v.get(id).is_some());
        }
        v
    }
    fn routed_pw(v: &Vault, p: &str) -> Option<String> {
        v.routed(Path::new(p)).map(|e| e.password.clone())
    }

    #[test]
    fn a_file_route_beats_any_folder() {
        let v = vault(vec![("carpeta", vec![folder(r"C:\a")]), ("archivo", vec![file(r"C:\a\b\x.zip")])]);
        assert_eq!(routed_pw(&v, r"C:\a\b\x.zip").as_deref(), Some("archivo"));
    }

    #[test]
    fn the_deepest_folder_wins() {
        let v = vault(vec![("a", vec![folder(r"C:\a")]), ("ab", vec![folder(r"C:\a\b")])]);
        assert_eq!(routed_pw(&v, r"C:\a\b\c\x.7z").as_deref(), Some("ab"));
    }

    #[test]
    fn paths_match_as_windows_compares_them() {
        let v = vault(vec![("u", vec![folder("c:/Users/X/")]), ("s", vec![folder(r"\\srv\share")])]);
        assert_eq!(routed_pw(&v, r"C:\users\x\A.ZIP").as_deref(), Some("u"));
        assert_eq!(routed_pw(&v, r"\\SRV\Share\d\a.7z").as_deref(), Some("s"));
    }

    #[test]
    fn a_folder_does_not_hold_its_namesake() {
        let v = vault(vec![("f", vec![folder(r"C:\fotos")])]);
        assert_eq!(routed_pw(&v, r"C:\fotos2\a.zip"), None);
    }

    #[test]
    fn no_route_no_password() {
        let v = vault(vec![("f", vec![file(r"C:\a.zip")]), ("nada", vec![])]);
        assert_eq!(routed_pw(&v, r"C:\b.zip"), None);
    }

    #[test]
    fn remembering_a_known_password_adds_the_route() {
        let mut v = Vault::default();
        let a = v.remember("x", "uno", Some(file(r"C:\1.zip")));
        let b = v.remember("x", "dos", Some(folder(r"C:\d")));
        v.remember("x", "tres", Some(folder(r"C:\d")));
        assert_eq!(a, b);
        assert_eq!(v.entries.len(), 1);
        assert_eq!(v.entries[0].routes.len(), 2);
        assert_eq!(v.entries[0].label, "uno", "a known password keeps its label");
    }

    #[test]
    fn assigning_a_route_takes_it_from_the_password_that_had_it() {
        let mut v = Vault::default();
        v.remember("vieja", "a.zip", Some(file(r"C:\a.zip")));
        v.remember("nueva", "a.zip", Some(file(r"c:/A.ZIP")));
        assert_eq!(routed_pw(&v, r"C:\a.zip").as_deref(), Some("nueva"));
        assert!(v.entries.iter().find(|e| e.password == "vieja").unwrap().routes.is_empty());
    }

    #[test]
    fn setting_aside_never_replaces_an_earlier_copy() {
        let base = temp("aside");
        let path = base.join("archive-passwords.bin");
        std::fs::write(&path, b"uno").unwrap();
        let first = set_aside(&path).unwrap();
        std::fs::write(&path, b"dos").unwrap();
        let second = set_aside(&path).unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&first).unwrap(), b"uno");
        assert_eq!(std::fs::read(&second).unwrap(), b"dos");
        assert!(!path.exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_debug_text_never_shows_the_password() {
        let mut v = Vault::default();
        v.remember("muy-secreta", "etiqueta", None);
        let text = format!("{:?}", v.entries[0]);
        assert!(text.contains("etiqueta") && !text.contains("muy-secreta"));
    }

    fn temp(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("rf-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[cfg(windows)]
    #[test]
    fn the_file_round_trips() {
        let base = temp("rt");
        let path = base.join("archive-passwords.bin");
        let mut v = Vault::default();
        let label: String = std::iter::repeat('ñ').take(500).collect();
        v.remember("pä$$ 🔑", &label, Some(folder(r"C:\x")));
        save_to(&path, &v).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(5).any(|w| w == "pä$$".as_bytes()));
        match load_from(&path) {
            Loaded::Ok(back) => assert!(back == v),
            _ => panic!("the vault did not come back"),
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_damaged_file_is_unreadable_and_kept() {
        let base = temp("bad");
        let path = base.join("archive-passwords.bin");
        std::fs::write(&path, b"basura").unwrap();
        assert!(matches!(load_from(&path), Loaded::Unreadable));
        assert_eq!(std::fs::read(&path).unwrap(), b"basura");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_missing_file_is_missing() {
        let base = temp("none");
        assert!(matches!(load_from(&base.join("archive-passwords.bin")), Loaded::Missing));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_archive_vault_starts_off() {
        assert!(!crate::settings::Settings::default().archive_password_vault);
    }

    #[test]
    fn nothing_is_saved_once_the_vault_is_off() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_for_test(Some(Vault::default()));
        set_enabled(false);
        change(|v| {
            v.remember("x", "l", None);
        });
        assert!(labels().is_empty());
        set_for_test(None);
    }
}
