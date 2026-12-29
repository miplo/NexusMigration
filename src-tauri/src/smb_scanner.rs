use crate::db::UnreadableItem;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use thiserror::Error;
use tokio::sync::mpsc;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid path: {0}")]
    InvalidPath(String),
    #[error("Access denied: {0}")]
    AccessDenied(String),
}

pub type ScanResult<T> = Result<T, ScanError>;

/// Options de scan SMB
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub exclude_patterns: Vec<String>,
    pub follow_symlinks: bool,
    pub include_hidden: bool,
    pub max_depth: Option<usize>,
    pub skip_empty_dirs: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            exclude_patterns: vec![
                "~$*".to_string(),
                "Thumbs.db".to_string(),
                ".DS_Store".to_string(),
                "*.tmp".to_string(),
            ],
            follow_symlinks: false,
            include_hidden: false,
            max_depth: None,
            skip_empty_dirs: false,
        }
    }
}

/// Résultat d'un élément scanné
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedItem {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub accessed_at: Option<DateTime<Utc>>,
    pub extension: Option<String>,
    pub is_hidden: bool,
    pub is_readonly: bool,
}

/// Statistiques du scan
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanStats {
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_size_bytes: u64,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub scanned_size_bytes: u64,
    pub errors: u64,
    pub excluded: u64,
    /// Éléments que le parcours n'a pas pu lire.
    #[serde(skip)]
    pub unreadable: Vec<UnreadableItem>,
}

impl ScanStats {
    fn unreadable(&mut self, root: &Path, path: &Path, error: Option<&std::io::Error>) {
        let reason = match error.map(std::io::Error::kind) {
            Some(std::io::ErrorKind::PermissionDenied) => "denied",
            Some(std::io::ErrorKind::NotFound) => "missing",
            _ => "other",
        };
        self.errors += 1;
        self.unreadable.push(UnreadableItem { relative_path: normalized_relative(root, path), reason: reason.to_string() });
    }
}

/// Progression du scan envoyée au frontend
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub current_path: String,
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub total_size_bytes: u64,
    pub errors: u64,
}

/// Scanner SMB/UNC (squelette — implémentation à venir)
pub struct SmbScanner {
    pub options: ScanOptions,
}

impl SmbScanner {
    pub fn new(options: ScanOptions) -> Self {
        Self { options }
    }

    /// Vérifie existence, accès lecture et répertoire (UNC `\\serveur\partage` inclus).
    pub fn validate_source_path(path: &Path) -> ScanResult<()> {
        let metadata = std::fs::metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                ScanError::AccessDenied(format!("{}: {e}", path.display()))
            } else {
                ScanError::InvalidPath(format!("Path does not exist: {}: {e}", path.display()))
            }
        })?;
        if !metadata.is_dir() {
            return Err(ScanError::InvalidPath(format!(
                "Path is not a directory: {}",
                path.display()
            )));
        }
        // Lectures réelles sans dépendance Windows : read_dir prouve l'accès SMB/local.
        match std::fs::read_dir(path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Err(ScanError::AccessDenied(format!(
                    "{}: {e}",
                    path.display()
                )))
            }
            Err(e) => Err(ScanError::Io(e)),
        }
    }

    /// Wrapper collecteur autour de `scan_collect` (même logique que le streaming).
    // API Lot 1 : utilisé par les tests et les futurs appels collecteurs.
    #[allow(dead_code)]
    pub async fn scan(&self, source_path: &Path) -> ScanResult<Vec<ScannedItem>> {
        let (items, _stats) = self
            .scan_collect(source_path, Arc::new(AtomicBool::new(false)))
            .await?;
        Ok(items)
    }

    /// Parcours non-bloquant : `spawn_blocking(WalkDir)` + canaux mpsc (items + progression)
    /// + annulation `Arc<AtomicBool>`.
    ///
    /// Chaque `ScannedItem` (fichiers et dossiers) est envoyé sur `item_tx` dès sa découverte
    /// (backpressure via `blocking_send`) ; un `ScanProgress` final est aussi émis.
    /// Note : `skip_empty_dirs` n'est pas appliqué en mode streaming (filtrage a posteriori
    /// impossible une fois les items envoyés) ; il reste actif pour `scan()` / `scan_collect`.
    pub async fn scan_streaming(
        &self,
        source_path: &Path,
        item_tx: mpsc::Sender<ScannedItem>,
        progress_tx: mpsc::Sender<ScanProgress>,
        cancel: Arc<AtomicBool>,
    ) -> ScanResult<ScanStats> {
        let (_items, stats) = self
            .scan_collect_with_progress(source_path, Some(item_tx), Some(progress_tx), cancel)
            .await?;
        Ok(stats)
    }

    // API interne Lot 1 : cible de `scan()` (mode collecteur).
    #[allow(dead_code)]
    async fn scan_collect(
        &self,
        source_path: &Path,
        cancel: Arc<AtomicBool>,
    ) -> ScanResult<(Vec<ScannedItem>, ScanStats)> {
        self.scan_collect_with_progress(source_path, None, None, cancel)
            .await
    }

    async fn scan_collect_with_progress(
        &self,
        source_path: &Path,
        item_tx: Option<mpsc::Sender<ScannedItem>>,
        progress_tx: Option<mpsc::Sender<ScanProgress>>,
        cancel: Arc<AtomicBool>,
    ) -> ScanResult<(Vec<ScannedItem>, ScanStats)> {
        Self::validate_source_path(source_path)?;
        let root = source_path.to_path_buf();
        let options = self.options.clone();
        tokio::task::spawn_blocking(move || {
            scan_blocking(root, options, item_tx, progress_tx, cancel)
        })
        .await
        .map_err(|e| ScanError::Io(std::io::Error::other(e.to_string())))?
    }
}

const PROGRESS_EVERY_FILES: u64 = 100;
const PROGRESS_INTERVAL_MS: u128 = 100;

fn matches_exclude(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| glob_match(p, name))
}

/// Glob minimaliste `*`/`?` (noms de fichiers uniquement, insensible à la casse).
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (
        pattern.chars().collect(),
        text.chars().collect(),
    );
    fn inner(p: &[char], t: &[char]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            '*' => (0..=t.len()).any(|n| inner(&p[1..], &t[n..])),
            '?' => !t.is_empty() && inner(&p[1..], &t[1..]),
            c => {
                !t.is_empty()
                    && c.eq_ignore_ascii_case(&t[0])
                    && inner(&p[1..], &t[1..])
            }
        }
    }
    inner(&p, &t)
}

fn is_hidden_name(name: &str) -> bool {
    name.starts_with('.') && name != "." && name != ".."
}

/// Élément caché : nom en `.` ou attribut Windows.
pub fn is_hidden_entry(name: &str, metadata: Option<&std::fs::Metadata>) -> bool {
    is_hidden_name(name) || metadata.is_some_and(|m| windows_attrs(m).0)
}

#[cfg(windows)]
fn windows_attrs(m: &std::fs::Metadata) -> (bool, bool) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x02;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x01;
    let a = m.file_attributes();
    (a & FILE_ATTRIBUTE_HIDDEN != 0, a & FILE_ATTRIBUTE_READONLY != 0)
}

#[cfg(not(windows))]
fn windows_attrs(_m: &std::fs::Metadata) -> (bool, bool) {
    (false, false)
}

fn normalized_relative(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(rel) => rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => path.to_string_lossy().replace('\\', "/"),
    }
}

fn to_utc(t: std::io::Result<SystemTime>) -> Option<DateTime<Utc>> {
    t.ok().map(DateTime::from)
}

fn make_progress(current: &Path, stats: &ScanStats) -> ScanProgress {
    ScanProgress {
        current_path: current.to_string_lossy().replace('\\', "/"),
        files_scanned: stats.scanned_files,
        dirs_scanned: stats.scanned_dirs,
        total_size_bytes: stats.scanned_size_bytes,
        errors: stats.errors,
    }
}

#[allow(clippy::too_many_lines)]
fn scan_blocking(
    root: PathBuf,
    options: ScanOptions,
    item_tx: Option<mpsc::Sender<ScannedItem>>,
    progress_tx: Option<mpsc::Sender<ScanProgress>>,
    cancel: Arc<AtomicBool>,
) -> ScanResult<(Vec<ScannedItem>, ScanStats)> {
    let mut walker = WalkDir::new(&root)
        .follow_links(options.follow_symlinks)
        .min_depth(1)
        .into_iter();
    if let Some(d) = options.max_depth {
        walker = WalkDir::new(&root)
            .follow_links(options.follow_symlinks)
            .min_depth(1)
            .max_depth(d)
            .into_iter();
    }
    let mut items: Vec<ScannedItem> = Vec::new();
    let mut stats = ScanStats::default();
    let mut last_emit = Instant::now();
    // `while let` et non `for` : `skip_current_dir` évite de descendre dans un
    // dossier exclu ou caché (`.git`…), dont le contenu serait sinon analysé.
    while let Some(entry) = walker.next() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                let path = e.path().unwrap_or(&root).to_path_buf();
                stats.unreadable(&root, &path, e.io_error());
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                stats.unreadable(&root, path, e.io_error());
                continue;
            }
        };
        let is_dir = metadata.is_dir();
        if is_dir {
            stats.total_dirs += 1;
        } else {
            stats.total_files += 1;
        }
        if matches_exclude(&name, &options.exclude_patterns) {
            stats.excluded += 1;
            if is_dir {
                walker.skip_current_dir();
            }
            continue;
        }
        #[cfg_attr(not(windows), allow(unused_variables))]
        let (win_hidden, win_readonly) = windows_attrs(&metadata);
        let is_hidden = win_hidden || is_hidden_name(&name);
        if is_hidden && !options.include_hidden {
            stats.excluded += 1;
            if is_dir {
                walker.skip_current_dir();
            }
            continue;
        }
        #[cfg(windows)]
        let is_readonly = win_readonly;
        #[cfg(not(windows))]
        let is_readonly = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o200 == 0
        };
        let size = if is_dir { 0 } else { metadata.len() };
        if is_dir {
            stats.scanned_dirs += 1;
        } else {
            stats.scanned_files += 1;
            stats.scanned_size_bytes += size;
            stats.total_size_bytes += size;
        }
        let item = ScannedItem {
            extension: path
                .extension()
                .map(|e| e.to_string_lossy().into_owned()),
            path: path.to_path_buf(),
            relative_path: normalized_relative(&root, path),
            name,
            is_dir,
            size_bytes: size,
            created_at: to_utc(metadata.created()),
            modified_at: to_utc(metadata.modified()),
            accessed_at: to_utc(metadata.accessed()),
            is_hidden,
            is_readonly,
        };
        // Streaming : envoi immédiat (backpressure) — le consommateur (lib.rs) persiste/audite au fil de l'eau.
        // Rien n'est alors conservé en mémoire ici.
        if let Some(tx) = &item_tx {
            let _ = tx.blocking_send(item);
        } else {
            items.push(item);
        }
        let scanned = stats.scanned_files + stats.scanned_dirs;
        if let Some(tx) = &progress_tx
            && (scanned % PROGRESS_EVERY_FILES == 0
                || last_emit.elapsed().as_millis() >= PROGRESS_INTERVAL_MS)
        {
            let _ = tx.try_send(make_progress(path, &stats));
            last_emit = Instant::now();
        }
    }
    // En mode streaming, `skip_empty_dirs` est ignoré (items déjà envoyés).
    if options.skip_empty_dirs && item_tx.is_none() {
        let mut parents = std::collections::HashSet::new();
        for item in &items {
            let mut cur = item.relative_path.as_str();
            while let Some(pos) = cur.rfind('/') {
                cur = &cur[..pos];
                parents.insert(cur.to_string());
            }
        }
        let before = items.len();
        items.retain(|i| !i.is_dir || parents.contains(&i.relative_path));
        stats.scanned_dirs -= (before - items.len()) as u64;
    }
    if let Some(tx) = &progress_tx {
        let _ = tx.try_send(make_progress(&root, &stats));
    }
    Ok((items, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::future::Future;

    fn block_on<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }

    #[test]
    fn scan_nominal_excludes_tmp() {
        block_on(async {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("keep.txt"), b"hello").unwrap();
        fs::write(dir.path().join("skip.tmp"), b"x").unwrap();
        fs::write(dir.path().join("~$lock.docx"), b"x").unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub").join("a.txt"), b"ab").unwrap();
        let scanner = SmbScanner::new(ScanOptions::default());
        let items = scanner.scan(dir.path()).await.unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"keep.txt"));
        assert!(names.contains(&"a.txt"));
        assert!(!names.contains(&"skip.tmp"));
        assert!(!names.contains(&"~$lock.docx"));
        let keep = items.iter().find(|i| i.name == "keep.txt").unwrap();
        assert_eq!(keep.size_bytes, 5);
        assert_eq!(keep.relative_path, "keep.txt");
        let a = items.iter().find(|i| i.name == "a.txt").unwrap();
        assert_eq!(a.relative_path, "sub/a.txt");
        assert_eq!(a.extension.as_deref(), Some("txt"));
        });
    }

    #[test]
    fn scan_interrupted_via_atomic_bool() {
        block_on(async {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..20 {
            fs::write(dir.path().join(format!("f{i}.txt")), b"x").unwrap();
        }
        let scanner = SmbScanner::new(ScanOptions::default());
        let cancel = Arc::new(AtomicBool::new(true));
        let (item_tx, _item_rx) = mpsc::channel::<ScannedItem>(16);
        let (tx, _rx) = mpsc::channel::<ScanProgress>(16);
        let stats = scanner
            .scan_streaming(dir.path(), item_tx, tx, cancel)
            .await
            .unwrap();
        assert_eq!(stats.scanned_files, 0);
        });
    }

    #[test]
    fn scan_streaming_envoie_les_items() {
        block_on(async {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("a.txt"), b"hello").unwrap();
            fs::write(dir.path().join("b.tmp"), b"x").unwrap();
            fs::create_dir(dir.path().join("sub")).unwrap();
            fs::write(dir.path().join("sub").join("c.txt"), b"ab").unwrap();
            let scanner = SmbScanner::new(ScanOptions::default());
            let (item_tx, mut item_rx) = mpsc::channel::<ScannedItem>(16);
            let (prog_tx, _prog_rx) = mpsc::channel::<ScanProgress>(16);
            let cancel = Arc::new(AtomicBool::new(false));
            let scan_task = tokio::spawn(async move {
                scanner
                    .scan_streaming(dir.path(), item_tx, prog_tx, cancel)
                    .await
                    .unwrap()
            });
            let mut names: Vec<String> = Vec::new();
            while let Some(item) = item_rx.recv().await {
                names.push(item.name);
            }
            let stats = scan_task.await.unwrap();
            assert!(names.contains(&"a.txt".to_string()));
            assert!(names.contains(&"c.txt".to_string()));
            assert!(!names.contains(&"b.tmp".to_string()));
            assert_eq!(stats.scanned_files, 2);
            assert_eq!(stats.total_size_bytes, 7);
        });
    }

    #[test]
    fn dossiers_caches_et_exclus_non_parcourus() {
        let dir = tempfile::tempdir().unwrap();
        for d in [".git/objects", "x.tmp/y", "A/B"] {
            fs::create_dir_all(dir.path().join(d)).unwrap();
            fs::write(dir.path().join(d).join("f.txt"), b"1").unwrap();
        }
        let items = block_on(SmbScanner::new(ScanOptions::default()).scan(dir.path())).unwrap();
        let mut paths: Vec<_> = items.iter().map(|i| i.relative_path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["A", "A/B", "A/B/f.txt"]);
    }
}
