//! Étape A — diagnostic organisationnel 100 % local (aucun LLM, aucun cloud).
//! Opère sur les lignes `scanned_files` ; SHA-256 uniquement sur les
//! candidats doublons <= 100 Mo existant encore sur disque.
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const DEFAULT_OBSOLETE_DAYS: i64 = 1825;
pub const ROT_THRESHOLD_PCT: f64 = 5.0;
pub const HASH_MAX_BYTES: i64 = 100 * 1024 * 1024;
type BranchAgg = (i64, i64, Option<DateTime<Utc>>, i64, i64);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrgPriority { High, Medium, Low }

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrgRecommendationKind {
    RotPurge, FlattenDeepTree, DlpPartition, CatchallCleanup, Deduplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRecommendation {
    pub kind: OrgRecommendationKind,
    pub priority: OrgPriority,
    pub title: String,
    pub finding: String,
    pub action: String,
    pub impact_bytes: i64,
    pub impact_files: i64,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotBreakdown {
    pub trivial_files: i64,
    pub trivial_bytes: i64,
    pub obsolete_files: i64,
    pub obsolete_bytes: i64,
    pub duplicate_groups: i64,
    pub duplicate_files: i64,
    pub duplicate_wasted_bytes: i64,
    pub confirmed_duplicate_groups: i64,
    pub confirmed_duplicate_wasted_bytes: i64,
    pub reclaimable_bytes: i64,
    pub reclaimable_files: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DepthHistogram {
    pub level_0_2_files: i64,
    pub level_0_2_bytes: i64,
    pub level_3_4_files: i64,
    pub level_3_4_bytes: i64,
    pub level_5_plus_files: i64,
    pub level_5_plus_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopBranch {
    pub path: String,
    pub file_count: i64,
    pub total_bytes: i64,
    pub last_modified_at: Option<DateTime<Utc>>,
    pub restricted_files: i64,
    pub confidential_files: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatchallFolder {
    pub path: String,
    pub file_count: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub file_name: String,
    pub size_bytes: i64,
    pub count: i64,
    pub wasted_bytes: i64,
    pub confirmed: bool,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgDiagnosticReport {
    pub session_id: i64,
    pub source_path: String,
    pub generated_at: DateTime<Utc>,
    pub obsolete_threshold_days: i64,
    pub total_files: i64,
    pub total_size_bytes: i64,
    pub useful_size_bytes: i64,
    pub rot: RotBreakdown,
    pub rot_percent: f64,
    pub max_depth: i64,
    pub average_depth: f64,
    pub depth_histogram: DepthHistogram,
    pub deep_files: i64,
    pub deep_branches: Vec<String>,
    pub top_branches: Vec<TopBranch>,
    pub catchall_folders: Vec<CatchallFolder>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub restricted_files: i64,
    pub confidential_files: i64,
    /// Répartition complète de la sensibilité (graphique RGPD v1.2.0) :
    /// `public_files + internal_files + confidential_files + restricted_files
    /// == total_files`.
    pub public_files: i64,
    pub internal_files: i64,
    pub sensitive_bytes: i64,
    pub recommendations: Vec<OrgRecommendation>,
}
/// Étape courante de l'analyse organisationnelle (v1.2.0) : codes stables
/// traduits côté frontend (i18n) pour l'indicateur d'activité temps réel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgAnalysisStep {
    /// « Calcul des métriques ROT… » (parcours principal des fichiers).
    Metrics,
    /// « Vérification SHA-256 des doublons… » (hash des candidats <= 100 Mo).
    Duplicates,
    /// « Analyse de profondeur… » (histogramme / branches trop profondes).
    Depth,
    /// « Génération des préconisations… »
    Recommendations,
    /// Analyse terminée.
    Done,
}

impl OrgAnalysisStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            OrgAnalysisStep::Metrics => "metrics",
            OrgAnalysisStep::Duplicates => "duplicates",
            OrgAnalysisStep::Depth => "depth",
            OrgAnalysisStep::Recommendations => "recommendations",
            OrgAnalysisStep::Done => "done",
        }
    }
}

/// Événement de progression émis pendant l'analyse (converti en événement
/// Tauri `org-analysis-progress` par `lib.rs`).
#[derive(Debug, Clone)]
pub struct OrgAnalysisProgress {
    pub session_id: i64,
    pub step: OrgAnalysisStep,
    /// Pourcentage global estimé (0-100).
    pub percent: f64,
    /// Fichiers traités dans l'étape courante (ou global selon l'étape).
    pub files_processed: i64,
    pub total_files: i64,
    pub finished: bool,
}

/// Callback de progression : peut être `None` (tests / appelants sans UI).
pub type OrgProgressCallback<'a> = Option<&'a (dyn Fn(OrgAnalysisProgress) + Send + Sync)>;

fn emit_progress(
    callback: OrgProgressCallback<'_>,
    session_id: i64,
    step: OrgAnalysisStep,
    percent: f64,
    files_processed: i64,
    total_files: i64,
) {
    if let Some(cb) = callback {
        cb(OrgAnalysisProgress {
            session_id,
            step,
            percent: percent.clamp(0.0, 100.0),
            files_processed,
            total_files,
            finished: matches!(step, OrgAnalysisStep::Done),
        });
    }
}

fn fmt_bytes(b: i64) -> String {
    let units = ["o", "Kio", "Mio", "Gio", "Tio"];
    let mut v = b as f64; let mut i = 0;
    while v >= 1024.0 && i < 4 { v /= 1024.0; i += 1; }
    if i == 0 { format!("{b} o") } else { format!("{v:.2} {}", units[i]) }
}
pub(crate) fn is_trivial_name(name: &str) -> bool {
    let lc = name.to_lowercase();
    lc.starts_with("~$") || lc.ends_with(".tmp") || lc.ends_with(".bak")
        || lc == "thumbs.db" || lc == ".ds_store" || lc == "desktop.ini"
}
fn split_segments(rel: &str) -> Vec<&str> {
    rel.split('/').filter(|s| !s.is_empty()).collect()
}
fn depth_of(rel: &str) -> i64 {
    let segs = split_segments(rel);
    if segs.is_empty() { 0 } else { (segs.len() - 1) as i64 }
}
fn is_catchall_segment(seg: &str) -> bool {
    let lc = seg.to_lowercase();
    const WORDS: &[&str] = &["divers", "vrac", "a trier", "\u{00e0} trier", "nouveau dossier", "temp", "sauvegarde", "backup", "archives", "old"];
    WORDS.iter().any(|w| lc == *w) || lc.starts_with("copie de")
}
// SHA-256 pur Rust (pas de dépendance sha2 dans le projet).
#[allow(dead_code)] // Vecteur de test connu ; le streaming disque utilise `Sha256State`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4*i],chunk[4*i+1],chunk[4*i+2],chunk[4*i+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) = (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0]=h[0].wrapping_add(a); h[1]=h[1].wrapping_add(b); h[2]=h[2].wrapping_add(c); h[3]=h[3].wrapping_add(d);
        h[4]=h[4].wrapping_add(e); h[5]=h[5].wrapping_add(f); h[6]=h[6].wrapping_add(g); h[7]=h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}
pub(crate) fn hash_file(path: &Path) -> Option<String> {
    // V1.2.3 — lecture en flux par blocs de 64 Ko au lieu de charger tout le
    // fichier en mémoire. SHA-256 est incrémental : on absorbe chaque bloc
    // sans copier l'intégralité du fichier (les fichiers jusqu'à 100 Mo
    // étaient auparavant intégralement matérialisés en RAM pour chaque hash).
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut state = Sha256State::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        state.update(&buf[..n]);
    }
    Some(state.finish_hex())
}

/// État SHA-256 incrémental (v1.2.3) : même algorithme que `sha256_hex`,
/// mais alimenté par blocs successifs sans matérialiser tout le fichier.
struct Sha256State {
    h: [u32; 8],
    buffer: Vec<u8>,
    total_len: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buffer: Vec::with_capacity(128),
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if !self.buffer.is_empty() {
            let need = 64 - self.buffer.len();
            let take = need.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == 64 {
                let block = std::mem::take(&mut self.buffer);
                self.compress(&block);
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        self.buffer.extend_from_slice(data);
    }

    fn finish_hex(mut self) -> String {
        let bitlen = self.total_len.wrapping_mul(8);
        // Padding SHA-256 : 0x80, zéros jusqu'à 56 mod 64, puis longueur (BE).
        // `update` absorbe les blocs complets ; il reste < 64 octets en tampon.
        self.buffer.push(0x80);
        while self.buffer.len() % 64 != 56 {
            self.buffer.push(0);
        }
        self.buffer.extend_from_slice(&bitlen.to_be_bytes());
        debug_assert_eq!(self.buffer.len() % 64, 0);
        // Indexé (et non `chunks()` sur `self.buffer`) : `compress` mute
        // `self.h` pendant l'itération des blocs de padding.
        let mut offset = 0;
        while offset < self.buffer.len() {
            let end = (offset + 64).min(self.buffer.len());
            let block: Vec<u8> = self.buffer[offset..end].to_vec();
            self.compress(&block);
            offset += 64;
        }
        self.h.iter().map(|x| format!("{x:08x}")).collect()
    }

    fn compress(&mut self, chunk: &[u8]) {
        const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }
}

struct FileRow { relative_path: String, name: String, size_bytes: i64, modified_at: DateTime<Utc>, sensitivity_level: String }

fn parse_dt(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(s) { return Some(d.with_timezone(&Utc)); }
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok().map(|d| d.and_utc())
}

fn load_rows(conn: &Connection, sid: i64) -> Result<Vec<FileRow>, String> {
    let mut stmt = conn.prepare(
        "SELECT relative_path, name, size_bytes, modified_at, sensitivity_level \
         FROM scanned_files WHERE session_id=?1 AND attributes<>16").map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![sid], |r| Ok(FileRow {
        relative_path: r.get(0)?, name: r.get(1)?, size_bytes: r.get(2)?,
        modified_at: parse_dt(&r.get::<_, String>(3)?).unwrap_or_else(Utc::now),
        sensitivity_level: r.get::<_, String>(4).unwrap_or_else(|_| "internal".into()),
    })).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows { out.push(r.map_err(|e| e.to_string())?); }
    Ok(out)
}

fn session_source(conn: &Connection, sid: i64) -> Result<String, String> {
    conn.query_row("SELECT source_path FROM sessions WHERE id=?1", params![sid], |r| r.get::<_, String>(0))
        .map_err(|_| format!("Session introuvable : {sid}"))
}

/// V1.2.3 — vue chargée pour le diagnostic organisationnel : `source_path`
/// + lignes de fichiers, lues sous verrou DB bref par l'appelant.
///
/// Le calcul (métriques ROT + lectures disque SHA-256) s'exécute ensuite
/// **hors verrou DB** via `analyze_org_input`, de sorte que l'UI (et
/// notamment l'édition de la matrice des pôles) ne soit jamais bloquée
/// pendant l'analyse — même correctif de gel que pour la projection cible.
pub struct OrgAnalysisInput {
    pub source_path: String,
    rows: Vec<FileRow>,
}

/// Lecture des données du diagnostic (session + lignes) : à exécuter sous
/// le verrou DB par l'appelant, brièvement.
pub fn load_org_input(conn: &Connection, sid: i64) -> Result<OrgAnalysisInput, String> {
    let source_path = session_source(conn, sid)?;
    let rows = load_rows(conn, sid)?;
    Ok(OrgAnalysisInput { source_path, rows })
}

/// Calcul du diagnostic à partir des données déjà chargées : aucun accès DB
/// (seules les lectures disque SHA-256 des candidats doublons subsistent).
pub fn analyze_org_input(
    input: &OrgAnalysisInput,
    sid: i64,
    progress: &std::sync::mpsc::SyncSender<OrgAnalysisProgress>,
) -> Result<OrgDiagnosticReport, String> {
    analyze_rows(sid, &input.source_path, &input.rows, DEFAULT_OBSOLETE_DAYS, Utc::now(), Some(&move |p| { let _ = progress.send(p); }))
}

/// Compatibilité : charge (sous le verrou tenu par l'appelant) puis calcule.
/// `lib.rs` préfère `load_org_input` + `analyze_org_input` pour ne tenir le
/// verrou DB que pendant la lecture initiale.
#[allow(dead_code)] // Wrapper de compatibilité (tests) : `lib.rs` utilise load/analyze séparés.
pub fn analyze_session_organization(conn: &Connection, session_id: &str, progress: &std::sync::mpsc::SyncSender<OrgAnalysisProgress>) -> Result<OrgDiagnosticReport, String> {
    let sid: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let input = load_org_input(conn, sid)?;
    analyze_org_input(&input, sid, progress)
}

fn analyze_rows(sid: i64, source_path: &str, rows: &[FileRow], threshold_days: i64, now: DateTime<Utc>, progress: OrgProgressCallback<'_>) -> Result<OrgDiagnosticReport, String> {
    let cutoff = now - chrono::Duration::days(threshold_days);
    let root = PathBuf::from(source_path);
    let mut total_bytes: i64 = 0;
    let mut rot = RotBreakdown::default();
    let mut hist = DepthHistogram::default();
    let (mut max_depth, mut depth_sum, mut deep_files) = (0i64, 0i64, 0i64);
    let (mut restricted, mut confidential, mut sensitive_bytes) = (0i64, 0i64, 0i64);
    let (mut public_count, mut internal_count) = (0i64, 0i64);
    let mut is_trivial: HashSet<String> = HashSet::new();
    let mut is_obsolete: HashSet<String> = HashSet::new();
    let mut branch_map: HashMap<String, BranchAgg> = HashMap::new();
    let mut catch_map: HashMap<String, (i64, i64)> = HashMap::new();
    let mut deep_map: HashMap<String, i64> = HashMap::new();
    let mut dup_map: HashMap<(String, i64), Vec<String>> = HashMap::new();

    let total_rows = rows.len() as i64;
    emit_progress(progress, sid, OrgAnalysisStep::Metrics, 0.0, 0, total_rows);
    let mut processed: i64 = 0;
    for f in rows {
        total_bytes += f.size_bytes;
        let trivial = f.size_bytes == 0 || is_trivial_name(&f.name);
        if trivial { is_trivial.insert(f.relative_path.clone()); rot.trivial_files += 1; rot.trivial_bytes += f.size_bytes; }
        if f.modified_at < cutoff && !trivial {
            is_obsolete.insert(f.relative_path.clone()); rot.obsolete_files += 1; rot.obsolete_bytes += f.size_bytes;
        }
        let d = depth_of(&f.relative_path);
        max_depth = max_depth.max(d); depth_sum += d;
        match d { 0..=2 => { hist.level_0_2_files += 1; hist.level_0_2_bytes += f.size_bytes; }
            3..=4 => { hist.level_3_4_files += 1; hist.level_3_4_bytes += f.size_bytes; }
            _ => { hist.level_5_plus_files += 1; hist.level_5_plus_bytes += f.size_bytes; deep_files += 1; } }
        if d >= 5 {
            let segs = split_segments(&f.relative_path);
            if segs.len() >= 2 { *deep_map.entry(segs[..2].join("/")).or_insert(0) += 1; }
        }
        match f.sensitivity_level.as_str() {
            "restricted" => { restricted += 1; sensitive_bytes += f.size_bytes; }
            "confidential" => { confidential += 1; sensitive_bytes += f.size_bytes; }
            "public" => { public_count += 1; }
            _ => { internal_count += 1; }
        }
        let segs = split_segments(&f.relative_path);
        if !segs.is_empty() {
            let key = if segs.len() >= 3 { segs[..2].join("/") } else { segs[0].to_string() };
            let e = branch_map.entry(key).or_insert((0, 0, None, 0, 0));
            e.0 += 1; e.1 += f.size_bytes;
            e.2 = Some(e.2.map_or(f.modified_at, |x| x.max(f.modified_at)));
            if f.sensitivity_level == "restricted" { e.3 += 1; }
            if f.sensitivity_level == "confidential" { e.4 += 1; }
        }
        for (i, seg) in segs.iter().enumerate() {
            if i + 1 < segs.len() && is_catchall_segment(seg) {
                let p = segs[..=i].join("/");
                let e = catch_map.entry(p).or_insert((0, 0));
                e.0 += 1; e.1 += f.size_bytes;
                break;
            }
        }
        if f.size_bytes > 0 && !trivial {
            dup_map.entry((f.name.to_lowercase(), f.size_bytes)).or_default().push(f.relative_path.clone());
        }
        processed += 1;
        if processed % 500 == 0 {
            let pct = if total_rows > 0 { processed as f64 * 40.0 / total_rows as f64 } else { 40.0 };
            emit_progress(progress, sid, OrgAnalysisStep::Metrics, pct, processed, total_rows);
        }
    }
    emit_progress(progress, sid, OrgAnalysisStep::Metrics, 40.0, processed, total_rows);
    analyze_rows_tail(sid, source_path, now, threshold_days, total_bytes, &mut rot, is_trivial, is_obsolete, hist, max_depth, depth_sum, deep_files, deep_map, restricted, confidential, public_count, internal_count, sensitive_bytes, branch_map, catch_map, dup_map, &root, progress)
}

#[allow(clippy::too_many_arguments)]
fn analyze_rows_tail(sid: i64, source_path: &str, now: DateTime<Utc>, threshold_days: i64, total_bytes: i64, rot: &mut RotBreakdown, is_trivial: HashSet<String>, is_obsolete: HashSet<String>, hist: DepthHistogram, max_depth: i64, depth_sum: i64, deep_files: i64, deep_map: HashMap<String, i64>, restricted: i64, confidential: i64, public_files: i64, internal_files: i64, sensitive_bytes: i64, branch_map: HashMap<String, BranchAgg>, catch_map: HashMap<String, (i64, i64)>, dup_map: HashMap<(String, i64), Vec<String>>, root: &Path, progress: OrgProgressCallback<'_>) -> Result<OrgDiagnosticReport, String> {
    let total_files_all = (hist.level_0_2_files + hist.level_3_4_files + hist.level_5_plus_files).max(0);
    emit_progress(progress, sid, OrgAnalysisStep::Duplicates, 45.0, 0, total_files_all);
    let mut groups = Vec::new();
    for ((name, size), mut paths) in dup_map {
        if paths.len() < 2 { continue; }
        // Copie conservée : la première qui ne part pas déjà en archive.
        paths.sort_by(|a, b| is_obsolete.contains(a).cmp(&is_obsolete.contains(b)).then(a.cmp(b)));
        // Même nom et même taille ne font qu'un soupçon : seul un contenu
        // identique (SHA-256) fait un doublon, compté comme volume récupérable.
        let mut by_hash: Vec<(String, Vec<String>)> = Vec::new();
        let mut unverified: Vec<String> = Vec::new();
        for p in paths {
            let hash = if size <= HASH_MAX_BYTES { hash_file(&root.join(p.replace('/', std::path::MAIN_SEPARATOR_STR))) } else { None };
            match hash {
                Some(h) => match by_hash.iter_mut().find(|(known, _)| *known == h) {
                    Some((_, same)) => same.push(p),
                    None => by_hash.push((h, vec![p])),
                },
                None => unverified.push(p),
            }
        }
        for (confirmed, paths) in by_hash.into_iter().map(|(_, p)| (true, p)).chain([(false, unverified)]) {
            if paths.len() < 2 { continue; }
            let count = paths.len() as i64;
            let wasted_bytes = (count - 1) * size;
            if confirmed {
                rot.duplicate_groups += 1;
                rot.duplicate_files += count;
                rot.duplicate_wasted_bytes += wasted_bytes;
            }
            groups.push(DuplicateGroup { file_name: name.clone(), size_bytes: size, count, wasted_bytes, confirmed, paths });
        }
    }
    rot.confirmed_duplicate_groups = rot.duplicate_groups;
    rot.confirmed_duplicate_wasted_bytes = rot.duplicate_wasted_bytes;
    emit_progress(progress, sid, OrgAnalysisStep::Duplicates, 70.0, total_files_all, total_files_all);
    groups.sort_by_key(|a| std::cmp::Reverse(a.wasted_bytes));
    let mut dup_extra = 0i64; let mut dup_extra_files = 0i64;
    for g in groups.iter().filter(|g| g.confirmed) { for (i, p) in g.paths.iter().enumerate() {
        if i > 0 && !is_trivial.contains(p) && !is_obsolete.contains(p) { dup_extra += g.size_bytes; dup_extra_files += 1; } } }
    rot.reclaimable_bytes = rot.trivial_bytes + rot.obsolete_bytes + dup_extra;
    rot.reclaimable_files = rot.trivial_files + rot.obsolete_files + dup_extra_files;
    let useful = (total_bytes - rot.reclaimable_bytes).max(0);
    let rot_pct = if total_bytes > 0 { rot.reclaimable_bytes as f64 * 100.0 / total_bytes as f64 } else { 0.0 };
    let mut top: Vec<TopBranch> = branch_map.into_iter().map(|(path, (c, b, last, r, cf))| TopBranch { path, file_count: c, total_bytes: b, last_modified_at: last, restricted_files: r, confidential_files: cf }).collect();
    top.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.path.cmp(&b.path)));
    top.truncate(10);
    let mut catchall: Vec<CatchallFolder> = catch_map.into_iter().map(|(path, (c, b))| CatchallFolder { path, file_count: c, total_bytes: b }).collect();
    catchall.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.path.cmp(&b.path)));
    let mut deep_branches: Vec<String> = deep_map.into_iter().map(|(p, c)| format!("{p} ({c} fichiers profonds)")).collect();
    deep_branches.sort();
    let n_files = hist.level_0_2_files + hist.level_3_4_files + hist.level_5_plus_files;
    let avg_depth = if n_files > 0 { depth_sum as f64 / n_files as f64 } else { 0.0 };
    emit_progress(progress, sid, OrgAnalysisStep::Depth, 85.0, total_files_all, total_files_all);
    emit_progress(progress, sid, OrgAnalysisStep::Recommendations, 95.0, total_files_all, total_files_all);
    let recommendations = build_recommendations(rot, rot_pct, deep_files, &deep_branches, restricted, confidential, sensitive_bytes, &catchall, &groups, threshold_days);
    emit_progress(progress, sid, OrgAnalysisStep::Done, 100.0, total_files_all, total_files_all);
    Ok(OrgDiagnosticReport {
        session_id: sid, source_path: source_path.to_string(), generated_at: now,
        obsolete_threshold_days: threshold_days, total_files: n_files,
        total_size_bytes: total_bytes, useful_size_bytes: useful, rot: rot.clone(), rot_percent: rot_pct,
        max_depth, average_depth: avg_depth, depth_histogram: hist, deep_files, deep_branches,
        top_branches: top, catchall_folders: catchall, duplicate_groups: groups,
        restricted_files: restricted, confidential_files: confidential,
        public_files, internal_files, sensitive_bytes, recommendations,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_recommendations(rot: &RotBreakdown, rot_pct: f64, deep_files: i64, deep_branches: &[String], restricted: i64, confidential: i64, sensitive_bytes: i64, catchall: &[CatchallFolder], groups: &[DuplicateGroup], threshold_days: i64) -> Vec<OrgRecommendation> {
    let mut recs = Vec::new();
    if rot_pct > ROT_THRESHOLD_PCT && rot.reclaimable_bytes > 0 {
        recs.push(OrgRecommendation {
            kind: OrgRecommendationKind::RotPurge,
            priority: if rot_pct >= 20.0 { OrgPriority::High } else { OrgPriority::Medium },
            title: "Purge / archivage froid ROT avant migration".into(),
            finding: format!("Volume ROT récupérable : {} ({:.1} % du total) — {} obsolètes (> {} j), {} triviaux, doublons {}", fmt_bytes(rot.reclaimable_bytes), rot_pct, rot.obsolete_files, threshold_days, rot.trivial_files, fmt_bytes(rot.duplicate_wasted_bytes)),
            action: "Archiver à froid ou supprimer les fichiers ROT (revue métier) avant migration SharePoint : seuls les fichiers utiles seront transférés.".into(),
            impact_bytes: rot.reclaimable_bytes, impact_files: rot.reclaimable_files,
            details: vec![format!("Obsolètes : {} / {}", rot.obsolete_files, fmt_bytes(rot.obsolete_bytes)), format!("Triviaux : {} / {}", rot.trivial_files, fmt_bytes(rot.trivial_bytes)), format!("Doublons : {} groupes / {}", rot.duplicate_groups, fmt_bytes(rot.duplicate_wasted_bytes))],
        });
    }
    if deep_files > 0 {
        recs.push(OrgRecommendation {
            kind: OrgRecommendationKind::FlattenDeepTree, priority: OrgPriority::High,
            title: "Aplatir les arborescences profondes (depth ≥ 5)".into(),
            finding: format!("{deep_files} fichiers au-delà de 5 niveaux — trop imbriqués pour SharePoint Online."),
            action: "Remplacer les sous-dossiers profonds par des colonnes de métadonnées SharePoint ; ne conserver que 2-3 niveaux.".into(),
            impact_bytes: 0, impact_files: deep_files, details: deep_branches.iter().take(5).cloned().collect(),
        });
    }
    if restricted > 0 || confidential > 0 {
        recs.push(OrgRecommendation {
            kind: OrgRecommendationKind::DlpPartition, priority: OrgPriority::High,
            title: "Cloisonner les données sensibles (RGPD / DLP)".into(),
            finding: format!("{restricted} restreints / {confidential} confidentiels ({})", fmt_bytes(sensitive_bytes)),
            action: "Créer des sites dédiés isolés (SITE-RH / SITE-COMPTA), partage externe désactivé.".into(),
            impact_bytes: sensitive_bytes, impact_files: restricted + confidential,
            details: vec!["SITE-RH".into(), "SITE-COMPTA".into()],
        });
    }
    if !catchall.is_empty() {
        let details: Vec<String> = catchall.iter().map(|c| format!("{} ({} fichiers, {})", c.path, c.file_count, fmt_bytes(c.total_bytes))).collect();
        recs.push(OrgRecommendation {
            kind: OrgRecommendationKind::CatchallCleanup, priority: OrgPriority::Medium,
            title: "Assainir les dossiers fourre-tout".into(),
            finding: format!("{} dossier(s) fourre-tout détectés.", catchall.len()),
            action: "Reclasser le contenu par métier avant transfert ; interdire les dossiers génériques dans la cible.".into(),
            impact_bytes: catchall.iter().map(|c| c.total_bytes).sum(), impact_files: catchall.iter().map(|c| c.file_count).sum(), details,
        });
    }
    let confirmed: Vec<&DuplicateGroup> = groups.iter().filter(|g| g.confirmed).collect();
    if !confirmed.is_empty() {
        let details: Vec<String> = confirmed.iter().take(5).map(|g| format!("{} ×{} ({} chacun, {} gaspillés)", g.file_name, g.count, fmt_bytes(g.size_bytes), fmt_bytes(g.wasted_bytes))).collect();
        recs.push(OrgRecommendation {
            kind: OrgRecommendationKind::Deduplicate, priority: OrgPriority::Medium,
            title: "Dédoublonner les copies exactes (SHA-256)".into(),
            finding: format!("{} groupes confirmés : {} gaspillés.", confirmed.len(), fmt_bytes(rot.confirmed_duplicate_wasted_bytes)),
            action: "Ne migrer qu'une copie par groupe confirmé.".into(),
            impact_bytes: rot.confirmed_duplicate_wasted_bytes, impact_files: confirmed.iter().map(|g| g.count - 1).sum::<i64>(), details,
        });
    }
    recs
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(p: &str, size: i64, days_ago: i64, sens: &str) -> FileRow {
        let now = Utc::now();
        let name = p.rsplit('/').next().unwrap_or(p).to_string();
        FileRow { relative_path: p.into(), name, size_bytes: size, modified_at: now - chrono::Duration::days(days_ago), sensitivity_level: sens.into() }
    }
    fn run(rows: &[FileRow]) -> OrgDiagnosticReport { analyze_rows(1, r"C:\nonexistent_src", rows, DEFAULT_OBSOLETE_DAYS, Utc::now(), None).unwrap() }
    #[test] fn doublons_sans_double_comptage() {
        let dir = tempfile::tempdir().unwrap();
        for d in ["a", "b", "c", "d"] { std::fs::create_dir(dir.path().join(d)).unwrap(); std::fs::write(dir.path().join(d).join("doc.pdf"), [if d == "d" { 2u8 } else { 1u8 }; 100]).unwrap(); }
        // « d » a même nom et même taille, mais un autre contenu.
        let rows = vec![row("a/doc.pdf", 100, 2000, "internal"), row("b/doc.pdf", 100, 0, "internal"), row("c/doc.pdf", 100, 0, "internal"), row("d/doc.pdf", 100, 0, "internal"), row("vide.txt", 0, 0, "internal")];
        let r = analyze_rows(1, dir.path().to_str().unwrap(), &rows, DEFAULT_OBSOLETE_DAYS, Utc::now(), None).unwrap();
        assert_eq!(r.rot.duplicate_groups, 1);
        assert_eq!(r.rot.duplicate_wasted_bytes, 200);
        assert_eq!(r.rot.obsolete_files, 1);
        assert_eq!(r.rot.trivial_files, 1);
        assert_eq!(r.rot.reclaimable_bytes, 200);
        assert_eq!(r.useful_size_bytes, 200);
    }
    #[test] fn doublons_non_verifies_non_recuperables() {
        // Fichiers illisibles, ou trop gros pour être comparés.
        for size in [100, HASH_MAX_BYTES + 1] {
            let r = run(&[row("a/x.bin", size, 0, "internal"), row("b/x.bin", size, 0, "internal")]);
            assert_eq!(r.rot.reclaimable_bytes, 0);
            assert_eq!(r.duplicate_groups.len(), 1);
            assert!(!r.duplicate_groups[0].confirmed);
        }
    }
    #[test] fn obsolete_plus_5_ans() {
        let rows = vec![row("vieux.bin", 50, 2000, "internal"), row("recent.bin", 50, 10, "internal")];
        let r = run(&rows);
        assert_eq!(r.rot.obsolete_files, 1);
        assert_eq!(r.rot.obsolete_bytes, 50);
    }
    #[test] fn profondeur_et_branche_profonde() {
        let rows = vec![row("a/b/c/d/e/f/g.txt", 10, 0, "internal"), row("racine.txt", 10, 0, "internal")];
        let r = run(&rows);
        assert!(r.max_depth >= 5);
        assert_eq!(r.deep_files, 1);
        assert_eq!(r.depth_histogram.level_5_plus_files, 1);
        assert!(r.deep_branches.iter().any(|b| b.contains("a/b")));
    }
    #[test] fn dossiers_fourre_tout() {
        let rows = vec![row("Divers/x.txt", 10, 0, "internal"), row("Nouveau dossier/y.txt", 10, 0, "internal"), row("RH/z.txt", 10, 0, "internal")];
        let r = run(&rows);
        assert!(r.catchall_folders.iter().any(|c| c.path == "Divers"));
        assert!(r.catchall_folders.iter().any(|c| c.path == "Nouveau dossier"));
    }
    #[test] fn preconcisations_chiffrees() {
        let rows = vec![row("a/b/c/d/e/f.bin", 1000, 2000, "restricted"), row("Divers/g.bin", 1000, 0, "confidential"), row("h.bin", 10, 0, "internal")];
        let r = run(&rows);
        assert!(r.recommendations.iter().any(|x| x.kind == OrgRecommendationKind::RotPurge));
        assert!(r.recommendations.iter().any(|x| x.kind == OrgRecommendationKind::FlattenDeepTree));
        assert!(r.recommendations.iter().any(|x| x.kind == OrgRecommendationKind::DlpPartition));
        assert!(r.recommendations.iter().any(|x| x.kind == OrgRecommendationKind::CatchallCleanup));
        assert!(r.recommendations.iter().all(|x| !x.finding.is_empty()));
    }
    #[test] fn sha256_vecteur_connu() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
