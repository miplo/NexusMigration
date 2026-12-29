//! V1.2.1 — Moteur de projection vers l'architecture cible SharePoint.
//!
//! À partir des fichiers scannés et de la matrice `classification_rules`,
//! calcule site cible, bibliothèque, chemin projeté et action préconisée
//! (`migrate`, `migrate_restricted`, `deduplicate`, `archive_rot`,
//! `review`). 100 % local ; SHA-256 et critères ROT réutilisés d'`org_analyzer`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::db::{self, ClassificationRule, ProjectionFileRow, SensitivityLevel};
use crate::org_analyzer::{hash_file, is_trivial_name, DEFAULT_OBSOLETE_DAYS, HASH_MAX_BYTES};
use crate::dlp_scanner::HEALTH_REASON_PREFIX;
use crate::remediator::{apply_collision_suffix, split_segments};
use crate::text_match::{contains_term, fold, words, Tolerance};

/// Repli non classé : `SITE-DIRECTION/A_CLASSER`, action `review`.
pub const UNCLASSIFIED_SITE: &str = "SITE-DIRECTION";
pub const UNCLASSIFIED_BUCKET: &str = "A_CLASSER";
pub const RH_SITE: &str = "SITE-RH";
pub const COMPTA_SITE: &str = "SITE-COMPTA";

/// V1.2.3 — étape courante de la projection, codes stables traduits côté
/// frontend (i18n `projectionProgress.*`) pour l'indicateur d'activité.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionStep {
    /// Classification des fichiers par la matrice des pôles (0-60 %).
    Classifying,
    /// Dédoublonnage inter-blocs (lecture SHA-256 des seuls candidats) (60-90 %).
    Deduplicating,
    /// Persistance transactionnelle des décisions en base (90-100 %).
    Persisting,
    /// Projection terminée.
    Done,
}

impl ProjectionStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectionStep::Classifying => "classifying",
            ProjectionStep::Deduplicating => "deduplicating",
            ProjectionStep::Persisting => "persisting",
            ProjectionStep::Done => "done",
        }
    }
}

/// Événement de progression émis pendant la projection (converti en
/// événement Tauri `projection-progress` par `lib.rs`, v1.2.3).
#[derive(Debug, Clone)]
pub struct ProjectionProgress {
    pub session_id: i64,
    pub step: ProjectionStep,
    /// Pourcentage global estimé (0-100).
    pub percent: f64,
    pub files_processed: i64,
    pub total_files: i64,
    pub finished: bool,
}

/// Callback de progression : peut être `None` (tests / appelants sans UI).
pub type ProjectionProgressCallback<'a> = Option<&'a (dyn Fn(ProjectionProgress) + Send + Sync)>;

fn emit_progress(
    callback: ProjectionProgressCallback<'_>,
    session_id: i64,
    step: ProjectionStep,
    percent: f64,
    files_processed: i64,
    total_files: i64,
) {
    if let Some(cb) = callback {
        cb(ProjectionProgress {
            session_id,
            step,
            percent: percent.clamp(0.0, 100.0),
            files_processed,
            total_files,
            finished: matches!(step, ProjectionStep::Done),
        });
    }
}

/// V1.2.3 — taille des lots de persistance transactionnelle : une
/// transaction SQLite par lot (au lieu d'un commit autocommit par fichier).
/// Public : `lib.rs` orchestre la persistance lot par lot (verrou DB bref
/// par lot + progression globale émise hors verrou).
pub const PERSIST_CHUNK: usize = 500;

const COMPTA_FALLBACK_KEYWORDS: &[&str] = &[
    "compta", "comptabilite", "budget", "facture", "mandat", "titre", "rib", "iban",
    "tresorerie", "finance",
];

const SITE_ORDER: &[&str] = &[
    RH_SITE, COMPTA_SITE, "SITE-SERVICES-PERSONNE", "SITE-POLE-TECHNIQUE",
    "SITE-COMMUNICATION", "SITE-ENFANCE-JEUNESSE-CULTURE",
    "SITE-PLANIFICATION-TRANSITION", "SITE-TOURISME", "SITE-URBANISME",
    UNCLASSIFIED_SITE, UNCLASSIFIED_BUCKET,
];

/// Bloc d'origine d'un chemin scanné (premier segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceBlock {
    Work,
    Toolbox,
    Other,
}

impl SourceBlock {
    pub fn label(&self) -> &'static str {
        match self {
            SourceBlock::Work => "DOSSIERS DE TRAVAIL",
            SourceBlock::Toolbox => "BOITE A OUTILS",
            SourceBlock::Other => "03_Autres_dossiers",
        }
    }
    fn keep_rank(&self) -> u8 {
        match self {
            SourceBlock::Work => 0,
            SourceBlock::Toolbox => 1,
            SourceBlock::Other => 2,
        }
    }
}

/// Détecte le bloc d'origine depuis le premier segment du chemin relatif.
pub fn detect_source_block(relative_path: &str) -> SourceBlock {
    let segments = split_segments(relative_path);
    let Some(first) = segments.first() else {
        return SourceBlock::Other;
    };
    let folded = fold(first);
    if folded.starts_with("01") || folded.contains("dossiers de travail") {
        SourceBlock::Work
    } else if folded.starts_with("02") || folded.contains("boite a outils") {
        SourceBlock::Toolbox
    } else {
        SourceBlock::Other
    }
}

/// Action préconisée dans le plan de migration cible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionAction {
    Migrate,
    MigrateRestricted,
    Deduplicate,
    ArchiveRot,
    Review,
}

impl ProjectionAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectionAction::Migrate => "migrate",
            ProjectionAction::MigrateRestricted => "migrate_restricted",
            ProjectionAction::Deduplicate => "deduplicate",
            ProjectionAction::ArchiveRot => "archive_rot",
            ProjectionAction::Review => "review",
        }
    }

    /// V1.2.4 — inverse de `as_str` : tolère les valeurs inconnues (retourne
    /// `None`) pour reconstruire un résumé depuis la base (lignes projetées
    /// des sessions calculées avant la v1.2.4).
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "migrate" => Some(Self::Migrate),
            "migrate_restricted" => Some(Self::MigrateRestricted),
            "deduplicate" => Some(Self::Deduplicate),
            "archive_rot" => Some(Self::ArchiveRot),
            "review" => Some(Self::Review),
            _ => None,
        }
    }
}

/// Agrégat par site cible.
/// V1.2.4 : `Deserialize` ajouté pour relire les snapshots JSON de
/// `session_reports` (résumé de projection persisté par session).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectionSiteSummary {
    pub target_site: String,
    pub total_files: i64,
    pub total_bytes: i64,
    pub work_files_count: i64,
    pub toolbox_files_count: i64,
    pub other_files_count: i64,
    pub deduplicated_count: i64,
    pub rot_archived_count: i64,
    pub restricted_count: i64,
    pub unclassified_count: i64,
}

/// Résumé global d'une projection (frontend).
/// V1.2.4 : `Deserialize` ajouté pour relire les snapshots JSON de
/// `session_reports` (résumé de projection persisté par session).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectionSummary {
    pub session_id: i64,
    pub generated_at: DateTime<Utc>,
    pub sites: Vec<ProjectionSiteSummary>,
    pub total_files: i64,
    pub total_bytes: i64,
    pub deduplicated_count: i64,
    pub deduplicated_bytes: i64,
    pub rot_archived_count: i64,
    pub rot_bytes: i64,
    pub restricted_count: i64,
    pub unclassified_count: i64,
}

/// Décision calculée pour un fichier (avant écriture en base).
///
/// Publique depuis la v1.2.3 : l'orchestration dans `lib.rs` calcule les
/// décisions hors verrou DB, persiste les lots un par un sous verrou bref,
/// puis construit le résumé — sans jamais exposer `Decision` au frontend
/// (elle n'est pas sérialisée).
#[derive(Debug, Clone)]
pub struct Decision {
    site: Option<String>,
    library: Option<String>,
    projected_path: Option<String>,
    action: ProjectionAction,
    reason: String,
    bucket: String,
}

fn is_rot(file: &ProjectionFileRow, cutoff: DateTime<Utc>) -> Option<&'static str> {
    if file.size_bytes == 0 || is_trivial_name(&file.name) {
        return Some("trivial");
    }
    if file.modified_at < cutoff {
        return Some("obsolete");
    }
    None
}

/// Score lexical d'une règle : mot-clé trouvé dans un dossier ou dans le nom
/// du fichier (10), ou à cheval sur deux niveaux (6), cumulé par mot-clé
/// distinct. Comparaison par mots entiers : « eau » ne reconnaît pas « bureau ».
fn score_rule(rule: &ClassificationRule, segments: &[Vec<String>]) -> Option<(i64, Vec<String>)> {
    let path: Vec<String> = segments.concat();
    let mut score: i64 = 0;
    let mut hits: Vec<String> = Vec::new();
    for kw in rule.keywords.split(';').map(str::trim).filter(|k| !k.is_empty()) {
        if segments.iter().any(|s| contains_term(s, kw, Tolerance::Prefix)) {
            score += 10;
        } else if contains_term(&path, kw, Tolerance::Prefix) {
            score += 6;
        } else {
            continue;
        }
        hits.push(fold(kw));
    }
    if hits.is_empty() { None } else { Some((score, hits)) }
}

/// Résultat du matching matrice pour un fichier.
struct RuleMatch {
    rule_idx: usize,
    score: i64,
    hits: Vec<String>,
    matched_segment: Option<String>,
}

fn best_rule_match(rules: &[ClassificationRule], relative_path: &str, level: &SensitivityLevel) -> Option<RuleMatch> {
    let names = split_segments(relative_path);
    let segments: Vec<Vec<String>> = names.iter().map(|s| words(s)).collect();
    let mut best: Option<RuleMatch> = None;
    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if let Some(req) = rule.required_sensitivity.as_deref().filter(|s| !s.trim().is_empty())
            && fold(req) != level.as_str()
        {
                continue;
        }
        let Some((score, hits)) = score_rule(rule, &segments) else {
            continue;
        };
        // Dossiers seulement : le nom du fichier ne peut pas devenir un sous-dossier.
        let segment = segments[..segments.len().saturating_sub(1)]
            .iter()
            .position(|seg| hits.iter().any(|h| contains_term(seg, h, Tolerance::Prefix)))
            .map(|i| fold(&names[i]));
        let candidate = RuleMatch { rule_idx: idx, score, hits, matched_segment: segment };
        match &best {
            None => best = Some(candidate),
            Some(current) => {
                let (new_prio, cur_prio) = (rules[candidate.rule_idx].priority, rules[current.rule_idx].priority);
                let better = candidate.score > current.score
                    || (candidate.score == current.score && new_prio < cur_prio)
                    || (candidate.score == current.score && new_prio == cur_prio && candidate.rule_idx < current.rule_idx);
                if better {
                    best = Some(candidate);
                }
            }
        }
    }
    best
}

fn has_compta_keyword(relative_path: &str) -> bool {
    let path = words(relative_path);
    COMPTA_FALLBACK_KEYWORDS.iter().any(|kw| contains_term(&path, kw, Tolerance::Prefix))
}

/// Donnée de santé : ne doit jamais être routée ailleurs que vers les RH.
fn is_health_data(file: &ProjectionFileRow) -> bool {
    file.sensitivity_reasons
        .as_deref()
        .is_some_and(|r| r.split(';').any(|reason| reason.starts_with(HEALTH_REASON_PREFIX)))
}

fn build_projected_path(rule: &ClassificationRule, file: &ProjectionFileRow, matched_segment: Option<&str>) -> String {
    let subfolder: Option<String> = match rule.target_subfolder.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some("{sub_pole}") => matched_segment.filter(|s| !s.is_empty()).map(str::to_string),
        Some(other) => Some(other.to_string()),
        None => None,
    };
    let mut parts: Vec<String> = vec![rule.target_site.clone()];
    if let Some(sub) = subfolder {
        parts.push(sub);
    }
    let segments = split_segments(&file.relative_path);
    let tail: Vec<String> = if segments.len() > 1 {
        segments[1..].to_vec()
    } else {
        segments.clone()
    };
    parts.extend(tail);
    parts.join("/")
}

fn decide(file: &ProjectionFileRow, rules: &[ClassificationRule], cutoff: DateTime<Utc>) -> Decision {
    let block = detect_source_block(&file.relative_path);

    // 1. Règle de sécurité DLP prioritaire.
    if file.sensitivity_level == SensitivityLevel::Restricted {
        let site = if !is_health_data(file) && has_compta_keyword(&file.relative_path) { COMPTA_SITE } else { RH_SITE };
        let reason = format!(
            "DLP Restricted : routage obligatoire vers {site} (bloc d'origine {})",
            block.label()
        );
        return Decision {
            site: Some(site.to_string()),
            library: Some("Documents".to_string()),
            projected_path: Some(format!("{site}/{}", file.name)),
            action: ProjectionAction::MigrateRestricted,
            reason,
            bucket: site.to_string(),
        };
    }

    // 2. ROT trivial / obsolète (non sensible au sens strict).
    if let Some(kind) = is_rot(file, cutoff) {
        let reason = if kind == "trivial" {
            format!("ROT trivial (0 octet ou fichier temporaire) — bloc {}", block.label())
        } else {
            format!("ROT obsolète (> {} jours, non sensible) — bloc {}", DEFAULT_OBSOLETE_DAYS, block.label())
        };
        return Decision {
            site: None,
            library: None,
            projected_path: None,
            action: ProjectionAction::ArchiveRot,
            reason,
            bucket: UNCLASSIFIED_BUCKET.to_string(),
        };
    }

    // 3. Matching matrice par priorité + scoring lexical.
    if let Some(m) = best_rule_match(rules, &file.relative_path, &file.sensitivity_level) {
        let rule = &rules[m.rule_idx];
        let projected = build_projected_path(rule, file, m.matched_segment.as_deref());
        let where_hit = m.matched_segment.as_deref().unwrap_or("nom de fichier");
        let reason = format!(
            "Règle « {} » (priorité {}, score {}) — mot(s)-clé(s) : {} — segment « {} » — bloc {}",
            rule.name, rule.priority, m.score, m.hits.join(", "), where_hit, block.label()
        );
        return Decision {
            site: Some(rule.target_site.clone()),
            library: Some(rule.target_library.clone()),
            projected_path: Some(projected),
            action: ProjectionAction::Migrate,
            reason,
            bucket: rule.target_site.clone(),
        };
    }

    // 4. Aucune règle : repli Direction / A_CLASSER.
    Decision {
        site: Some(UNCLASSIFIED_SITE.to_string()),
        library: Some("Documents".to_string()),
        projected_path: Some(format!("{UNCLASSIFIED_SITE}/{UNCLASSIFIED_BUCKET}/{}", file.name)),
        action: ProjectionAction::Review,
        reason: format!("Aucune règle de classification ne correspond — à classer (bloc {})", block.label()),
        bucket: UNCLASSIFIED_BUCKET.to_string(),
    }
}

/// Session -> source_path et règles matrice, pour décider puis persister.
fn load_session_and_rules(conn: &Connection, session_id: i64) -> Result<(String, Vec<ClassificationRule>), String> {
    let source_path: String = conn
        .query_row("SELECT source_path FROM sessions WHERE id = ?1", rusqlite::params![session_id], |r| r.get(0))
        .map_err(|_| format!("Session introuvable : {session_id}"))?;
    let rules = db::list_classification_rules(conn).map_err(|e| format!("Échec matrice de classification : {e}"))?;
    Ok((source_path, rules))
}

/// Dédoublonnage inter-blocs en deux passes : regroupement par couple
/// (taille, nom normalisé), puis comparaison SHA-256 des seuls candidats.
///
/// Seul un contenu identique fait un doublon. Un fichier illisible ou de plus
/// de 100 Mo reste à migrer, avec la mention d'un doublon possible à vérifier.
/// Copie conservée : la plus sensible (son emplacement est le plus protégé),
/// puis celle de `DOSSIERS DE TRAVAIL`, puis le chemin le plus court.
fn apply_deduplication(
    files: &[ProjectionFileRow],
    decisions: &mut [Decision],
    source_path: &str,
    session_id: i64,
    progress: ProjectionProgressCallback<'_>,
) {
    let root = PathBuf::from(source_path);
    // Passe 1 : candidats par (taille, nom normalisé), sans lecture disque.
    let mut by_candidate: HashMap<(i64, String), Vec<usize>> = HashMap::new();
    for (idx, file) in files.iter().enumerate() {
        if file.size_bytes <= 0 {
            continue;
        }
        if matches!(decisions[idx].action, ProjectionAction::ArchiveRot | ProjectionAction::Deduplicate) {
            continue;
        }
        by_candidate
            .entry((file.size_bytes, fold(&file.name)))
            .or_default()
            .push(idx);
    }

    let candidate_groups: Vec<Vec<usize>> = by_candidate
        .into_values()
        .filter(|indices| indices.len() > 1)
        .collect();
    let total_candidates: i64 = candidate_groups.iter().map(|g| g.len() as i64).sum();
    emit_progress(
        progress,
        session_id,
        ProjectionStep::Deduplicating,
        60.0,
        0,
        files.len() as i64,
    );

    // Passe 2 : SHA-256 des candidats <= 100 Mo.
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    let mut hashed: i64 = 0;
    for group in &candidate_groups {
        let candidate_size = files[group[0]].size_bytes;
        if candidate_size > HASH_MAX_BYTES {
            for &idx in group {
                decisions[idx].reason.push_str(" — doublon possible non vérifié (plus de 100 Mo)");
            }
            hashed += group.len() as i64;
            continue;
        }
        for &idx in group {
            let file = &files[idx];
            let full = root.join(file.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            match hash_file(&full) {
                Some(h) => by_key.entry(h).or_default().push(idx),
                None => decisions[idx].reason.push_str(" — doublon possible non vérifié (fichier illisible)"),
            }
            hashed += 1;
            if hashed % 250 == 0 || hashed == total_candidates {
                let ratio = if total_candidates > 0 {
                    hashed as f64 / total_candidates as f64
                } else {
                    1.0
                };
                emit_progress(
                    progress,
                    session_id,
                    ProjectionStep::Deduplicating,
                    60.0 + ratio * 30.0,
                    hashed,
                    total_candidates,
                );
            }
        }
    }
    if total_candidates == 0 {
        emit_progress(
            progress,
            session_id,
            ProjectionStep::Deduplicating,
            90.0,
            0,
            0,
        );
    }

    for indices in by_key.values() {
        if indices.len() < 2 {
            continue;
        }
        let mut sorted = indices.clone();
        sorted.sort_by(|&a, &b| {
            let (fa, fb) = (&files[a], &files[b]);
            fb.sensitivity_level
                .rank()
                .cmp(&fa.sensitivity_level.rank())
                .then(detect_source_block(&fa.relative_path).keep_rank()
                .cmp(&detect_source_block(&fb.relative_path).keep_rank()))
                .then(fa.relative_path.chars().count().cmp(&fb.relative_path.chars().count()))
                .then(fa.relative_path.cmp(&fb.relative_path))
                .then(fa.id.cmp(&fb.id))
        });
        let keeper = sorted[0];
        let keeper_path = files[keeper].relative_path.clone();
        let keeper_block = detect_source_block(&keeper_path).label();
        for &dup in &sorted[1..] {
            let already = matches!(decisions[dup].action, ProjectionAction::Deduplicate | ProjectionAction::ArchiveRot);
            if already {
                continue;
            }
            decisions[dup].action = ProjectionAction::Deduplicate;
            decisions[dup].reason = format!(
                "Doublon inter-blocs : copie conservée en « {keeper_path} » ({keeper_block})"
            );
        }
    }
}

/// Rend uniques les chemins projetés des fichiers à migrer : deux fichiers
/// différents ne doivent jamais viser le même emplacement.
fn resolve_target_collisions(decisions: &mut [Decision]) {
    let mut taken: HashSet<(String, String)> = HashSet::new();
    for d in decisions.iter_mut() {
        if matches!(d.action, ProjectionAction::Deduplicate | ProjectionAction::ArchiveRot) {
            continue;
        }
        let library = d.library.clone().unwrap_or_default().to_lowercase();
        let Some(path) = d.projected_path.clone() else { continue };
        let mut candidate = path.clone();
        let mut n = 1;
        while !taken.insert((library.clone(), candidate.to_lowercase())) {
            candidate = apply_collision_suffix(&path, n);
            n += 1;
        }
        d.projected_path = Some(candidate);
    }
}

/// Vue chargée pour le moteur de projection (v1.2.3) : `source_path` +
/// matrice + lignes de fichiers, lues sous verrou DB bref par `lib.rs`.
pub struct ProjectionInput {
    pub source_path: String,
    pub rules: Vec<ClassificationRule>,
    pub files: Vec<ProjectionFileRow>,
}

/// Lecture des données de projection (session, matrice, fichiers) : à
/// exécuter sous le verrou DB par l'appelant, brièvement.
pub fn load_projection_input(conn: &Connection, sid: i64) -> Result<ProjectionInput, String> {
    let (source_path, rules) = load_session_and_rules(conn, sid)?;
    let files = db::list_files_for_projection(conn, sid)
        .map_err(|e| format!("Échec lecture fichiers (session {sid}) : {e}"))?;
    Ok(ProjectionInput {
        source_path,
        rules,
        files,
    })
}

/// Calcul des décisions (classification 0-60 % + dédoublonnage 60-90 %) :
/// aucun accès DB — les lectures disque SHA-256 restent limitées aux
/// candidats multi-occurrences (v1.2.3).
pub fn compute_projection_decisions(
    input: &ProjectionInput,
    session_id: i64,
    progress: ProjectionProgressCallback<'_>,
) -> Vec<Decision> {
    let now = Utc::now();
    let cutoff = now - chrono::Duration::days(DEFAULT_OBSOLETE_DAYS);
    let files = &input.files;
    let total_files = files.len() as i64;
    emit_progress(
        progress,
        session_id,
        ProjectionStep::Classifying,
        0.0,
        0,
        total_files,
    );
    let mut decisions: Vec<Decision> = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        decisions.push(decide(file, &input.rules, cutoff));
        let processed = (index + 1) as i64;
        if processed % 250 == 0 || processed == total_files {
            let ratio = if total_files > 0 {
                processed as f64 / total_files as f64
            } else {
                1.0
            };
            emit_progress(
                progress,
                session_id,
                ProjectionStep::Classifying,
                ratio * 60.0,
                processed,
                total_files,
            );
        }
    }
    apply_deduplication(files, &mut decisions, &input.source_path, session_id, progress);
    resolve_target_collisions(&mut decisions);
    decisions
}

/// Persiste **un lot** de décisions dans une seule transaction SQLite
/// (v1.2.3). Aucun événement de progression ici : l'appelant (`lib.rs`)
/// émet la progression **hors verrou DB**, après libération du verrou, avec
/// les compteurs globaux. À exécuter sous le verrou DB, lot par lot.
pub fn persist_projection_batch(
    conn: &Connection,
    files: &[ProjectionFileRow],
    decisions: &[Decision],
) -> Result<(), String> {
    debug_assert_eq!(files.len(), decisions.len());
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    for (file, decision) in files.iter().zip(decisions.iter()) {
        db::update_file_projection(
            &tx,
            file.id,
            decision.site.as_deref(),
            decision.library.as_deref(),
            decision.projected_path.as_deref(),
            Some(decision.action.as_str()),
            Some(&decision.reason),
        )
        .map_err(|e| format!("Échec projection {} : {e}", file.relative_path))?;
    }
    tx.commit().map_err(|e| e.to_string())
}

/// Persistance transactionnelle complète (90-100 %) : une transaction SQLite
/// par lot de `PERSIST_CHUNK` fichiers au lieu d'un commit autocommit par
/// fichier (v1.2.3). À exécuter sous le verrou DB tenu par l'appelant
/// (tests inclus) ; la progression est alors émise sous verrou — `lib.rs`
/// préfère `persist_projection_batch` lot par lot pour ne tenir le verrou
/// que brièvement et émettre hors verrou.
#[allow(dead_code)] // Conservée pour les appelants sous verrou tenu et les tests (v1.2.3).
pub fn persist_projection_decisions(
    conn: &Connection,
    files: &[ProjectionFileRow],
    decisions: &[Decision],
    session_id: i64,
    progress: ProjectionProgressCallback<'_>,
) -> Result<(), String> {
    let total_files = files.len() as i64;
    emit_progress(
        progress,
        session_id,
        ProjectionStep::Persisting,
        90.0,
        0,
        total_files,
    );
    let mut persisted: i64 = 0;
    for chunk_start in (0..files.len()).step_by(PERSIST_CHUNK) {
        let chunk_end = (chunk_start + PERSIST_CHUNK).min(files.len());
        persist_projection_batch(
            conn,
            &files[chunk_start..chunk_end],
            &decisions[chunk_start..chunk_end],
        )?;
        persisted += (chunk_end - chunk_start) as i64;
        let ratio = if total_files > 0 {
            persisted as f64 / total_files as f64
        } else {
            1.0
        };
        emit_progress(
            progress,
            session_id,
            ProjectionStep::Persisting,
            90.0 + ratio * 10.0,
            persisted,
            total_files,
        );
    }
    Ok(())
}

/// Projette une session vers l'architecture cible SharePoint : pour chaque
/// fichier, décide site/bibliothèque/chemin/action/motif, dédoublonne les
/// copies inter-blocs, persiste en base et retourne le résumé agrégé.
#[allow(dead_code)] // API utilisée par les tests ; la commande Tauri orchestre lib.rs.
pub fn project_session_to_target(conn: &Connection, session_id: &str) -> Result<ProjectionSummary, String> {
    project_session_to_target_with_progress(conn, session_id, None)
}

/// Variante avec callback de progression (v1.2.3) : classification (0-60 %),
/// dédoublonnage (60-90 %), persistance transactionnelle (90-100 %). Le
/// verrou DB est tenu par l'appelant pendant toute la durée (tests inclus).
#[allow(dead_code)] // API utilisée par les tests ; la commande Tauri orchestre lib.rs.
pub fn project_session_to_target_with_progress(
    conn: &Connection,
    session_id: &str,
    progress: ProjectionProgressCallback<'_>,
) -> Result<ProjectionSummary, String> {
    let sid: i64 = session_id.parse().map_err(|_| format!("session_id invalide : {session_id:?}"))?;
    let now = Utc::now();
    let input = load_projection_input(conn, sid)?;
    let decisions = compute_projection_decisions(&input, sid, progress);
    persist_projection_decisions(conn, &input.files, &decisions, sid, progress)?;
    emit_progress(
        progress,
        sid,
        ProjectionStep::Done,
        100.0,
        input.files.len() as i64,
        input.files.len() as i64,
    );
    Ok(build_summary(sid, &input.files, &decisions, now))
}

/// Résumé public (v1.2.3) : délègue à `build_summary` avec l'instant courant.
pub fn build_summary_from(
    files: &[ProjectionFileRow],
    decisions: &[Decision],
    session_id: i64,
) -> ProjectionSummary {
    build_summary(session_id, files, decisions, Utc::now())
}

fn aggregate_summary<I>(session_id: i64, generated_at: DateTime<Utc>, rows: I) -> ProjectionSummary
where
    I: IntoIterator<Item = (String, i64, SensitivityLevel, ProjectionAction, String)>,
{
    let mut by_site: HashMap<String, ProjectionSiteSummary> = HashMap::new();
    let mut total_files: i64 = 0;
    let mut total_bytes: i64 = 0;
    let mut deduplicated_count: i64 = 0;
    let mut deduplicated_bytes: i64 = 0;
    let mut rot_archived_count: i64 = 0;
    let mut rot_bytes: i64 = 0;
    let mut restricted_count: i64 = 0;
    let mut unclassified_count: i64 = 0;

    for (relative_path, size_bytes, sensitivity_level, action, bucket) in rows {
        let entry = by_site.entry(bucket.clone()).or_insert_with(|| ProjectionSiteSummary {
            target_site: bucket.clone(),
            ..Default::default()
        });
        match action {
            ProjectionAction::Migrate | ProjectionAction::MigrateRestricted | ProjectionAction::Review => {
                entry.total_files += 1;
                entry.total_bytes += size_bytes;
                match detect_source_block(&relative_path) {
                    SourceBlock::Work => entry.work_files_count += 1,
                    SourceBlock::Toolbox => entry.toolbox_files_count += 1,
                    SourceBlock::Other => entry.other_files_count += 1,
                }
                total_files += 1;
                total_bytes += size_bytes;
            }
            ProjectionAction::Deduplicate => {
                entry.deduplicated_count += 1;
                deduplicated_count += 1;
                deduplicated_bytes += size_bytes;
            }
            ProjectionAction::ArchiveRot => {
                entry.rot_archived_count += 1;
                rot_archived_count += 1;
                rot_bytes += size_bytes;
            }
        }
        if sensitivity_level == SensitivityLevel::Restricted {
            entry.restricted_count += 1;
            restricted_count += 1;
        }
        if action == ProjectionAction::Review {
            entry.unclassified_count += 1;
            unclassified_count += 1;
        }
    }

    let mut sites: Vec<ProjectionSiteSummary> = SITE_ORDER
        .iter()
        .filter_map(|site| by_site.remove(*site))
        .collect();
    let mut extras: Vec<ProjectionSiteSummary> = by_site.into_values().collect();
    extras.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.target_site.cmp(&b.target_site)));
    sites.extend(extras);

    ProjectionSummary {
        session_id,
        generated_at,
        sites,
        total_files,
        total_bytes,
        deduplicated_count,
        deduplicated_bytes,
        rot_archived_count,
        rot_bytes,
        restricted_count,
        unclassified_count,
    }
}

fn build_summary(session_id: i64, files: &[ProjectionFileRow], decisions: &[Decision], now: DateTime<Utc>) -> ProjectionSummary {
    let rows = files.iter().zip(decisions.iter()).map(|(file, decision)| {
        (
            file.relative_path.clone(),
            file.size_bytes,
            file.sensitivity_level,
            decision.action,
            decision.bucket.clone(),
        )
    });
    aggregate_summary(session_id, now, rows)
}

/// V1.2.4 — reconstruit le résumé de projection d'une session à partir des
/// lignes `projected_*` déjà persistées (sessions calculées avant la v1.2.4,
/// pour lesquelles aucun snapshot JSON n'existe encore).
///
/// Le bucket d'agrégat visible est reconstitué comme au calcul : le site
/// cible pour `migrate`/`migrate_restricted`/`review`, et `A_CLASSER` pour
/// `archive_rot` (dont le `projected_site` est NULL). Les lignes sans action
/// connue sont ignorées. Retourne `Ok(None)` si l'historique de projection
/// est absent ou vide (session jamais projetée).
pub fn rebuild_summary_from_db(conn: &Connection, session_id: i64) -> Result<Option<ProjectionSummary>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT relative_path, size_bytes, sensitivity_level, projection_action, projected_site \
             FROM scanned_files WHERE session_id = ?1 AND projection_action IS NOT NULL AND attributes <> 16 ORDER BY id",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(rusqlite::params![session_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2).unwrap_or_else(|_| "internal".to_string()),
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut projected: Vec<(String, i64, SensitivityLevel, ProjectionAction, String)> = Vec::new();
    for row in rows {
        let (relative_path, size_bytes, level_str, action_str, projected_site) =
            row.map_err(|e| e.to_string())?;
        let Some(action) = ProjectionAction::from_str(&action_str) else {
            continue; // Action historique inconnue : ligne ignorée.
        };
        let bucket = match action {
            ProjectionAction::ArchiveRot => UNCLASSIFIED_BUCKET.to_string(),
            _ => projected_site.unwrap_or_else(|| UNCLASSIFIED_BUCKET.to_string()),
        };
        let level = match level_str.as_str() {
            "public" => SensitivityLevel::Public,
            "confidential" => SensitivityLevel::Confidential,
            "restricted" => SensitivityLevel::Restricted,
            _ => SensitivityLevel::Internal,
        };
        projected.push((relative_path, size_bytes, level, action, bucket));
    }
    if projected.is_empty() {
        return Ok(None);
    }
    // Horodatage du calcul d'origine inconnu pour ces sessions : on conserve
    // l'instant courant (le résumé est intégralement reconstruit).
    Ok(Some(aggregate_summary(session_id, Utc::now(), projected)))
}

/// Sérialise les lignes du plan de migration cible en CSV (UTF-8 + BOM,
/// CRLF) : `chemin_source,bloc_origine,site_sharepoint_cible,chemin_cible_projete,action_preconisee,sensibilite,justification`.
pub fn build_target_migration_csv(rows: &[db::TargetMigrationRow]) -> String {
    fn csv_escape(field: &str) -> String {
        if field.contains([',', '"', '\r', '\n']) {
            format!("\"{}\"", field.replace('"', "\"\""))
        } else {
            field.to_string()
        }
    }
    let mut out = String::from("\u{FEFF}");
    out.push_str("chemin_source,bloc_origine,site_sharepoint_cible,chemin_cible_projete,action_preconisee,sensibilite,justification\r\n");
    for row in rows {
        let fields = [
            row.relative_path.clone(),
            detect_source_block(&row.relative_path).label().to_string(),
            row.projected_site.clone().unwrap_or_default(),
            row.projected_path.clone().unwrap_or_default(),
            row.projection_action.clone().unwrap_or_default(),
            row.sensitivity_level.clone(),
            row.projection_reason.clone().unwrap_or_default(),
        ];
        out.push_str(&fields.iter().map(|f| csv_escape(f)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

/// Écrit le plan de migration cible d'une session en CSV (BOM UTF-8).
/// Retourne le nombre de lignes de données écrites.
pub fn export_target_migration_csv_to_file(conn: &Connection, session_id: i64, output_path: &PathBuf) -> Result<usize, String> {
    let rows = db::get_target_migration_rows(conn, session_id).map_err(|e| format!("Échec lignes du plan cible (session {session_id}) : {e}"))?;
    let csv = build_target_migration_csv(&rows);
    std::fs::write(output_path, csv).map_err(|e| format!("Échec écriture {} : {e}", output_path.display()))?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn test_conn() -> (NamedTempFile, Connection, i64) {
        let tmp = NamedTempFile::new().unwrap();
        let conn = db::init_db(tmp.path().to_str().unwrap()).unwrap();
        let sid = db::create_session(&conn, "Projection", r"C:\src_test").unwrap();
        (tmp, conn, sid)
    }

    fn insert_file(conn: &Connection, sid: i64, rel: &str, size: i64, days_ago: i64, level: SensitivityLevel) {
        let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
        let ext = name.rsplit('.').next().filter(|e| *e != name).map(|e| e.to_string());
        let modified = Utc::now() - chrono::Duration::days(days_ago);
        conn.execute(
            "INSERT INTO scanned_files (session_id, relative_path, name, extension, size_bytes, created_at, modified_at, attributes, sensitivity_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            rusqlite::params![sid, rel, name, ext, size, modified.to_rfc3339(), modified.to_rfc3339(), level.as_str()],
        )
        .unwrap();
    }

    fn projection_of(conn: &Connection, rel: &str) -> (Option<String>, Option<String>, Option<String>) {
        conn.query_row(
            "SELECT projected_site, projection_action, projection_reason FROM scanned_files WHERE relative_path = ?1",
            rusqlite::params![rel],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    #[test]
    fn mediatheque_et_fablab_vers_enfance_jeunesse_culture() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Médiathèque/Programmation.pdf", 1000, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Fablab/Mode_Emploi.pdf", 2000, 10, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _reason) = projection_of(&conn, "01_Dossiers_de_travail/Médiathèque/Programmation.pdf");
        assert_eq!(site.as_deref(), Some("SITE-ENFANCE-JEUNESSE-CULTURE"));
        assert_eq!(action.as_deref(), Some("migrate"));
        let (site2, action2, _) = projection_of(&conn, "02_Boite_a_outils/Fablab/Mode_Emploi.pdf");
        assert_eq!(site2.as_deref(), Some("SITE-ENFANCE-JEUNESSE-CULTURE"));
        assert_eq!(action2.as_deref(), Some("migrate"));
        assert!(summary.sites.iter().any(|s| s.target_site == "SITE-ENFANCE-JEUNESSE-CULTURE" && s.total_files == 2));
    }

    #[test]
    fn agriculture_vers_planification_transition() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Agriculture/PAT_2026.pdf", 500, 5, SensitivityLevel::Internal);
        project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "01_Dossiers_de_travail/Agriculture/PAT_2026.pdf");
        assert_eq!(site.as_deref(), Some("SITE-PLANIFICATION-TRANSITION"));
        assert_eq!(action.as_deref(), Some("migrate"));
    }

    #[test]
    fn separation_dossiers_travail_vs_boite_a_outils() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Urbanisme/PLUi_approuve.pdf", 3000, 20, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Urbanisme/Gabarit_PLUi.docx", 1500, 20, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let urb = summary.sites.iter().find(|s| s.target_site == "SITE-URBANISME").unwrap();
        assert_eq!(urb.work_files_count, 1);
        assert_eq!(urb.toolbox_files_count, 1);
        assert_eq!(urb.total_files, 2);
    }

    #[test]
    fn dedoublonnage_inter_blocs_conserve_dossiers_de_travail() {
        let (_tmp, conn, sid) = test_conn();
        let dir = tempfile::tempdir().unwrap();
        conn.execute("UPDATE sessions SET source_path = ?1", [dir.path().to_str().unwrap()]).unwrap();
        for block in ["01_Dossiers_de_travail", "02_Boite_a_outils"] {
            let sub = dir.path().join(block).join("Communication");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("Rapport_annuel.pdf"), [7u8; 4096]).unwrap();
            insert_file(&conn, sid, &format!("{block}/Communication/Rapport_annuel.pdf"), 4096, 30, SensitivityLevel::Internal);
        }
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "01_Dossiers_de_travail/Communication/Rapport_annuel.pdf");
        assert_eq!(site.as_deref(), Some("SITE-COMMUNICATION"));
        assert_eq!(action.as_deref(), Some("migrate"));
        let (_site2, action2, reason2) = projection_of(&conn, "02_Boite_a_outils/Communication/Rapport_annuel.pdf");
        assert_eq!(action2.as_deref(), Some("deduplicate"));
        assert!(reason2.unwrap_or_default().contains("01_Dossiers_de_travail"));
        assert_eq!(summary.deduplicated_count, 1);
        assert_eq!(summary.deduplicated_bytes, 4096);
    }

    #[test]
    fn ddlp_restricted_intercepte_vers_site_rh() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "02_Boite_a_outils/Technique/Dossier_agent.pdf", 800, 3, SensitivityLevel::Restricted);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Technique/Facture_rib.pdf", 900, 3, SensitivityLevel::Restricted);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let (site, action, _) = projection_of(&conn, "02_Boite_a_outils/Technique/Dossier_agent.pdf");
        assert_eq!(site.as_deref(), Some("SITE-RH"));
        assert_eq!(action.as_deref(), Some("migrate_restricted"));
        let (site2, action2, _) = projection_of(&conn, "01_Dossiers_de_travail/Technique/Facture_rib.pdf");
        assert_eq!(site2.as_deref(), Some("SITE-COMPTA"));
        assert_eq!(action2.as_deref(), Some("migrate_restricted"));
        assert_eq!(summary.restricted_count, 2);
    }

    #[test]
    fn rot_trivial_et_obsolete_archive() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/vide.txt", 0, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/~$temp.doc", 120, 10, SensitivityLevel::Internal);
        insert_file(&conn, sid, "01_Dossiers_de_travail/Divers/ancien.bin", 700, 3000, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        for rel in [
            "01_Dossiers_de_travail/Divers/vide.txt",
            "01_Dossiers_de_travail/Divers/~$temp.doc",
            "01_Dossiers_de_travail/Divers/ancien.bin",
        ] {
            let (_site, action, _reason) = projection_of(&conn, rel);
            assert_eq!(action.as_deref(), Some("archive_rot"), "pour {rel}");
        }
        assert_eq!(summary.rot_archived_count, 3);
    }

    #[test]
    fn projection_rejouable_consecutive() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "01_Dossiers_de_travail/Urbanisme/PLUi.pdf", 3000, 20, SensitivityLevel::Internal);
        insert_file(&conn, sid, "02_Boite_a_outils/Urbanisme/Gabarit.docx", 1500, 20, SensitivityLevel::Internal);
        let first = project_session_to_target(&conn, &sid.to_string()).unwrap();
        let snap = |conn: &Connection| {
            let mut stmt = conn.prepare("SELECT relative_path, projected_site, projection_action FROM scanned_files ORDER BY id").unwrap();
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?))).unwrap().collect::<Result<Vec<_>, _>>().unwrap()
        };
        let before = snap(&conn);
        let second = project_session_to_target(&conn, &sid.to_string()).unwrap();
        assert_eq!(before, snap(&conn));
        assert_eq!(first.total_files, second.total_files);
        assert_eq!(first.deduplicated_count, second.deduplicated_count);
        assert_eq!(first.rot_archived_count, second.rot_archived_count);
    }

    #[test]
    fn persistance_transactionnelle_et_progress() {
        let (_tmp, conn, sid) = test_conn();
        let total = PERSIST_CHUNK + 1;
        for i in 0..total {
            insert_file(&conn, sid, &format!("01_Dossiers_de_travail/Divers/Fichier_{i:04}.dat"), 1000 + i as i64, 10, SensitivityLevel::Internal);
        }
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ProjectionProgress>::new()));
        let sink = std::sync::Arc::clone(&events);
        let cb = move |p: ProjectionProgress| sink.lock().unwrap().push(p);
        let cb_ref: &(dyn Fn(ProjectionProgress) + Send + Sync) = &cb;
        let summary = project_session_to_target_with_progress(&conn, &sid.to_string(), Some(cb_ref)).unwrap();
        assert_eq!(summary.total_files + summary.deduplicated_count + summary.rot_archived_count, total as i64);
        let persisted: i64 = conn.query_row("SELECT COUNT(*) FROM scanned_files WHERE projection_action IS NOT NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(persisted, total as i64);
        let ev = events.lock().unwrap();
        assert!(ev.windows(2).all(|w| w[1].percent >= w[0].percent), "pourcentages monotones");
        let persisting: Vec<_> = ev.iter().filter(|e| e.step == ProjectionStep::Persisting).collect();
        assert!(!persisting.is_empty() && persisting.iter().all(|e| (90.0..=100.0).contains(&e.percent)));
        assert!(persisting.windows(2).all(|w| w[1].files_processed >= w[0].files_processed));
        assert_eq!(persisting.last().unwrap().files_processed, total as i64);
        let last = ev.last().unwrap();
        assert_eq!(last.step, ProjectionStep::Done);
        assert_eq!(last.percent, 100.0);
        assert!(last.finished);
    }

    #[test]
    fn rebuild_summary_reconstruit_sessions_legacy() {
        let (_tmp, conn, sid) = test_conn();
        assert!(rebuild_summary_from_db(&conn, sid).unwrap().is_none());
        let now = Utc::now().to_rfc3339();
        for (rel, size, level, action, site) in [
            ("01_Dossiers_de_travail/Urbanisme/PLUi.pdf", 3000, "internal", "migrate", Some("SITE-URBANISME")),
            ("02_Boite_a_outils/Technique/agent.pdf", 800, "restricted", "migrate_restricted", Some("SITE-RH")),
            ("01_Dossiers_de_travail/Divers/ancien.bin", 700, "internal", "archive_rot", None),
            ("01_Dossiers_de_travail/Inconnu/x.bin", 100, "internal", "action_inconnue", Some("SITE-DIRECTION")),
        ] {
            conn.execute(
                "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, sensitivity_level, projection_action, projected_site) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8)",
                rusqlite::params![sid, rel, rel.rsplit('/').next().unwrap(), size, now, level, action, site],
            ).unwrap();
        }
        let summary = rebuild_summary_from_db(&conn, sid).unwrap().unwrap();
        assert_eq!(summary.session_id, sid);
        assert_eq!(summary.total_files, 2);
        assert_eq!(summary.total_bytes, 3800);
        assert_eq!(summary.rot_archived_count, 1);
        assert_eq!(summary.rot_bytes, 700);
        assert_eq!(summary.restricted_count, 1);
        assert!(summary.sites.iter().any(|s| s.target_site == "SITE-URBANISME" && s.total_files == 1));
        assert!(summary.sites.iter().any(|s| s.target_site == "SITE-RH" && s.total_files == 1 && s.restricted_count == 1));
        assert!(summary.sites.iter().any(|s| s.target_site == UNCLASSIFIED_BUCKET && s.rot_archived_count == 1));
    }

    #[test]
    fn deduplication_sans_lecture_disque_si_candidat_unique() {
        let dir = tempfile::tempdir().unwrap();
        let (_tmp, conn, sid) = {
            let tmp = NamedTempFile::new().unwrap();
            let conn = db::init_db(tmp.path().to_str().unwrap()).unwrap();
            let sid = db::create_session(&conn, "Projection", dir.path().to_str().unwrap()).unwrap();
            (tmp, conn, sid)
        };
        for (block, name) in [("01_Dossiers_de_travail", "Contenu_A.pdf"), ("02_Boite_a_outils", "Contenu_B.pdf")] {
            let sub = dir.path().join(block).join("Urbanisme");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(name), b"same-content").unwrap();
            insert_file(&conn, sid, &format!("{block}/Urbanisme/{name}"), 12, 10, SensitivityLevel::Internal);
        }
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        assert_eq!(summary.deduplicated_count, 0);
        for rel in ["01_Dossiers_de_travail/Urbanisme/Contenu_A.pdf", "02_Boite_a_outils/Urbanisme/Contenu_B.pdf"] {
            let (_site, action, _) = projection_of(&conn, rel);
            assert_eq!(action.as_deref(), Some("migrate"), "pour {rel}");
        }
    }

    fn projected_path(conn: &Connection, rel: &str) -> String {
        conn.query_row("SELECT projected_path FROM scanned_files WHERE relative_path = ?1", [rel], |r| r.get(0)).unwrap()
    }

    #[test]
    fn donnees_de_sante_jamais_vers_la_comptabilite() {
        let (_tmp, conn, sid) = test_conn();
        for rel in ["Contributions/arret maladie Dupont.pdf", "Compta/arret maladie Durand.pdf"] {
            insert_file(&conn, sid, rel, 10, 1, SensitivityLevel::Restricted);
        }
        conn.execute("UPDATE scanned_files SET sensitivity_reasons = 'nir;sante:arret maladie'", []).unwrap();
        // « Contributions » ne contient pas le mot « rib », même sans motif de santé.
        insert_file(&conn, sid, "Contributions/nir.txt", 11, 1, SensitivityLevel::Restricted);
        project_session_to_target(&conn, &sid.to_string()).unwrap();
        for rel in ["Contributions/arret maladie Dupont.pdf", "Compta/arret maladie Durand.pdf", "Contributions/nir.txt"] {
            assert_eq!(projection_of(&conn, rel).0.as_deref(), Some(RH_SITE), "{rel}");
        }
    }

    #[test]
    fn mots_cles_compares_par_mots_entiers() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "X/Tableau.xlsx", 10, 1, SensitivityLevel::Internal);
        insert_file(&conn, sid, "X/Fablab.pdf", 11, 1, SensitivityLevel::Internal);
        project_session_to_target(&conn, &sid.to_string()).unwrap();
        // « tableau » contient « eau », mais ne relève pas du pôle technique.
        assert_eq!(projection_of(&conn, "X/Tableau.xlsx").1.as_deref(), Some("review"));
        // Mot-clé trouvé dans le seul nom de fichier : aucun sous-dossier créé.
        assert_eq!(projected_path(&conn, "X/Fablab.pdf"), "SITE-ENFANCE-JEUNESSE-CULTURE/Fablab.pdf");
    }

    #[test]
    fn homonymes_non_verifies_migres_sans_se_recouvrir() {
        let (_tmp, conn, sid) = test_conn();
        // Même nom, même taille, mais illisibles : rien ne prouve un doublon.
        for rel in ["Equipe A/certificat medical.pdf", "Equipe B/certificat medical.pdf"] {
            insert_file(&conn, sid, rel, 10, 1, SensitivityLevel::Restricted);
        }
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        assert_eq!(summary.deduplicated_count, 0);
        assert_eq!(projected_path(&conn, "Equipe A/certificat medical.pdf"), "SITE-RH/certificat medical.pdf");
        assert_eq!(projected_path(&conn, "Equipe B/certificat medical.pdf"), "SITE-RH/certificat medical_1.pdf");
        assert!(projection_of(&conn, "Equipe B/certificat medical.pdf").2.unwrap().contains("non vérifié"));
    }

    #[test]
    fn dossiers_exclus_de_la_projection() {
        let (_tmp, conn, sid) = test_conn();
        insert_file(&conn, sid, "Urbanisme", 0, 1, SensitivityLevel::Internal);
        conn.execute("UPDATE scanned_files SET attributes = 16", []).unwrap();
        insert_file(&conn, sid, "Urbanisme/plan.pdf", 10, 1, SensitivityLevel::Internal);
        let summary = project_session_to_target(&conn, &sid.to_string()).unwrap();
        assert_eq!((summary.total_files, summary.rot_archived_count), (1, 0));
    }
}
