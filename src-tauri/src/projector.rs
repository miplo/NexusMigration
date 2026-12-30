//! Plan de migration proposé : où pourrait aller chaque fichier d'une analyse.
//!
//! C'est une aide à la décision. Rien n'est déplacé, et ce que le moteur ne peut
//! pas trancher reste sans destination : données de santé et fichiers restreints
//! (« à arbitrer »), fichiers qu'aucune règle ne reconnaît (« à classer »),
//! fichiers anciens (« à examiner »).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::db::{self, ClassificationRule, ProjectionFileRow, SensitivityLevel};
use crate::dlp_scanner::HEALTH_REASON_PREFIX;
use crate::duplicates::{self, Candidate, Doubt};
use crate::file_types;
use crate::org_analyzer::is_trivial_name;
use crate::remediator::{apply_collision_suffix, plan_renames, split_segments, truncate_path, PlanEntry, MAX_PATH_LENGTH};
use crate::text_match::{contains_term, fold, words, Tolerance};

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

/// Ce que le plan propose pour un fichier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectionAction {
    /// Une règle donne une destination.
    Migrate,
    /// Donnée de santé ou fichier restreint : une personne doit décider.
    Arbitrate,
    /// Base de données, archive Outlook… : une simple copie ne convient pas.
    Separate,
    /// Aucune règle ne reconnaît ce fichier.
    Classify,
    /// Non modifié depuis longtemps : à conserver, archiver ou éliminer.
    Examine,
    /// Copie identique d'un fichier déjà retenu.
    Duplicate,
    /// Vide ou temporaire.
    Empty,
}

impl ProjectionAction {
    pub const ALL: [Self; 7] = [Self::Migrate, Self::Arbitrate, Self::Separate, Self::Classify, Self::Examine, Self::Duplicate, Self::Empty];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Migrate => "migrate",
            Self::Arbitrate => "arbitrate",
            Self::Separate => "separate",
            Self::Classify => "classify",
            Self::Examine => "examine",
            Self::Duplicate => "duplicate",
            Self::Empty => "empty",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }

    /// Libellé du CSV, destiné à être relu dans Excel.
    fn label(self) -> &'static str {
        match self {
            Self::Migrate => "Migrer",
            Self::Arbitrate => "À arbitrer",
            Self::Separate => "À traiter à part",
            Self::Classify => "À classer",
            Self::Examine => "À examiner (ancien)",
            Self::Duplicate => "Doublon",
            Self::Empty => "Vide ou temporaire",
        }
    }
}

/// Doublon possible qu'une comparaison de contenu n'a pas pu confirmer.
const NOTE_TOO_LARGE: &str = "unverified_large";
const NOTE_UNREADABLE: &str = "unverified_unreadable";

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tally {
    pub files: i64,
    pub bytes: i64,
}

impl Tally {
    fn add(&mut self, bytes: i64) {
        self.files += 1;
        self.bytes += bytes;
    }
}

/// Fichiers proposés pour un site.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectionSiteSummary {
    pub target_site: String,
    pub files: i64,
    pub bytes: i64,
    pub confidential: i64,
    pub restricted: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectionSummary {
    pub session_id: i64,
    pub generated_at: DateTime<Utc>,
    pub sites: Vec<ProjectionSiteSummary>,
    pub migrate: Tally,
    pub arbitrate: Tally,
    pub separate: Tally,
    pub classify: Tally,
    pub examine: Tally,
    pub duplicate: Tally,
    pub empty: Tally,
    /// Fichiers à migrer qui pourraient être des doublons, sans certitude.
    pub unverified_duplicates: i64,
    /// Seuil d'ancienneté employé pour ce plan.
    pub obsolete_threshold_days: i64,
}

/// Proposition calculée pour un fichier (avant écriture en base).
///
/// `reason` ne contient que des données (règle et mots-clés, catégories
/// repérées, date, copie retenue) : l'interface les présente dans sa langue.
#[derive(Debug, Clone)]
pub struct Decision {
    site: Option<String>,
    library: Option<String>,
    /// Chemin dans la bibliothèque, noms déjà corrigés pour SharePoint.
    projected_path: Option<String>,
    action: ProjectionAction,
    reason: String,
    note: Option<&'static str>,
}

impl Decision {
    fn without_target(action: ProjectionAction, reason: String) -> Self {
        Self { site: None, library: None, projected_path: None, action, reason, note: None }
    }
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

struct RuleMatch<'a> {
    rule: &'a ClassificationRule,
    score: i64,
    hits: Vec<String>,
    /// Rang du dossier où figure un mot-clé (jamais le nom du fichier).
    folder: Option<usize>,
}

/// Règle qui réunit le plus de mots-clés ; à égalité, celle dont le numéro de
/// priorité est le plus petit.
///
/// La sensibilité d'une règle est un minimum. Un fichier restreint ne suit
/// qu'une règle prévue pour cela : à défaut, son sort revient à une personne.
fn best_rule_match<'a>(rules: &'a [ClassificationRule], relative_path: &str, level: SensitivityLevel) -> Option<RuleMatch<'a>> {
    let segments: Vec<Vec<String>> = split_segments(relative_path).iter().map(|s| words(s)).collect();
    let folders = &segments[..segments.len().saturating_sub(1)];
    let mut best: Option<RuleMatch<'a>> = None;
    for rule in rules.iter().filter(|r| r.enabled) {
        let required = match rule.required_sensitivity.as_deref().map(str::trim) {
            Some("restricted") => SensitivityLevel::Restricted,
            Some("confidential") => SensitivityLevel::Confidential,
            _ => SensitivityLevel::Public,
        };
        if level.rank() < required.rank() || (level == SensitivityLevel::Restricted && required != SensitivityLevel::Restricted) {
            continue;
        }
        let Some((score, hits)) = score_rule(rule, &segments) else { continue };
        // Les règles arrivent triées par priorité : à score égal, la première reste.
        if best.as_ref().is_some_and(|b| b.score > score || (b.score == score && b.rule.priority <= rule.priority)) {
            continue;
        }
        let folder = folders.iter().position(|f| hits.iter().any(|h| contains_term(f, h, Tolerance::Prefix)));
        best = Some(RuleMatch { rule, score, hits, folder });
    }
    best
}

/// Donnée de santé ou sociale : usager ou agent, le moteur ne peut pas le savoir.
fn is_health_data(file: &ProjectionFileRow) -> bool {
    file.sensitivity_reasons
        .as_deref()
        .is_some_and(|r| r.split(';').any(|reason| reason.starts_with(HEALTH_REASON_PREFIX)))
}

/// Emplacement dans la bibliothèque : sous-dossier éventuel de la règle, puis
/// l'arborescence d'origine, complète, avec ses noms corrigés.
fn target_path(rule: &ClassificationRule, corrected: &str, folder: Option<usize>) -> String {
    let segments = split_segments(corrected);
    let subfolder = match rule.target_subfolder.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some("{sub_pole}") => folder.and_then(|i| segments.get(i).cloned()),
        Some(fixed) => Some(fixed.trim_matches('/').to_string()),
        None => None,
    };
    match subfolder {
        // Inutile de répéter un dossier déjà placé en tête.
        Some(sub) if segments.len() < 2 || fold(&segments[0]) != fold(&sub) => {
            truncate_path(&format!("{sub}/{}", segments.join("/")), MAX_PATH_LENGTH)
        }
        _ => segments.join("/"),
    }
}

fn decide(file: &ProjectionFileRow, corrected: &str, rules: &[ClassificationRule], cutoff: DateTime<Utc>) -> Decision {
    if file.size_bytes == 0 || is_trivial_name(&file.name) {
        return Decision::without_target(ProjectionAction::Empty, String::new());
    }
    let level = file.sensitivity_level;
    let found = || file.sensitivity_reasons.clone().unwrap_or_default();
    if is_health_data(file) {
        return Decision::without_target(ProjectionAction::Arbitrate, found());
    }
    let matched = best_rule_match(rules, &file.relative_path, level);
    if matched.is_none() && level == SensitivityLevel::Restricted {
        return Decision::without_target(ProjectionAction::Arbitrate, found());
    }
    if let Some(kind) = file_types::unsuitable(&file.name).filter(|&k| file_types::needs_other_handling(k)) {
        return Decision::without_target(ProjectionAction::Separate, kind.as_str().to_string());
    }
    if file.modified_at < cutoff {
        return Decision::without_target(ProjectionAction::Examine, file.modified_at.format("%Y-%m-%d").to_string());
    }
    let Some(m) = matched else {
        return Decision::without_target(ProjectionAction::Classify, String::new());
    };
    Decision {
        site: Some(m.rule.target_site.clone()),
        library: Some(m.rule.target_library.clone()),
        projected_path: Some(target_path(m.rule, corrected, m.folder)),
        action: ProjectionAction::Migrate,
        reason: format!("{} : {}", m.rule.name, m.hits.join(", ")),
        note: None,
    }
}

/// Copie retenue parmi des contenus identiques : la plus sensible (son
/// emplacement est le plus protégé), puis celle qui n'est pas nommée « Copie
/// de… », puis le chemin le plus court.
fn mark_duplicates(
    files: &[ProjectionFileRow],
    decisions: &mut [Decision],
    root: &Path,
    session_id: i64,
    stop: &AtomicBool,
    progress: ProjectionProgressCallback<'_>,
) -> Result<(), String> {
    let ranks: Vec<usize> = (0..files.len())
        .filter(|&i| !matches!(decisions[i].action, ProjectionAction::Empty | ProjectionAction::Examine))
        .collect();
    let candidates: Vec<Candidate> = ranks.iter().map(|&i| Candidate { path: &files[i].relative_path, size: files[i].size_bytes }).collect();
    let report = |ratio: f64, done: i64, total: i64| {
        emit_progress(progress, session_id, ProjectionStep::Deduplicating, 60.0 + ratio * 30.0, done, total);
    };
    report(0.0, 0, candidates.len() as i64);
    let found = duplicates::find(root, &candidates, stop, &report)?;
    for (group, doubt) in found.doubtful {
        for member in group {
            decisions[ranks[member]].note = Some(match doubt {
                Doubt::Large => NOTE_TOO_LARGE,
                Doubt::Unreadable => NOTE_UNREADABLE,
            });
        }
    }
    for group in found.identical {
        let mut same: Vec<usize> = group.into_iter().map(|member| ranks[member]).collect();
        same.sort_by_cached_key(|&i| {
            let f = &files[i];
            (
                std::cmp::Reverse(f.sensitivity_level.rank()),
                duplicates::looks_like_copy(&f.relative_path),
                f.relative_path.chars().count(),
                f.relative_path.clone(),
            )
        });
        let kept = files[same[0]].relative_path.clone();
        for &copy in &same[1..] {
            decisions[copy] = Decision::without_target(ProjectionAction::Duplicate, kept.clone());
        }
    }
    Ok(())
}

/// Deux fichiers différents ne visent jamais le même emplacement.
fn resolve_target_collisions(decisions: &mut [Decision]) {
    let mut taken: HashSet<String> = HashSet::new();
    for d in decisions.iter_mut() {
        let (Some(site), Some(library), Some(path)) = (&d.site, &d.library, &d.projected_path) else { continue };
        let place = format!("{}|{}|", site.to_lowercase(), library.to_lowercase());
        let mut candidate = path.clone();
        let mut n = 1;
        while !taken.insert(format!("{place}{}", candidate.to_lowercase())) {
            candidate = apply_collision_suffix(path, n);
            n += 1;
        }
        d.projected_path = Some(candidate);
    }
}

/// Données lues en base sous verrou bref ; le calcul se fait ensuite sans elle.
pub struct ProjectionInput {
    source_path: String,
    rules: Vec<ClassificationRule>,
    pub files: Vec<ProjectionFileRow>,
    /// Tous les éléments, dossiers compris : ils fixent les noms corrigés.
    entries: Vec<(i64, PlanEntry)>,
    rename_rules: Vec<db::RenameRule>,
    obsolete_days: i64,
}

pub fn load_projection_input(conn: &Connection, sid: i64) -> Result<ProjectionInput, String> {
    let read = |e: db::DbError| format!("Lecture de l'analyse {sid} impossible : {e}");
    let source_path: String = conn
        .query_row("SELECT source_path FROM sessions WHERE id = ?1", [sid], |r| r.get(0))
        .map_err(|_| format!("Analyse introuvable : {sid}"))?;
    Ok(ProjectionInput {
        source_path,
        rules: db::list_classification_rules(conn).map_err(read)?,
        files: db::list_files_for_projection(conn, sid).map_err(read)?,
        entries: db::list_plan_entries(conn, sid).map_err(read)?,
        rename_rules: db::list_rename_rules(conn, sid).map_err(read)?,
        obsolete_days: db::obsolete_years(conn).map_err(read)? * 365,
    })
}

/// Calcule les propositions, sans accès à la base. Seuls les doublons
/// possibles sont relus sur le disque.
pub fn compute_projection_decisions(
    input: &ProjectionInput,
    session_id: i64,
    stop: &AtomicBool,
    progress: ProjectionProgressCallback<'_>,
) -> Result<Vec<Decision>, String> {
    let cutoff = Utc::now() - chrono::Duration::days(input.obsolete_days);
    let total = input.files.len() as i64;
    emit_progress(progress, session_id, ProjectionStep::Classifying, 0.0, 0, total);
    // Mêmes noms que ceux proposés dans « Noms et chemins ».
    let entries: Vec<PlanEntry> = input.entries.iter().map(|(_, e)| e.clone()).collect();
    let corrected: HashMap<i64, String> =
        input.entries.iter().map(|(id, _)| *id).zip(plan_renames(&entries, &input.rename_rules)).collect();
    let mut decisions = Vec::with_capacity(input.files.len());
    for (i, file) in input.files.iter().enumerate() {
        let path = corrected.get(&file.id).map_or(file.relative_path.as_str(), String::as_str);
        decisions.push(decide(file, path, &input.rules, cutoff));
        let done = i as i64 + 1;
        if done % 250 == 0 || done == total {
            emit_progress(progress, session_id, ProjectionStep::Classifying, done as f64 / total as f64 * 60.0, done, total);
        }
    }
    mark_duplicates(&input.files, &mut decisions, Path::new(&input.source_path), session_id, stop, progress)?;
    resolve_target_collisions(&mut decisions);
    Ok(decisions)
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
            decision.note,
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
    let decisions = compute_projection_decisions(&input, sid, &AtomicBool::new(false), progress)?;
    persist_projection_decisions(conn, &input.files, &decisions, sid, progress)?;
    emit_progress(
        progress,
        sid,
        ProjectionStep::Done,
        100.0,
        input.files.len() as i64,
        input.files.len() as i64,
    );
    Ok(build_summary(sid, &input.files, &decisions, input.obsolete_days, now))
}

pub fn build_summary_from(input: &ProjectionInput, decisions: &[Decision], session_id: i64) -> ProjectionSummary {
    build_summary(session_id, &input.files, decisions, input.obsolete_days, Utc::now())
}

fn build_summary(session_id: i64, files: &[ProjectionFileRow], decisions: &[Decision], obsolete_days: i64, now: DateTime<Utc>) -> ProjectionSummary {
    let mut sites: HashMap<&str, ProjectionSiteSummary> = HashMap::new();
    let mut totals: HashMap<ProjectionAction, Tally> = HashMap::new();
    let mut unverified_duplicates = 0;
    for (file, d) in files.iter().zip(decisions) {
        totals.entry(d.action).or_default().add(file.size_bytes);
        unverified_duplicates += i64::from(d.note.is_some());
        if let Some(site) = d.site.as_deref() {
            let entry = sites.entry(site).or_insert_with(|| ProjectionSiteSummary { target_site: site.to_string(), ..Default::default() });
            entry.files += 1;
            entry.bytes += file.size_bytes;
            entry.confidential += i64::from(file.sensitivity_level == SensitivityLevel::Confidential);
            entry.restricted += i64::from(file.sensitivity_level == SensitivityLevel::Restricted);
        }
    }
    let mut sites: Vec<ProjectionSiteSummary> = sites.into_values().collect();
    sites.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.target_site.cmp(&b.target_site)));
    let total = |action| totals.get(&action).copied().unwrap_or_default();
    ProjectionSummary {
        session_id,
        generated_at: now,
        sites,
        migrate: total(ProjectionAction::Migrate),
        arbitrate: total(ProjectionAction::Arbitrate),
        separate: total(ProjectionAction::Separate),
        classify: total(ProjectionAction::Classify),
        examine: total(ProjectionAction::Examine),
        duplicate: total(ProjectionAction::Duplicate),
        empty: total(ProjectionAction::Empty),
        unverified_duplicates,
        obsolete_threshold_days: obsolete_days,
    }
}

/// Explication d'une ligne du CSV, en toutes lettres.
fn explain(row: &db::TargetMigrationRow, action: Option<ProjectionAction>) -> String {
    let data = row.projection_reason.as_deref().unwrap_or_default();
    let mut text = match action {
        Some(ProjectionAction::Migrate) => format!("Règle {data}"),
        Some(ProjectionAction::Arbitrate) => format!("Destination à choisir ; repéré par {}", crate::dlp_scanner::reason_labels(data)),
        Some(ProjectionAction::Separate) => file_types::describe(data).unwrap_or_default().to_string(),
        Some(ProjectionAction::Classify) => "Aucune règle ne correspond".to_string(),
        Some(ProjectionAction::Examine) => format!("Dernière modification le {data} ; vérifier la durée de conservation"),
        Some(ProjectionAction::Duplicate) => format!("Copie identique de {data}"),
        Some(ProjectionAction::Empty) => String::new(),
        None => "Plan non calculé".to_string(),
    };
    match row.projection_note.as_deref() {
        Some(NOTE_TOO_LARGE) => text.push_str(" ; doublon possible : même taille, même début et même fin, contenu non lu en entier (plus de 100 Mo)"),
        Some(NOTE_UNREADABLE) => text.push_str(" ; doublon possible, non comparé (fichier illisible)"),
        _ => {}
    }
    text
}

/// Plan au format CSV : UTF-8 avec BOM et point-virgule, qu'Excel en français
/// répartit en colonnes à l'ouverture.
pub fn build_target_migration_csv(rows: &[db::TargetMigrationRow]) -> String {
    let mut out = String::from("\u{FEFF}chemin_source;proposition;site_propose;bibliotheque;chemin_propose;sensibilite;explication;decision;destination_retenue;responsable;commentaire;decide_le\r\n");
    for row in rows {
        let action = row.projection_action.as_deref().and_then(ProjectionAction::parse);
        let decided = crate::audit_export::decision_fields(row.decision.as_ref());
        out.push_str(&crate::audit_export::csv_line(&[
            &row.relative_path,
            action.map_or("", ProjectionAction::label),
            row.projected_site.as_deref().unwrap_or_default(),
            row.projected_library.as_deref().unwrap_or_default(),
            row.projected_path.as_deref().unwrap_or_default(),
            crate::audit_export::sensitivity_label(&row.sensitivity_level),
            &explain(row, action),
            &decided[0],
            &decided[1],
            &decided[2],
            &decided[3],
            &decided[4],
        ]));
    }
    out
}

/// Écrit le plan d'une analyse et retourne le nombre de lignes de données.
pub fn export_target_migration_csv_to_file(conn: &Connection, session_id: i64, output_path: &Path) -> Result<usize, String> {
    let rows = db::get_target_migration_rows(conn, session_id, None).map_err(|e| format!("Lecture du plan impossible : {e}"))?;
    std::fs::write(output_path, build_target_migration_csv(&rows))
        .map_err(|e| format!("Écriture impossible ({}) : {e}", output_path.display()))?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn() -> (Connection, i64) {
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "Plan", r"C:\src_test").unwrap();
        (conn, sid)
    }

    fn insert_file(conn: &Connection, sid: i64, rel: &str, size: i64, days_ago: i64, level: SensitivityLevel, reasons: Option<&str>) {
        let modified = (Utc::now() - chrono::Duration::days(days_ago)).to_rfc3339();
        conn.execute(
            "INSERT INTO scanned_files (session_id, relative_path, name, size_bytes, created_at, modified_at, attributes, sensitivity_level, sensitivity_reasons) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 0, ?6, ?7)",
            rusqlite::params![sid, rel, rel.rsplit('/').next(), size, modified, level.as_str(), reasons],
        )
        .unwrap();
    }

    fn internal(conn: &Connection, sid: i64, rel: &str) {
        insert_file(conn, sid, rel, 1000 + rel.len() as i64, 10, SensitivityLevel::Internal, None);
    }

    fn row(conn: &Connection, rel: &str) -> db::TargetMigrationRow {
        db::get_target_migration_rows(conn, 1, None).unwrap().into_iter().find(|r| r.relative_path == rel).unwrap()
    }

    fn proposal(conn: &Connection, rel: &str) -> (String, Option<String>, Option<String>) {
        let r = row(conn, rel);
        (r.projection_action.unwrap(), r.projected_site, r.projected_path)
    }

    fn project(conn: &Connection, sid: i64) -> ProjectionSummary {
        project_session_to_target(conn, &sid.to_string()).unwrap()
    }

    fn at(site: &str, path: &str) -> (String, Option<String>, Option<String>) {
        ("migrate".into(), Some(site.into()), Some(path.into()))
    }

    fn no_target(action: &str) -> (String, Option<String>, Option<String>) {
        (action.into(), None, None)
    }

    #[test]
    fn arborescence_conservee_en_entier() {
        let (conn, sid) = test_conn();
        for rel in ["Service A/2024/Urbanisme/plan.pdf", "Service B/2024/Urbanisme/plan.pdf", "01_Travail/Médiathèque/Prog.pdf", "Médiathèque/Prog.pdf"] {
            internal(&conn, sid, rel);
        }
        let summary = project(&conn, sid);
        // Les deux « 2024/Urbanisme » ne se mélangent plus.
        assert_eq!(proposal(&conn, "Service A/2024/Urbanisme/plan.pdf"), at("SITE-URBANISME", "Service A/2024/Urbanisme/plan.pdf"));
        assert_eq!(proposal(&conn, "Service B/2024/Urbanisme/plan.pdf"), at("SITE-URBANISME", "Service B/2024/Urbanisme/plan.pdf"));
        // Sous-pôle déduit du dossier, sans répétition s'il est déjà en tête.
        assert_eq!(proposal(&conn, "01_Travail/Médiathèque/Prog.pdf"), at("SITE-ENFANCE-JEUNESSE-CULTURE", "Médiathèque/01_Travail/Médiathèque/Prog.pdf"));
        assert_eq!(proposal(&conn, "Médiathèque/Prog.pdf"), at("SITE-ENFANCE-JEUNESSE-CULTURE", "Médiathèque/Prog.pdf"));
        assert_eq!((summary.migrate.files, summary.sites.len()), (4, 2));
    }

    #[test]
    fn noms_corriges_dans_le_plan() {
        let (conn, sid) = test_conn();
        internal(&conn, sid, "Urbanisme/ plan : v1.pdf");
        internal(&conn, sid, "Urbanisme/plan _ v1.pdf");
        project(&conn, sid);
        assert_eq!(proposal(&conn, "Urbanisme/plan _ v1.pdf").2.as_deref(), Some("Urbanisme/plan _ v1.pdf"));
        assert_eq!(proposal(&conn, "Urbanisme/ plan : v1.pdf").2.as_deref(), Some("Urbanisme/plan _ v1_1.pdf"));
    }

    #[test]
    fn sante_et_restreint_a_arbitrer() {
        let (conn, sid) = test_conn();
        let restricted = SensitivityLevel::Restricted;
        insert_file(&conn, sid, "RH/arret maladie Dupont.pdf", 10, 1, restricted, Some("nir;sante:arret maladie"));
        insert_file(&conn, sid, "CIAS/dossier social Durand.pdf", 11, 3000, restricted, Some("sante:dossier social"));
        insert_file(&conn, sid, "Compta/liste.csv", 12, 1, restricted, Some("nir"));
        let summary = project(&conn, sid);
        for rel in ["RH/arret maladie Dupont.pdf", "CIAS/dossier social Durand.pdf", "Compta/liste.csv"] {
            assert_eq!(proposal(&conn, rel), no_target("arbitrate"), "{rel}");
        }
        assert_eq!((summary.arbitrate.files, summary.migrate.files, summary.sites.len()), (3, 0, 0));

        // Une règle prévue pour le restreint est un choix explicite, sauf pour la santé.
        conn.execute("UPDATE classification_rules SET required_sensitivity = 'restricted' WHERE target_site IN ('SITE-COMPTA', 'SITE-RH')", []).unwrap();
        project(&conn, sid);
        assert_eq!(proposal(&conn, "Compta/liste.csv"), at("SITE-COMPTA", "Compta/liste.csv"));
        assert_eq!(proposal(&conn, "RH/arret maladie Dupont.pdf"), no_target("arbitrate"));
    }

    #[test]
    fn bulletin_de_paie_vers_les_rh() {
        let (conn, sid) = test_conn();
        insert_file(&conn, sid, "Divers/bulletin_de_paie.pdf", 10, 1, SensitivityLevel::Confidential, Some("rh:bulletin de paie"));
        let summary = project(&conn, sid);
        assert_eq!(proposal(&conn, "Divers/bulletin_de_paie.pdf"), at("SITE-RH", "Divers/bulletin_de_paie.pdf"));
        assert_eq!(summary.sites[0].confidential, 1);
    }

    #[test]
    fn sensibilite_minimale_et_choix_de_la_regle() {
        let rule = |id, name: &str, priority, keywords: &str, required: Option<&str>| ClassificationRule {
            id, name: name.into(), priority, keywords: keywords.into(), required_sensitivity: required.map(str::to_string),
            target_site: name.into(), target_library: "Documents".into(), target_subfolder: None, enabled: true,
        };
        let rules = [rule(1, "A", 10, "budget", Some("confidential")), rule(2, "B", 20, "budget", None), rule(3, "C", 30, "budget;eau", None)];
        let name = |path: &str, level| best_rule_match(&rules, path, level).map(|m| m.rule.name.as_str());
        // À égalité, la priorité départage ; sinon le nombre de mots-clés l'emporte.
        assert_eq!(name("Budget/x.pdf", SensitivityLevel::Confidential), Some("A"));
        assert_eq!(name("Budget/x.pdf", SensitivityLevel::Internal), Some("B"));
        assert_eq!(name("Eau/budget.pdf", SensitivityLevel::Confidential), Some("C"));
        assert_eq!(name("Budget/x.pdf", SensitivityLevel::Restricted), None);
    }

    #[test]
    fn ancien_vide_et_non_reconnu_sans_destination() {
        let (conn, sid) = test_conn();
        insert_file(&conn, sid, "Urbanisme/vieux.pdf", 700, 3000, SensitivityLevel::Internal, None);
        insert_file(&conn, sid, "Urbanisme/vide.txt", 0, 10, SensitivityLevel::Internal, None);
        insert_file(&conn, sid, "Urbanisme/~$temp.doc", 120, 10, SensitivityLevel::Internal, None);
        // « tableau » contient « eau », mais ne relève pas du pôle technique.
        internal(&conn, sid, "X/Tableau.xlsx");
        let summary = project(&conn, sid);
        assert_eq!(proposal(&conn, "Urbanisme/vieux.pdf"), no_target("examine"));
        assert_eq!(proposal(&conn, "Urbanisme/vide.txt"), no_target("empty"));
        assert_eq!(proposal(&conn, "Urbanisme/~$temp.doc"), no_target("empty"));
        assert_eq!(proposal(&conn, "X/Tableau.xlsx"), no_target("classify"));
        assert_eq!((summary.examine.files, summary.empty.files, summary.classify.files, summary.migrate.files), (1, 2, 1, 0));
    }

    #[test]
    fn doublons_confirmes_par_le_contenu() {
        let dir = tempfile::tempdir().unwrap();
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "Plan", dir.path().to_str().unwrap()).unwrap();
        for (folder, byte) in [("Communication", 7u8), ("Communication/copie", 7), ("Communication/autre", 8)] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
            std::fs::write(dir.path().join(folder).join("Rapport.pdf"), [byte; 64]).unwrap();
            insert_file(&conn, sid, &format!("{folder}/Rapport.pdf"), 64, 30, SensitivityLevel::Internal, None);
        }
        // Même nom, même taille, mais illisibles : rien ne prouve un doublon.
        for folder in ["Tourisme/a", "Tourisme/b"] {
            insert_file(&conn, sid, &format!("{folder}/absent.pdf"), 99, 1, SensitivityLevel::Internal, None);
        }
        let summary = project(&conn, sid);
        let copy = row(&conn, "Communication/copie/Rapport.pdf");
        assert_eq!((copy.projection_action.as_deref(), copy.projection_reason.as_deref()), (Some("duplicate"), Some("Communication/Rapport.pdf")));
        assert_eq!(proposal(&conn, "Communication/autre/Rapport.pdf").0, "migrate");
        assert_eq!(proposal(&conn, "Tourisme/a/absent.pdf").0, "migrate");
        assert_eq!((summary.duplicate.files, summary.unverified_duplicates), (1, 2));
        // Rejouable : même résultat.
        assert_eq!(project(&conn, sid).migrate, summary.migrate);
    }

    #[test]
    fn copie_renommee_et_seuil_regle() {
        let dir = tempfile::tempdir().unwrap();
        let conn = db::init_db(":memory:").unwrap();
        let sid = db::create_session(&conn, "Plan", dir.path().to_str().unwrap()).unwrap();
        std::fs::create_dir_all(dir.path().join("Tourisme")).unwrap();
        for name in ["Tourisme/Rapport annuel.pdf", "Tourisme/Rapport (2).pdf"] {
            std::fs::write(dir.path().join(name), [7u8; 64]).unwrap();
            insert_file(&conn, sid, name, 64, 400, SensitivityLevel::Internal, None);
        }
        project(&conn, sid);
        // L'original est retenu, même si le nom de la copie est plus court.
        assert_eq!(row(&conn, "Tourisme/Rapport (2).pdf").projection_reason.as_deref(), Some("Tourisme/Rapport annuel.pdf"));
        assert_eq!(proposal(&conn, "Tourisme/Rapport annuel.pdf").0, "migrate");

        db::set_obsolete_years(&conn, 1).unwrap();
        let summary = project(&conn, sid);
        assert_eq!((summary.examine.files, summary.obsolete_threshold_days), (2, 365));
    }

    #[test]
    fn types_inadaptes_a_part() {
        let (conn, sid) = test_conn();
        for rel in ["Compta/suivi.accdb", "Urbanisme/plan.dwg"] {
            internal(&conn, sid, rel);
        }
        insert_file(&conn, sid, "CIAS/usagers.mdb", 50, 1, SensitivityLevel::Restricted, Some("nir"));
        project(&conn, sid);
        assert_eq!(proposal(&conn, "Compta/suivi.accdb"), no_target("separate"));
        assert_eq!(proposal(&conn, "Urbanisme/plan.dwg").0, "migrate");
        assert_eq!(proposal(&conn, "CIAS/usagers.mdb"), no_target("arbitrate"));
    }

    #[test]
    fn dossiers_exclus_du_plan() {
        let (conn, sid) = test_conn();
        internal(&conn, sid, "Urbanisme");
        conn.execute("UPDATE scanned_files SET attributes = 16", []).unwrap();
        internal(&conn, sid, "Urbanisme/plan.pdf");
        assert_eq!(project(&conn, sid).migrate.files, 1);
    }

    #[test]
    fn progression_et_persistance() {
        let (conn, sid) = test_conn();
        let total = PERSIST_CHUNK + 1;
        for i in 0..total {
            insert_file(&conn, sid, &format!("Divers/Fichier_{i:04}.dat"), 1000 + i as i64, 10, SensitivityLevel::Internal, None);
        }
        let events = std::sync::Mutex::new(Vec::<ProjectionProgress>::new());
        let cb = |p: ProjectionProgress| events.lock().unwrap().push(p);
        project_session_to_target_with_progress(&conn, &sid.to_string(), Some(&cb)).unwrap();
        let persisted: i64 = conn.query_row("SELECT COUNT(*) FROM scanned_files WHERE projection_action IS NOT NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(persisted, total as i64);
        let ev = events.into_inner().unwrap();
        assert!(ev.windows(2).all(|w| w[1].percent >= w[0].percent), "pourcentages monotones");
        assert!(ev.last().unwrap().finished);
    }

    #[test]
    fn csv_lisible_dans_excel() {
        let (conn, sid) = test_conn();
        internal(&conn, sid, "Urbanisme/plan; v2.pdf");
        insert_file(&conn, sid, "CIAS/x.pdf", 11, 1, SensitivityLevel::Restricted, Some("nir;sante:rqth"));
        project(&conn, sid);
        let csv = build_target_migration_csv(&db::get_target_migration_rows(&conn, sid, None).unwrap());
        let lines: Vec<&str> = csv.trim_start_matches('\u{FEFF}').lines().collect();
        assert_eq!(lines[1], "CIAS/x.pdf;À arbitrer;;;;Restreint;\"Destination à choisir ; repéré par Numéro de sécurité sociale, Santé ou social : rqth\";;;;;");
        assert!(lines[2].starts_with("\"Urbanisme/plan; v2.pdf\";Migrer;SITE-URBANISME;Documents;"));
        // Liste d'une seule catégorie, pour l'interface.
        assert_eq!(db::get_target_migration_rows(&conn, sid, Some("arbitrate")).unwrap().len(), 1);
    }
}
