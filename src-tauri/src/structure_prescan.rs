//! Module de pré-analyse structurelle des dossiers (v1.2.2).
//!
//! Parcourt **uniquement** l'arborescence des répertoires (`WalkDir`,
//! dossiers jamais fichiers) sans ouvrir ni lire le contenu d'aucun
//! fichier : seule la métadonnée de dossier (`modified`) est lue. La
//! fonction est synchrone et bloquante (à appeler via `spawn_blocking`
//! côté `lib.rs`) et vérifie le drapeau d'annulation partagé
//! (`Arc<AtomicBool>`) à chaque itération.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::text_match::fold;

/// Une entrée de dossier analysée par la pré-analyse structurelle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrescanEntry {
    /// Chemin relatif du dossier depuis la racine pré-analysée (`/` séparateurs,
    /// `""` pour la racine elle-même).
    pub rel_path: String,
    /// Profondeur relative (racine = 0, ses sous-dossiers directs = 1, …).
    pub depth: i64,
    /// Nombre de sous-dossiers directs (enfants immédiats) de ce dossier.
    pub direct_dir_count: usize,
    /// Date de dernière modification du dossier (métadonnée, aucun contenu lu).
    pub modified_at: Option<DateTime<Utc>>,
}

/// Résultats complets de la pré-analyse structurelle d'un arbre de dossiers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrescanResults {
    /// Tous les dossiers rencontrés (racine incluse, profondeur 0).
    pub entries: Vec<PrescanEntry>,
    /// Doublons **soupçonnés** : même nom de base normalisé (minuscules,
    /// accents retirés via `projector::fold`) trouvé à plusieurs endroits
    /// de l'arbre. Clé = nom normalisé, valeur = chemins relatifs concernés.
    pub potential_duplicates: Vec<(String, Vec<String>)>,
    /// Dossiers dormants : non modifiés depuis ≥ 5 ans.
    pub dormant_folders: Vec<PrescanEntry>,
    /// Dossiers anciens : non modifiés depuis ≥ 3 ans (inclut les dormants).
    pub old_folders: Vec<PrescanEntry>,
    /// Dossiers trop profonds (`depth >= 5`).
    pub deep_trees: Vec<PrescanEntry>,
    /// Dossiers fourre-tout : (entrée, catégorie normalisée détectée).
    pub fourre_tout_folders: Vec<(PrescanEntry, String)>,
    /// Nombre total de dossiers visités (racine incluse).
    pub total_dirs: u64,
}

/// Catégories fourre-tout (normalisées : minuscules, sans accents).
const CATCHALL_CATEGORIES: &[&str] = &[
    "divers",
    "vrac",
    "a trier",
    "nouveau dossier",
    "sauvegarde",
    "archives",
    "old",
];

/// Seuil « trop profond » : profondeur relative ≥ 5.
pub const DEEP_DEPTH_THRESHOLD: i64 = 5;
/// Seuil « ancien » : non modifié depuis ≥ 3 ans.
pub const OLD_YEARS: i64 = 3;
/// Seuil « dormant » : non modifié depuis ≥ 5 ans.
pub const DORMANT_YEARS: i64 = 5;

/// Détecte si un nom de dossier (nom de base) correspond à une catégorie
/// fourre-tout. Comparaison sur le nom normalisé (`fold` : minuscules,
/// accents retirés) : égalité ou préfixe suivi d'un séparateur/non-lettre
/// (ex. `Divers`, `Archives 2024`, `Vrac-2023`).
fn is_catchall_name(name: &str) -> Option<&'static str> {
    let folded = fold(name.trim());
    for &cat in CATCHALL_CATEGORIES {
        if folded == cat {
            return Some(cat);
        }
        if let Some(rest) = folded.strip_prefix(cat)
            && !rest.is_empty()
            && !rest.chars().next().is_some_and(|c| c.is_alphanumeric())
        {
            return Some(cat);
        }
    }
    None
}

/// Pré-analyse structurelle d'un dossier racine (dossiers uniquement).
///
/// Ne lit jamais le contenu des fichiers : `WalkDir` énumère les entrées,
/// seules les métadonnées des dossiers (`modified`) sont consultées.
/// `cancel` est le drapeau d'annulation partagé (`AppState.cancel_scan`) :
/// dès qu'il passe à `true`, la fonction retourne une erreur d'annulation.
pub fn prescan_folder_structure(
    root_path: &Path,
    cancel: &Arc<AtomicBool>,
) -> Result<PrescanResults, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Pré-analyse annulée par l'utilisateur.".to_string());
    }

    let root = root_path.to_path_buf();
    let now = Utc::now();
    let old_cutoff = now - Duration::days(OLD_YEARS * 365);
    let dormant_cutoff = now - Duration::days(DORMANT_YEARS * 365);

    // Première passe : collecte des dossiers (chemin relatif, profondeur,
    // nom de base, date de modification). Annulation vérifiée à chaque entrée.
    let mut raw: Vec<(String, i64, String, Option<DateTime<Utc>>)> = Vec::new();
    // Dossiers cachés (`.git`…) ignorés, comme lors du scan.
    let visible = |e: &walkdir::DirEntry| {
        e.depth() == 0 || !crate::smb_scanner::is_hidden_entry(&e.file_name().to_string_lossy(), e.metadata().ok().as_ref())
    };
    for entry in WalkDir::new(&root).into_iter().filter_entry(visible) {
        if cancel.load(Ordering::Relaxed) {
            return Err("Pré-analyse annulée par l'utilisateur.".to_string());
        }
        let Ok(entry) = entry else { continue };
        let Ok(metadata) = entry.metadata() else { continue };
        if !metadata.is_dir() {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(&root)
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|_| path.to_path_buf());
        let rel_str = rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let depth = if rel_str.is_empty() {
            0
        } else {
            rel_str.matches('/').count() as i64 + 1
        };
        let base_name = rel
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Vraie date de modification du dossier (conversion SystemTime -> UTC,
        // même helper que `smb_scanner::to_utc`).
        let modified_at = metadata.modified().ok().map(DateTime::from);
        raw.push((rel_str, depth, base_name, modified_at));
    }

    // Ensemble des chemins relatifs (pour le comptage des sous-dossiers directs).
    let all_paths: HashSet<&str> = raw.iter().map(|(p, _, _, _)| p.as_str()).collect();

    let mut entries: Vec<PrescanEntry> = Vec::with_capacity(raw.len());
    let mut dormant_folders: Vec<PrescanEntry> = Vec::new();
    let mut old_folders: Vec<PrescanEntry> = Vec::new();
    let mut deep_trees: Vec<PrescanEntry> = Vec::new();
    let mut fourre_tout_folders: Vec<(PrescanEntry, String)> = Vec::new();
    // Doublons soupçonnés par nom de base normalisé (minuscules + sans accents).
    let mut by_normalized_name: HashMap<String, Vec<String>> = HashMap::new();

    for (rel_str, depth, base_name, modified_at) in &raw {
        // Sous-dossiers directs : enfants à profondeur +1 dont le parent est ce dossier.
        let parent_prefix = if rel_str.is_empty() {
            String::new()
        } else {
            format!("{rel_str}/")
        };
        let direct_dir_count = all_paths
            .iter()
            .filter(|p| {
                let p = **p;
                if parent_prefix.is_empty() {
                    // Racine : enfants directs = chemins à un seul segment.
                    !p.is_empty() && !p.contains('/')
                } else if let Some(rest) = p.strip_prefix(parent_prefix.as_str()) {
                    !rest.is_empty() && !rest.contains('/')
                } else {
                    false
                }
            })
            .count();

        let entry_data = PrescanEntry {
            rel_path: rel_str.clone(),
            depth: *depth,
            direct_dir_count,
            modified_at: *modified_at,
        };

        if let Some(mtime) = modified_at {
            if *mtime < dormant_cutoff {
                dormant_folders.push(entry_data.clone());
                old_folders.push(entry_data.clone());
            } else if *mtime < old_cutoff {
                old_folders.push(entry_data.clone());
            }
        }

        if *depth >= DEEP_DEPTH_THRESHOLD {
            deep_trees.push(entry_data.clone());
        }

        if let Some(cat) = is_catchall_name(base_name) {
            fourre_tout_folders.push((entry_data.clone(), cat.to_string()));
        }

        if !base_name.is_empty() {
            by_normalized_name
                .entry(fold(base_name))
                .or_default()
                .push(rel_str.clone());
        }

        entries.push(entry_data);
    }

    let mut potential_duplicates: Vec<(String, Vec<String>)> = by_normalized_name
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .map(|(name, mut paths)| {
            paths.sort();
            (name, paths)
        })
        .collect();
    potential_duplicates.sort_by(|a, b| a.0.cmp(&b.0));

    let total_dirs = entries.len() as u64;

    Ok(PrescanResults {
        entries,
        potential_duplicates,
        dormant_folders,
        old_folders,
        deep_trees,
        fourre_tout_folders,
        total_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_dir(root: &Path, rel: &str) -> std::path::PathBuf {
        let p = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn prescan_detecte_profondeur_et_fourre_tout_et_doublons() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_dir(root, "Divers");
        write_dir(root, "RH/Divers");
        write_dir(root, "a/b/c/d/e/f");
        write_dir(root, "Standard");
        let cancel = Arc::new(AtomicBool::new(false));
        let results = prescan_folder_structure(root, &cancel).unwrap();

        // Racine incluse + Divers, RH, RH/Divers, a..f (6), Standard = 11 entrées.
        assert_eq!(results.total_dirs, 11);
        assert!(results.entries.iter().any(|e| e.rel_path.is_empty() && e.depth == 0));
        // Profond : a/b/c/d/e/f -> profondeur 6 >= 5.
        assert!(results.deep_trees.iter().any(|e| e.rel_path == "a/b/c/d/e/f"));
        // Fourre-tout sur le nom de base (Divers racine + RH/Divers).
        assert!(results
            .fourre_tout_folders
            .iter()
            .any(|(e, c)| e.rel_path == "Divers" && c == "divers"));
        assert!(results
            .fourre_tout_folders
            .iter()
            .any(|(e, c)| e.rel_path == "RH/Divers" && c == "divers"));
        // Doublon soupçonné : deux dossiers nommés « Divers » (normalisé).
        assert!(results
            .potential_duplicates
            .iter()
            .any(|(name, paths)| name == "divers" && paths.len() == 2));
        // Dossiers récents : ni dormants ni anciens.
        assert!(results.dormant_folders.is_empty());
        assert!(results.old_folders.is_empty());
        // Comptage des sous-dossiers directs de la racine : Divers, RH, a, Standard = 4.
        let root_entry = results.entries.iter().find(|e| e.rel_path.is_empty()).unwrap();
        assert_eq!(root_entry.direct_dir_count, 4);
        // Dates réelles présentes (pas de faux « maintenant » systématique :
        // la date doit être <= now et récente).
        let divers = results.entries.iter().find(|e| e.rel_path == "Divers").unwrap();
        let mtime = divers.modified_at.expect("date de modification présente");
        let age = (Utc::now() - mtime).num_seconds();
        assert!((0..3600).contains(&age), "mtime récente attendue, age={age}s");
    }

    #[test]
    fn prescan_annulee_via_drapeau_partage() {
        let dir = tempfile::tempdir().unwrap();
        write_dir(dir.path(), "Divers");
        let cancel = Arc::new(AtomicBool::new(true));
        let err = prescan_folder_structure(dir.path(), &cancel).unwrap_err();
        assert!(err.contains("annulée"), "erreur d'annulation attendue, reçu : {err}");
    }

    #[test]
    fn prescan_normalise_accents_et_casse_pour_doublons() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_dir(root, "Médiathèque");
        write_dir(root, "Archive/MEDIATHEQUE");
        let cancel = Arc::new(AtomicBool::new(false));
        let results = prescan_folder_structure(root, &cancel).unwrap();
        assert!(results
            .potential_duplicates
            .iter()
            .any(|(name, paths)| name == "mediatheque" && paths.len() == 2));
    }

    #[test]
    fn prescan_ignore_les_fichiers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_dir(root, "Dossiers");
        fs::write(root.join("Dossiers/fichier.txt"), b"contenu").unwrap();
        fs::write(root.join("racine.txt"), b"x").unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let results = prescan_folder_structure(root, &cancel).unwrap();
        // Racine + Dossiers uniquement : aucun fichier dans les résultats.
        assert_eq!(results.total_dirs, 2);
        assert!(results.entries.iter().all(|e| !e.rel_path.ends_with(".txt")));
    }
}
