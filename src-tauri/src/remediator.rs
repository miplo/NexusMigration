//! Moteur de remédiation (Lot 2) — CDC §2 Module 3 : remplacement des
//! caractères interdits par `_`, suppression des espaces/points finaux,
//! préfixage des noms réservés et troncature préservant l'extension et les
//! dossiers. Les noms réservés et limites sont ceux de `sharepoint_audit`.
//! Chemins cibles uniques au sein d'une session (suffixe `_1`, `_2`, …
//! avant l'extension, comparaisons insensibles à la casse).
//!
//! `RenameRule` (table `rename_rules`) : seules les règles littérales
//! (`is_regex = false`) sont appliquées, dans l'ordre `priority, id` ;
//! les règles regex sont ignorées faute de dépendance `regex` au Lot 2.

use std::collections::{HashMap, HashSet};

use crate::db::RenameRule;
use crate::sharepoint_audit::{
    is_reserved_name, MAX_SEGMENT_LENGTH, SHAREPOINT_MAX_PATH, TARGET_PREFIX_RESERVE, VTI,
};

/// Longueur maximale d'un chemin cible, hors site et bibliothèque.
pub const MAX_PATH_LENGTH: usize = SHAREPOINT_MAX_PATH - TARGET_PREFIX_RESERVE;
/// Longueur minimale conservée au nom d'un fichier avant de raccourcir ses dossiers.
const MIN_FILE_STEM: usize = 8;

/// Les 9 caractères officiellement interdits par Microsoft SharePoint Online
/// (`&`, `#`, `%`, `{`, `}` sont autorisés) + caractères de contrôle.
/// Les séparateurs `/` et `\` sont gérés en amont (découpage en segments).
fn is_forbidden(c: char) -> bool {
    matches!(c, '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|') || c.is_control()
}

/// Découpe un chemin relatif en segments sur `/` ou `\` (segments vides ignorés).
pub fn split_segments(relative_path: &str) -> Vec<String> {
    relative_path
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Applique les `RenameRule` littérales activées (priorité croissante, déjà triées).
fn apply_literal_rules(segment: &str, rules: &[RenameRule]) -> String {
    let mut out = segment.to_string();
    for rule in rules.iter().filter(|r| r.enabled && !r.is_regex) {
        if !rule.pattern.is_empty() {
            out = out.replace(&rule.pattern, &rule.replacement);
        }
    }
    out
}

/// Nettoie UN segment : règles littérales → interdits en `_` → espaces de
/// début, espaces/points de fin → vide = `_` → préfixe `_` si nom réservé.
/// `at_root` : élément à la racine, où `forms` est également interdit.
pub fn sanitize_segment(segment: &str, rules: &[RenameRule], at_root: bool) -> String {
    let with_rules = apply_literal_rules(segment, rules);
    let replaced: String = with_rules
        .chars()
        .map(|c| if is_forbidden(c) { '_' } else { c })
        .collect();
    let trimmed = replaced.trim_start_matches(' ').trim_end_matches([' ', '.']);
    let mut base = if trimmed.is_empty() { "_".to_string() } else { trimmed.to_string() };
    // `_vti_` est interdit où qu'il soit : un préfixe ne suffirait pas.
    // `to_ascii_lowercase` conserve les positions d'octets.
    while let Some(pos) = base.to_ascii_lowercase().find(VTI) {
        base.replace_range(pos + VTI.len() - 1..pos + VTI.len(), "-");
    }
    if is_reserved_name(&base, at_root) {
        base.insert(0, '_');
    }
    shorten_name(&base, MAX_SEGMENT_LENGTH)
}

/// Sépare radical et extension (point inclus). Une « extension » de plus de
/// 20 caractères n'en est pas une.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(pos) if pos > 0 && pos + 1 < name.len() && name[pos..].chars().count() <= 20 => {
            name.split_at(pos)
        }
        _ => (name, ""),
    }
}

/// Raccourcit un nom à `max` caractères en préservant son extension.
fn shorten_name(name: &str, max: usize) -> String {
    if name.chars().count() <= max {
        return name.to_string();
    }
    let (stem, ext) = split_extension(name);
    let ext_len = ext.chars().count();
    let (stem, ext, room) = if max > ext_len { (stem, ext, max - ext_len) } else { (name, "", max.max(1)) };
    let kept: String = stem.chars().take(room).collect();
    let kept = kept.trim_end_matches([' ', '.']);
    format!("{}{ext}", if kept.is_empty() { "_" } else { kept })
}

/// Raccourcit un chemin (segments joints par `/`) à `max_len` caractères.
///
/// Le nom du fichier est réduit en premier, extension préservée. S'il ne
/// restait plus assez de place, les noms de dossiers les plus longs le sont
/// ensuite. Aucun dossier n'est supprimé : le fichier ne change pas de place.
pub fn truncate_path(path: &str, max_len: usize) -> String {
    if path.chars().count() <= max_len {
        return path.to_string();
    }
    let mut dirs = split_segments(path);
    let Some(file) = dirs.pop() else {
        return String::new();
    };
    let dirs_len = |dirs: &[String]| dirs.iter().map(|d| d.chars().count() + 1).sum::<usize>();
    let minimum_file = split_extension(&file).1.chars().count() + MIN_FILE_STEM;
    if dirs_len(&dirs) + minimum_file.min(file.chars().count()) > max_len {
        let budget = max_len.saturating_sub(minimum_file.max(max_len.min(60) / 2));
        while dirs_len(&dirs) > budget {
            let Some(longest) = dirs.iter_mut().max_by_key(|d| d.chars().count()) else { break };
            if longest.chars().count() <= 1 {
                break;
            }
            longest.pop();
        }
        for d in &mut dirs {
            let trimmed = d.trim_end_matches([' ', '.']);
            *d = if trimmed.is_empty() { "_".to_string() } else { trimmed.to_string() };
        }
    }
    let file = shorten_name(&file, max_len.saturating_sub(dirs_len(&dirs)).max(1));
    dirs.push(file);
    dirs.join("/")
}

/// Insère le suffixe `_n` avant l'extension du dernier segment
/// (`a/b.pdf` → `a/b_1.pdf`), en raccourcissant le radical si nécessaire.
pub fn apply_collision_suffix(path: &str, n: u32) -> String {
    let mut segments = split_segments(path);
    let Some(last) = segments.pop() else {
        return path.to_string();
    };
    let (stem, ext) = split_extension(&last);
    let suffix = format!("_{n}{ext}");
    let dirs_len: usize = segments.iter().map(|d| d.chars().count() + 1).sum();
    let room = MAX_PATH_LENGTH
        .saturating_sub(dirs_len)
        .min(MAX_SEGMENT_LENGTH)
        .saturating_sub(suffix.chars().count())
        .max(1);
    let kept: String = stem.chars().take(room).collect();
    let kept = kept.trim_end_matches([' ', '.']);
    segments.push(format!("{}{suffix}", if kept.is_empty() { "_" } else { kept }));
    segments.join("/")
}

/// Nettoie chaque segment d'un chemin, puis le raccourcit si besoin (sans
/// résolution des collisions : voir [`plan_renames`]).
#[cfg(test)]
fn sanitize_path(relative_path: &str, rules: &[RenameRule]) -> String {
    let segments: Vec<String> = split_segments(relative_path)
        .iter()
        .enumerate()
        .map(|(i, s)| sanitize_segment(s, rules, i == 0))
        .collect();
    if segments.is_empty() {
        return "_".to_string();
    }
    truncate_path(&segments.join("/"), MAX_PATH_LENGTH)
}

/// Élément scanné soumis au plan de renommage.
#[derive(Debug, Clone)]
pub struct PlanEntry {
    pub relative_path: String,
    pub is_dir: bool,
}

/// Calcule le chemin cible de **tous** les éléments d'une session, dans
/// l'ordre reçu.
///
/// Les dossiers sont traités avant leur contenu, qui hérite de leur nouveau
/// nom. Les éléments déjà conformes gardent leur nom : c'est l'autre fichier
/// qui reçoit un suffixe, comparaison insensible à la casse.
pub fn plan_renames(entries: &[PlanEntry], rules: &[RenameRule]) -> Vec<String> {
    let split: Vec<Vec<String>> = entries.iter().map(|e| split_segments(&e.relative_path)).collect();
    let own_name = |i: usize| -> String {
        split[i].last().map_or_else(|| "_".to_string(), |n| sanitize_segment(n, rules, split[i].len() == 1))
    };
    let mut order: Vec<(usize, bool, usize)> = (0..entries.len())
        .map(|i| (split[i].len(), split[i].last().is_none_or(|n| *n != own_name(i)), i))
        .collect();
    order.sort_unstable();

    let mut new_dirs: HashMap<String, String> = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut planned = vec![String::new(); entries.len()];
    for (depth, _, i) in order {
        let parent = split[i][..depth.saturating_sub(1)].join("/");
        let new_parent = new_dirs.get(&parent).cloned().unwrap_or_else(|| {
            split[i][..depth.saturating_sub(1)]
                .iter()
                .enumerate()
                .map(|(level, s)| sanitize_segment(s, rules, level == 0))
                .collect::<Vec<_>>()
                .join("/")
        });
        let joined = if new_parent.is_empty() { own_name(i) } else { format!("{new_parent}/{}", own_name(i)) };
        let wanted = truncate_path(&joined, MAX_PATH_LENGTH);
        let mut candidate = wanted.clone();
        let mut n = 1;
        while !taken.insert(candidate.to_lowercase()) {
            candidate = apply_collision_suffix(&wanted, n);
            n += 1;
        }
        if entries[i].is_dir {
            new_dirs.insert(split[i].join("/"), candidate.clone());
        }
        planned[i] = candidate;
    }
    planned
}

/// Normalise un chemin relatif : segments nettoyés de leurs séparateurs,
/// joints par `/`, comparaison insensible à la casse côté appelant.
/// Utilisé pour détecter « proposé == source » indépendamment du séparateur.
pub fn normalize_path(relative_path: &str) -> String {
    split_segments(relative_path).join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remediate(path: &str) -> String {
        sanitize_path(path, &[])
    }

    #[test]
    fn caracteres_interdits_remplaces_par_underscore() {
        // `?` reste interdit ; `#` est désormais autorisé (conservé tel quel).
        assert_eq!(remediate(r"Doc#1 2026?.pdf"), "Doc#1 2026_.pdf");
        // Les 7 caractères interdits intra-segment (hors `/` et `\`, séparateurs).
        for c in ['"', '*', ':', '<', '>', '?', '|'] {
            let input = format!("a{c}b.txt");
            assert_eq!(remediate(&input), "a_b.txt", "caractère {c:?} non remplacé");
        }
        // Les caractères de contrôle restent remplacés.
        assert_eq!(remediate("a\u{1}b.txt"), "a_b.txt");
    }

    #[test]
    fn caracteres_autorises_par_sharepoint_conserves() {
        // `&`, `#`, `%`, `{`, `}` sont autorisés par SharePoint Online :
        // le remediator ne doit pas les altérer.
        assert_eq!(
            remediate("Marché & Contrat_2026.pdf"),
            "Marché & Contrat_2026.pdf"
        );
        for c in ['&', '#', '%', '{', '}'] {
            let input = format!("a{c}b.txt");
            assert_eq!(remediate(&input), input, "caractère {c:?} altéré à tort");
        }
    }

    #[test]
    fn noms_reserves_prefixes() {
        assert_eq!(remediate("CON.txt"), "_CON.txt");
        assert_eq!(remediate("prn"), "_prn");
        assert_eq!(remediate("AUX.doc"), "_AUX.doc");
        assert_eq!(remediate("NUL"), "_NUL");
        assert_eq!(remediate("_vti_ping"), "_vti-ping"); // interdit partout dans le nom
        assert_eq!(remediate("a_VTI_b.txt"), "a_VTI-b.txt");
        assert_eq!(remediate(".lock"), "_.lock");
        assert_eq!(remediate("forms/x.txt"), "_forms/x.txt");
        assert_eq!(remediate("a/forms/x.txt"), "a/forms/x.txt");
        assert_eq!(remediate(".htaccess"), ".htaccess");
        assert_eq!(remediate("desktop.ini"), "_desktop.ini");
        assert_eq!(remediate("CON"), "_CON");
        assert_eq!(remediate(r"CON\Rapport.pdf"), "_CON/Rapport.pdf");
        assert_eq!(remediate("CONsole.txt"), "CONsole.txt"); // pas un nom réservé exact
    }

    #[test]
    fn espaces_et_points_de_fin_de_segment_supprimes() {
        assert_eq!(remediate("  rapport .pdf  "), "rapport .pdf");
        assert_eq!(remediate("Dossier.../fichier..txt."), "Dossier/fichier..txt");
    }

    #[test]
    fn chemin_au_dela_de_400_tronque_en_preservant_extension() {
        let long = format!("{}{}", "a".repeat(200), ".pdf");
        let path = format!("{long}/{long}");
        let proposed = remediate(&path);
        assert!(proposed.chars().count() <= MAX_PATH_LENGTH, "len={}", proposed.chars().count());
        assert!(proposed.ends_with(".pdf"), "extension perdue: {proposed}");
        // Petit exemple lisible de troncature directe.
        let direct = truncate_path(&format!("{}/{}", "b".repeat(20), "c".repeat(20)), 25);
        assert_eq!(direct.chars().count(), 25);
    }

    #[test]
    fn collisions_suffixees_incrementalement() {
        assert_eq!(
            plan(&["Rapport*2026.pdf", "Rapport?2026.pdf", "Rapport:2026.pdf"]),
            ["Rapport_2026.pdf", "Rapport_2026_1.pdf", "Rapport_2026_2.pdf"]
        );
        assert_eq!(apply_collision_suffix("dossier/rapport.pdf", 1), "dossier/rapport_1.pdf");
        assert_eq!(apply_collision_suffix("README", 1), "README_1");
    }

    /// Un chemin terminé par `/` désigne un dossier.
    fn plan(paths: &[&str]) -> Vec<String> {
        let entries: Vec<PlanEntry> = paths
            .iter()
            .map(|p| PlanEntry { relative_path: p.trim_end_matches('/').to_string(), is_dir: p.ends_with('/') })
            .collect();
        plan_renames(&entries, &[])
    }

    #[test]
    fn extension_preservee_avec_accents() {
        assert_eq!(
            apply_collision_suffix("RH/évaluation été répétée.pdf", 1),
            "RH/évaluation été répétée_1.pdf"
        );
        let long = format!("{}/{}.docx", "d".repeat(200), "é".repeat(250));
        for path in [remediate(&long), apply_collision_suffix(&remediate(&long), 12)] {
            assert!(path.ends_with(".docx"), "{path}");
            assert!(path.chars().count() <= MAX_PATH_LENGTH);
        }
        assert_eq!(remediate(&format!("{}.pdf", "é".repeat(300))).chars().count(), MAX_SEGMENT_LENGTH);
    }

    #[test]
    fn troncature_ne_deplace_pas_le_fichier() {
        let path = remediate(&format!("{}/{}/{}/nom.docx", "a".repeat(150), "b".repeat(150), "c".repeat(150)));
        assert!(path.chars().count() <= MAX_PATH_LENGTH);
        let parts: Vec<&str> = path.split('/').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts[0].starts_with('a') && parts[1].starts_with('b') && parts[2].starts_with('c'));
        assert_eq!(parts[3], "nom.docx");
    }

    #[test]
    fn collision_avec_un_fichier_conforme() {
        // Quel que soit l'ordre, le fichier conforme garde son nom.
        assert_eq!(plan(&[" doc.txt", "DOC.txt"]), ["doc_1.txt", "DOC.txt"]);
    }

    #[test]
    fn contenu_suit_le_dossier_renomme() {
        assert_eq!(
            plan(&[" Dossier/", " Dossier/a.txt", "Dossier/", "Dossier/a.txt"]),
            ["Dossier_1", "Dossier_1/a.txt", "Dossier", "Dossier/a.txt"]
        );
    }

    #[test]
    fn regles_litterales_appliquees_regex_ignorees() {
        let rules = vec![
            RenameRule {
                id: 1,
                session_id: 1,
                pattern: " ".to_string(),
                replacement: "_".to_string(),
                is_regex: false,
                priority: 1,
                enabled: true,
                created_at: chrono::Utc::now(),
            },
            RenameRule {
                id: 2,
                session_id: 1,
                pattern: "2026".to_string(),
                replacement: "2099".to_string(),
                is_regex: true, // ignorée au Lot 2
                priority: 2,
                enabled: true,
                created_at: chrono::Utc::now(),
            },
        ];
        assert_eq!(
            sanitize_path("Mon Rapport 2026.pdf", &rules),
            "Mon_Rapport_2026.pdf"
        );
    }
}
