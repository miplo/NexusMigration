//! Moteur de remédiation (Lot 2) — CDC §2 Module 3 : remplacement des
//! caractères interdits par `_`, suppression des espaces/points finaux,
//! préfixage des noms réservés et troncature intelligente préservant
//! l'extension (chemin ≤ 400 caractères, joint par `/`).
//!
//! Noms réservés préfixés par `_` : CON, PRN, AUX, NUL, COM0-9, LPT0-9,
//! `_vti_`, `desktop.ini`, `forms` — cohérent avec `AuditConfig` de
//! `sharepoint_audit` (comparaison insensible à la casse, extension incluse).
//! Chemins cibles uniques au sein d'une session (suffixe `_1`, `_2`, …
//! avant l'extension, comparaisons insensibles à la casse).
//!
//! `RenameRule` (table `rename_rules`) : seules les règles littérales
//! (`is_regex = false`) sont appliquées, dans l'ordre `priority, id` ;
//! les règles regex sont ignorées faute de dépendance `regex` au Lot 2.

use std::collections::HashSet;

use crate::db::RenameRule;

/// Longueur maximale d'un chemin cible (CDC §3 Module 2 / `AuditConfig`).
pub const MAX_PATH_LENGTH: usize = 400;

const RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    "_VTI_", "DESKTOP.INI", "FORMS",
];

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

/// Nettoie UN segment : règles littérales → interdits en `_` → espaces/points
/// de début/fin → vide = `_` → préfixe `_` si nom réservé.
pub fn sanitize_segment(segment: &str, rules: &[RenameRule]) -> String {
    let with_rules = apply_literal_rules(segment, rules);
    let replaced: String = with_rules
        .chars()
        .map(|c| if is_forbidden(c) { '_' } else { c })
        .collect();
    let trimmed = replaced
        .trim_matches(|c| c == ' ' || c == '.')
        .to_string();
    let base = if trimmed.is_empty() { "_".to_string() } else { trimmed };
    // Nom réservé : nom complet (ex. desktop.ini) OU radical avant extension
    // (CON.txt, AUX.doc…) — comparaison insensible à la casse.
    let stem = match base.rfind('.') {
        Some(pos) if pos > 0 => &base[..pos],
        _ => base.as_str(),
    };
    if RESERVED_STEMS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&base) || r.eq_ignore_ascii_case(stem))
    {
        format!("_{base}")
    } else {
        base
    }
}

/// Nom du dernier segment (chemin cible) ou `None` si aucun segment.
fn proposed_name_of(path: &str) -> Option<String> {
    split_segments(path).last().cloned()
}

/// Tronque un chemin (segments joints par `/`) à ≤ `max_len` caractères en
/// préservant l'extension du dernier segment. Réduit d'abord le dernier
/// segment, puis enlève les segments intermédiaires (du plus haut niveau) ;
/// en dernier recours, coupe le dernier segment au minimum (2 caractères).
pub fn truncate_path(path: &str, max_len: usize) -> String {
    if path.chars().count() <= max_len {
        return path.to_string();
    }
    let mut segments = split_segments(path);
    if segments.is_empty() {
        return String::new();
    }
    let overhead: usize = segments.len().saturating_sub(1);
    let save_for_dirs = |segs: &[String]| -> usize {
        segs[..segs.len().saturating_sub(1)]
            .iter()
            .map(|s| s.chars().count())
            .sum::<usize>()
            + segs.len().saturating_sub(1)
    };
    let split_extension = |name: &str| -> (String, String) {
        match name.rfind('.') {
            Some(pos) if pos > 0 && pos + 1 < name.chars().count() => {
                (name[..pos].to_string(), name[pos..].to_string())
            }
            _ => (name.to_string(), String::new()),
        }
    };
    let (stem, ext) = split_extension(&segments[segments.len() - 1]);
    let ext_len = ext.chars().count();
    let make = |segs: &[String], last: &str| -> String {
        let mut v: Vec<&str> = segs[..segs.len().saturating_sub(1)].iter().map(String::as_str).collect();
        v.push(last);
        v.join("/")
    };
    // 1) Réduction du dernier segment seul.
    let avail = max_len
        .saturating_sub(save_for_dirs(&segments))
        .saturating_sub(overhead.saturating_sub(save_for_dirs(&segments)));
    let _ = avail;
    let dir_len = {
        let dirs = &segments[..segments.len() - 1];
        if dirs.is_empty() {
            0
        } else {
            dirs.iter().map(|s| s.chars().count()).sum::<usize>() + dirs.len()
        }
    };
    if max_len > dir_len + ext_len {
        let budget = max_len - dir_len - ext_len;
        let new_stem: String = stem.chars().take(budget).collect();
        let new_stem = new_stem
            .trim_end_matches([' ', '.'])
            .to_string();
        let last = if new_stem.is_empty() {
            format!("_{ext}")
        } else {
            format!("{new_stem}{ext}")
        };
        let idx = segments.len() - 1;
        segments[idx] = last;
        let joined = make(&segments, &segments[idx].clone());
        if joined.chars().count() <= max_len {
            return joined;
        }
    }
    // 2) Suppression des segments intermédiaires (du premier au dernier dossier).
    while segments.len() > 1 {
        segments.remove(0);
        let dir_len = {
            let dirs = &segments[..segments.len() - 1];
            if dirs.is_empty() {
                0
            } else {
                dirs.iter().map(|s| s.chars().count()).sum::<usize>() + dirs.len()
            }
        };
        if max_len > dir_len + ext_len {
            let budget = max_len.saturating_sub(dir_len + ext_len);
            let new_stem: String = stem.chars().take(budget).collect();
            let new_stem = new_stem.trim_end_matches([' ', '.']).to_string();
            let last = if new_stem.is_empty() {
                format!("_{ext}")
            } else {
                format!("{new_stem}{ext}")
            };
            let joined = make(&segments, &last);
            if joined.chars().count() <= max_len {
                return joined;
            }
        }
    }
    // 3) Dernier recours : segment unique.
    let budget = max_len.saturating_sub(ext_len).max(2);
    let new_stem: String = stem.chars().take(budget).collect();
    let new_stem = if new_stem.is_empty() {
        "_".to_string()
    } else {
        new_stem.trim_end_matches([' ', '.']).to_string()
    };
    let new_stem = if new_stem.is_empty() { "_".to_string() } else { new_stem };
    format!("{new_stem}{ext}")
}

/// Insère le suffixe `_n` avant l'extension du dernier segment
/// (`a/b.pdf` → `a/b_1.pdf` ; si > 400 car., tronque le radical).
pub fn apply_collision_suffix(path: &str, n: u32) -> String {
    let mut segments = split_segments(path);
    if segments.is_empty() {
        return path.to_string();
    }
    let last = segments.pop().unwrap_or_default();
    let (stem, ext) = match last.rfind('.') {
        Some(pos) if pos > 0 && pos + 1 < last.chars().count() => {
            (last[..pos].to_string(), last[pos..].to_string())
        }
        _ => (last.clone(), String::new()),
    };
    let suffix = format!("_{n}");
    let suffix_len = suffix.chars().count() + ext.chars().count();
    let current_total = path.chars().count();
    let stem_chars: Vec<char> = stem.chars().collect();
    let keep = if current_total + suffix.chars().count() <= MAX_PATH_LENGTH {
        stem_chars.len()
    } else {
        MAX_PATH_LENGTH
            .saturating_sub(current_total.saturating_sub(stem_chars.len()))
            .saturating_sub(suffix_len)
    };
    let new_stem: String = stem_chars.iter().take(keep).collect();
    let new_stem = new_stem.trim_end_matches([' ', '.']).to_string();
    let new_stem = if new_stem.is_empty() { "_".to_string() } else { new_stem };
    let new_last = format!("{new_stem}{suffix}{ext}");
    let mut all = segments;
    all.push(new_last);
    all.join("/")
}

/// Produit le chemin cible conforme pour un chemin relatif source.
/// Sanitise chaque segment, tronque à 400 caractères si besoin.
/// Retourne `(proposed_name, proposed_path)`.
pub fn generate_proposed_path(
    relative_path: &str,
    rules: &[RenameRule],
) -> (Option<String>, String) {
    let segments: Vec<String> = split_segments(relative_path)
        .iter()
        .map(|s| sanitize_segment(s, rules))
        .collect();
    let proposed_path = if segments.is_empty() {
        "_".to_string()
    } else {
        let joined = segments.join("/");
        if joined.chars().count() > MAX_PATH_LENGTH {
            truncate_path(&joined, MAX_PATH_LENGTH)
        } else {
            joined
        }
    };
    let proposed_name = proposed_name_of(&proposed_path);
    (proposed_name, proposed_path)
}

/// Normalise un chemin relatif : segments nettoyés de leurs séparateurs,
/// joints par `/`, comparaison insensible à la casse côté appelant.
/// Utilisé pour détecter « proposé == source » indépendamment du séparateur.
pub fn normalize_path(relative_path: &str) -> String {
    split_segments(relative_path).join("/")
}

/// Détecte et résout les collisions selon l'ordre des entrées.
/// Seuls les chemins cibles en double (insensible à la casse) sont suffixés.
pub fn resolve_collisions(paths: &mut [String]) {
    let mut seen: HashSet<String> = HashSet::new();
    for path in paths.iter_mut() {
        let key = path.to_lowercase();
        if seen.insert(key) {
            continue;
        }
        let mut n: u32 = 1;
        loop {
            let candidate = apply_collision_suffix(path, n);
            if seen.insert(candidate.to_lowercase()) {
                *path = candidate;
                break;
            }
            n += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remediate(path: &str) -> String {
        generate_proposed_path(path, &[]).1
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
        assert_eq!(remediate("_vti_ping"), "_vti_ping"); // préfixe _vti_ ≠ nom exact → inchangé
        assert_eq!(remediate("_vti_"), "__vti_");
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
        let mut paths = vec![
            "Rapport*2026.pdf".to_string(),
            "Rapport?2026.pdf".to_string(),
            "Rapport:2026.pdf".to_string(),
        ];
        for p in &mut paths {
            *p = remediate(p);
        }
        resolve_collisions(&mut paths);
        assert_eq!(
            paths,
            vec![
                "Rapport_2026.pdf".to_string(),
                "Rapport_2026_1.pdf".to_string(),
                "Rapport_2026_2.pdf".to_string(),
            ]
        );
        // Sans collision, le chemin est inchangé.
        assert_eq!(apply_collision_suffix("dossier/rapport.pdf", 1), "dossier/rapport_1.pdf");
        assert_eq!(apply_collision_suffix("README", 1), "README_1");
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
            generate_proposed_path("Mon Rapport 2026.pdf", &rules).1,
            "Mon_Rapport_2026.pdf"
        );
    }
}
