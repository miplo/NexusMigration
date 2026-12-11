//! Classificateur DLP/RGPD 100 % local : chemin + échantillon texte léger.
//! Aucun réseau, aucune valeur sensible brute (catégories seulement).
use crate::db::SensitivityLevel;
use regex::Regex;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const MAX_TEXT_BYTES: u64 = 512 * 1024;
pub const SAMPLE_BYTES: usize = 64 * 1024;
const TEXT_EXTS: &[&str] = &["txt", "csv", "md", "xml", "json", "log"];
const BANKING_WORDS: &[&str] = &["rib", "iban", "bic", "virement"];
const HEALTH_WORDS: &[&str] = &[
    "arret maladie", "arrêt maladie", "certificat medical", "certificat médical",
    "medecine du travail", "médecine du travail", "rqth", "inaptitude",
    "accident de travail", "dossier social",
];
const HR_WORDS: &[&str] = &[
    "bulletin de paie", "fiche de paie", "salaire", "remuneration", "rémunération",
    "evaluation annuelle", "évaluation annuelle", "entretien professionnel",
    "contrat de travail", "avenant", "sanction", "disciplinaire", "cv_", "candidature",
];

fn nir_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|[2-9]\d)\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b").expect("NIR regex"))
}
fn iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b").expect("IBAN regex"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivityAssessment {
    pub level: SensitivityLevel,
    pub reasons: Vec<String>,
}

fn push(level: &mut SensitivityLevel, reasons: &mut Vec<String>, lvl: SensitivityLevel, reason: &str) {
    *level = level.max(lvl);
    if !reasons.iter().any(|r| r == reason) {
        reasons.push(reason.to_string());
    }
}

fn scan_texts(level: &mut SensitivityLevel, reasons: &mut Vec<String>, path_text: &str, content: Option<&str>) {
    let path_lc = path_text.to_lowercase();
    let content_lc = content.map(str::to_lowercase);
    let in_path = |w: &str| path_lc.contains(w);
    let in_content = |w: &str| content_lc.as_deref().is_some_and(|c| c.contains(w));
    if nir_re().is_match(path_text) || content.is_some_and(|c| nir_re().is_match(c)) {
        push(level, reasons, SensitivityLevel::Restricted, "nir");
    }
    for w in HEALTH_WORDS {
        if in_path(w) || in_content(w) {
            push(level, reasons, SensitivityLevel::Restricted, &format!("sante:{w}"));
        }
    }
    let iban_hit = iban_re().is_match(path_text) || content.is_some_and(|c| iban_re().is_match(c));
    if iban_hit {
        push(level, reasons, SensitivityLevel::Confidential, "iban");
    }
    let bank = BANKING_WORDS.iter().any(|w| in_path(w) || in_content(w));
    if bank && iban_hit {
        push(level, reasons, SensitivityLevel::Confidential, "coordonnees_bancaires");
    }
    if in_path("bic") || in_content("bic") {
        push(level, reasons, SensitivityLevel::Confidential, "bic_swift");
    }
    for w in HR_WORDS {
        if in_path(w) || in_content(w) {
            push(level, reasons, SensitivityLevel::Confidential, &format!("rh:{w}"));
        }
    }
}

pub fn classify_text(relative_path: &str, content: Option<&str>) -> SensitivityAssessment {
    let mut level = SensitivityLevel::Internal;
    let mut reasons = Vec::new();
    scan_texts(&mut level, &mut reasons, relative_path, content);
    SensitivityAssessment { level, reasons }
}
pub fn is_light_text(relative_path: &str, size_bytes: u64) -> bool {
    if size_bytes > MAX_TEXT_BYTES { return false; }
    let ext = relative_path.rsplit('.').next().unwrap_or("").to_lowercase();
    TEXT_EXTS.contains(&ext.as_str())
}
pub fn read_sample(path: &Path, size_bytes: u64) -> Option<String> {
    if !is_light_text(&path.to_string_lossy(), size_bytes) { return None; }
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; SAMPLE_BYTES];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(String::from_utf8_lossy(&buf).into_owned())
}
pub fn classify_file(path: &Path, relative_path: &str, size_bytes: u64) -> SensitivityAssessment {
    let sample = read_sample(path, size_bytes);
    classify_text(relative_path, sample.as_deref())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn lvl(p: &str, c: Option<&str>) -> SensitivityLevel { classify_text(p, c).level }
    #[test] fn nir_valide_restricted() { let a = classify_text("notes.txt", Some("NIR : 1 75 10 75 114 320 12")); assert_eq!(a.level, SensitivityLevel::Restricted); assert!(a.reasons.iter().any(|r| r == "nir")); }
    #[test] fn iban_fr76_confidential() { let a = classify_text("export.csv", Some("FR76300040000320000123456789")); assert_eq!(a.level, SensitivityLevel::Confidential); assert!(a.reasons.iter().any(|r| r == "iban")); }
    #[test] fn nom_arret_maladie_restricted() { assert_eq!(lvl("RH/arret maladie - Dupont.pdf", None), SensitivityLevel::Restricted); }
    #[test] fn bulletin_paie_confidential() { assert_eq!(lvl("bulletin de paie 2026.pdf", None), SensitivityLevel::Confidential); }
    #[test] fn fichier_technique_neutre_internal() { assert_eq!(lvl("specs/api-design.md", Some("# API GET /ok")), SensitivityLevel::Internal); }
    #[test] fn priorite_restricted_gagne() { assert_eq!(lvl("salaire et arret maladie.txt", Some("salaire")), SensitivityLevel::Restricted); }
    #[test] fn aucune_donnee_brute_stockee() { let nir = "1 75 10 75 114 320 12"; let a = classify_text("f.txt", Some(nir)); assert!(!a.reasons.join(";").contains(nir)); let iban = "FR76300040000320000123456789"; let b = classify_text("f.txt", Some(iban)); assert!(!b.reasons.join(";").contains(iban)); assert!(!b.reasons.join(";").contains("320001")); }
    #[test] fn echantillon_limites() { assert!(is_light_text("a.txt", 100)); assert!(!is_light_text("a.txt", MAX_TEXT_BYTES + 1)); assert!(!is_light_text("a.pdf", 100)); }
}
