//! Classificateur DLP/RGPD 100 % local : chemin + échantillon texte léger.
//! Aucun réseau, aucune valeur sensible brute (catégories seulement).
//!
//! Le contenu n'est lu que pour les fichiers texte légers : un PDF, un document
//! Word ou un classeur Excel est classé d'après son seul chemin.
use crate::db::SensitivityLevel;
use crate::text_match::{contains_term, decode_text, words, Tolerance};
use regex::Regex;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const MAX_TEXT_BYTES: u64 = 512 * 1024;
pub const SAMPLE_BYTES: usize = 64 * 1024;
/// Préfixe des motifs de santé dans `sensitivity_reasons`.
pub const HEALTH_REASON_PREFIX: &str = "sante:";
const TEXT_EXTS: &[&str] = &["txt", "csv", "md", "xml", "json", "log"];
// Expressions sans accents, comparées mot à mot (pluriels admis).
const BANKING_WORDS: &[&str] = &["rib", "iban", "bic", "virement"];
const HEALTH_WORDS: &[&str] = &[
    "arret maladie", "arret de travail", "conge maladie", "certificat medical", "certificats medicaux",
    "visite medicale", "medecine du travail", "rqth", "inaptitude",
    "accident de travail", "accident du travail", "dossier social",
];
const HR_WORDS: &[&str] = &[
    "bulletin de paie", "bulletin paie", "bulletin de salaire", "fiche de paie", "fiche paie",
    "salaire", "remuneration", "evaluation annuelle", "entretien professionnel",
    "contrat de travail", "avenant", "sanction", "disciplinaire", "candidature",
];
/// Trop ambigu dans un contenu (puissance fiscale…) : cherché dans le chemin seulement.
const HR_PATH_WORDS: &[&str] = &["cv"];
const NIR_CONTEXT: &[&str] = &[
    "nir", "securite sociale", "secu", "numero ss", "n ss", "immatriculation sociale",
];
/// Longueur de l'IBAN par pays (norme ISO 13616), pays les plus courants.
const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AT", 20), ("BE", 16), ("CH", 21), ("DE", 22), ("DK", 18), ("ES", 24), ("FI", 18), ("FR", 27),
    ("GB", 22), ("GR", 27), ("IE", 22), ("IT", 27), ("LU", 20), ("MC", 27), ("NL", 18), ("NO", 15),
    ("PL", 28), ("PT", 25), ("RO", 24), ("SE", 24),
];

fn nir_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([12])[ .\-\x{a0}]?(\d{2})[ .\-\x{a0}]?(0[1-9]|1[0-2]|[2-9]\d)[ .\-\x{a0}]?(\d{2}|2[ABab])[ .\-\x{a0}]?(\d{3})[ .\-\x{a0}]?(\d{3})(?:[ .\-\x{a0}]?(\d{2}))?\b").expect("NIR regex"))
}
fn iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Z]{2}\d{2}").expect("IBAN regex"))
}

/// Clé de contrôle du NIR : `97 - (13 premiers chiffres mod 97)`, la Corse
/// étant codée 19 (2A) et 18 (2B).
fn nir_key_is_valid(body: &str, key: &str) -> bool {
    let digits = body.to_uppercase().replace("2A", "19").replace("2B", "18");
    match (digits.parse::<u64>(), key.parse::<u64>()) {
        (Ok(n), Ok(k)) => 97 - n % 97 == k,
        _ => false,
    }
}

/// Un NIR est retenu si sa clé est juste ou si le texte parle de sécurité
/// sociale. Un simple nombre à 13 chiffres (horodatage, code-barres) ne suffit pas.
fn contains_nir(text: &str, text_words: &[String]) -> bool {
    let context = || NIR_CONTEXT.iter().any(|w| contains_term(text_words, w, Tolerance::Plural));
    nir_re().captures_iter(text).any(|c| {
        let body: String = (1..=6).map(|i| &c[i]).collect();
        c.get(7).is_some_and(|key| nir_key_is_valid(&body, key.as_str())) || context()
    })
}

/// IBAN de longueur conforme à son pays et de clé juste (ISO 7064, mod 97).
fn contains_iban(text: &str) -> bool {
    iban_re().find_iter(text).any(|m| {
        let Some(&(_, expected)) = IBAN_LENGTHS.iter().find(|(country, _)| m.as_str().starts_with(country)) else {
            return false;
        };
        let mut compact = String::with_capacity(expected);
        let mut previous_is_space = false;
        for c in text[m.start()..].chars() {
            if compact.len() == expected {
                // L'IBAN doit s'arrêter là : sinon c'est un autre identifiant.
                if c.is_ascii_alphanumeric() { return false; }
                break;
            }
            if c.is_ascii_uppercase() || c.is_ascii_digit() {
                compact.push(c);
                previous_is_space = false;
            } else if matches!(c, ' ' | '\u{a0}') && !previous_is_space {
                previous_is_space = true;
            } else {
                return false;
            }
        }
        compact.len() == expected && iban_key_is_valid(&compact)
    })
}
fn iban_key_is_valid(iban: &str) -> bool {
    let remainder = iban[4..].chars().chain(iban[..4].chars()).fold(0u32, |acc, c| {
        let value = c.to_digit(36).unwrap_or(0);
        if value >= 10 { (acc * 100 + value) % 97 } else { (acc * 10 + value) % 97 }
    });
    remainder == 1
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

pub fn classify_text(relative_path: &str, content: Option<&str>) -> SensitivityAssessment {
    let mut level = SensitivityLevel::Internal;
    let mut reasons = Vec::new();
    let path_words = words(relative_path);
    let content = content.unwrap_or("");
    let content_words = words(content);
    let found = |term: &str| {
        contains_term(&path_words, term, Tolerance::Plural)
            || contains_term(&content_words, term, Tolerance::Plural)
    };
    if contains_nir(relative_path, &path_words) || contains_nir(content, &content_words) {
        push(&mut level, &mut reasons, SensitivityLevel::Restricted, "nir");
    }
    for w in HEALTH_WORDS.iter().filter(|w| found(w)) {
        push(&mut level, &mut reasons, SensitivityLevel::Restricted, &format!("{HEALTH_REASON_PREFIX}{w}"));
    }
    if contains_iban(relative_path) || contains_iban(content) {
        push(&mut level, &mut reasons, SensitivityLevel::Confidential, "iban");
        if BANKING_WORDS.iter().any(|w| found(w)) {
            push(&mut level, &mut reasons, SensitivityLevel::Confidential, "coordonnees_bancaires");
        }
    }
    if found("bic") {
        push(&mut level, &mut reasons, SensitivityLevel::Confidential, "bic_swift");
    }
    for w in HR_WORDS.iter().filter(|w| found(w)) {
        push(&mut level, &mut reasons, SensitivityLevel::Confidential, &format!("rh:{w}"));
    }
    for w in HR_PATH_WORDS.iter().filter(|w| contains_term(&path_words, w, Tolerance::Plural)) {
        push(&mut level, &mut reasons, SensitivityLevel::Confidential, &format!("rh:{w}"));
    }
    SensitivityAssessment { level, reasons }
}
pub fn is_light_text(relative_path: &str, size_bytes: u64) -> bool {
    if size_bytes > MAX_TEXT_BYTES { return false; }
    let ext = relative_path.rsplit('.').next().unwrap_or("").to_lowercase();
    TEXT_EXTS.contains(&ext.as_str())
}
fn read_sample(path: &Path) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(SAMPLE_BYTES);
    File::open(path)?.take(SAMPLE_BYTES as u64).read_to_end(&mut buf)?;
    Ok(decode_text(&buf))
}

/// Niveau d'un fichier, et `true` si son contenu aurait dû être lu mais n'a pas pu l'être.
pub fn classify_file(path: &Path, relative_path: &str, size_bytes: u64) -> (SensitivityAssessment, bool) {
    if size_bytes == 0 || !is_light_text(relative_path, size_bytes) {
        return (classify_text(relative_path, None), false);
    }
    let sample = read_sample(path);
    (classify_text(relative_path, sample.as_deref().ok()), sample.is_err())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn lvl(p: &str, c: Option<&str>) -> SensitivityLevel { classify_text(p, c).level }
    #[test] fn nir_valide_restricted() { let a = classify_text("notes.txt", Some("NIR : 1 75 10 75 114 320 12")); assert_eq!(a.level, SensitivityLevel::Restricted); assert!(a.reasons.iter().any(|r| r == "nir")); }
    #[test] fn iban_fr76_confidential() { let a = classify_text("export.csv", Some("FR7630006000011234567890189")); assert_eq!(a.level, SensitivityLevel::Confidential); assert!(a.reasons.iter().any(|r| r == "iban")); }
    #[test] fn nom_arret_maladie_restricted() { assert_eq!(lvl("RH/arret maladie - Dupont.pdf", None), SensitivityLevel::Restricted); }
    #[test] fn bulletin_paie_confidential() { assert_eq!(lvl("bulletin de paie 2026.pdf", None), SensitivityLevel::Confidential); }
    #[test] fn fichier_technique_neutre_internal() { assert_eq!(lvl("specs/api-design.md", Some("# API GET /ok")), SensitivityLevel::Internal); }
    #[test] fn priorite_restricted_gagne() { assert_eq!(lvl("salaire et arret maladie.txt", Some("salaire")), SensitivityLevel::Restricted); }
    #[test] fn aucune_donnee_brute_stockee() { let nir = "1 75 10 75 114 320 12"; let a = classify_text("f.txt", Some(nir)); assert!(!a.reasons.join(";").contains(nir)); let iban = "FR7630006000011234567890189"; let b = classify_text("f.txt", Some(iban)); assert!(!b.reasons.join(";").contains(iban)); assert!(!b.reasons.join(";").contains("600001")); }
    #[test] fn echantillon_limites() { assert!(is_light_text("a.txt", 100)); assert!(!is_light_text("a.txt", MAX_TEXT_BYTES + 1)); assert!(!is_light_text("a.pdf", 100)); }
    #[test] fn separateurs_et_accents_dans_les_noms() {
        for p in ["RH/arret_maladie_dupont.pdf", "RH/Arrêt-maladie Dupont.pdf", "ArretMaladie.pdf", "Certificats médicaux/x.pdf"] { assert_eq!(lvl(p, None), SensitivityLevel::Restricted, "{p}"); }
        for p in ["bulletin_de_paie_2026.pdf", "Bulletins-de-paie/01.pdf", "CV_Martin.docx"] { assert_eq!(lvl(p, None), SensitivityLevel::Confidential, "{p}"); }
    }
    #[test] fn pas_de_faux_positifs_par_sous_chaine() {
        for p in ["cours d'arabic.txt", "plan aerobic.pdf", "Contributions/note.pdf"] { assert_eq!(lvl(p, None), SensitivityLevel::Internal, "{p}"); }
    }
    #[test] fn nir_cle_ou_contexte_obligatoire() {
        // Horodatage en millisecondes et code-barres EAN-13 : jamais des NIR.
        for c in ["ts=1735473600000 ok", "2045678901234", "255081416802500"] { assert_eq!(lvl("a.log", Some(c)), SensitivityLevel::Internal, "{c}"); }
        // Clé juste sans contexte, Corse comprise ; NIR sans clé mais annoncé.
        for c in ["255081416802538", "2 55 08 14 168 025 38", "Sécurité sociale : 2550814168025"] { assert_eq!(lvl("a.txt", Some(c)), SensitivityLevel::Restricted, "{c}"); }
        let corse = "1850720A33048"; assert!(!nir_key_is_valid(corse, "00"));
        let n: u64 = "1850719033048".parse().unwrap(); assert!(nir_key_is_valid("185072A033048", &format!("{:02}", 97 - n % 97)));
    }
    #[test] fn iban_controle() {
        for c in ["FR76 3000 6000 0112 3456 7890 189 SARL", "DE89370400440532013000;x"] { assert!(contains_iban(c), "{c}"); }
        for c in ["FR7630006000011234567890188", "FR76300060000112345678901891", "AB12 CDEF"] { assert!(!contains_iban(c), "{c}"); }
    }
    #[test] fn contenu_ansi_lu() {
        let dir = tempfile::tempdir().unwrap(); let p = dir.path().join("note.txt");
        std::fs::write(&p, b"certificat m\xE9dical").unwrap();
        let (found, unreadable) = classify_file(&p, "note.txt", 18);
        assert_eq!((found.level, unreadable), (SensitivityLevel::Restricted, false));
        // Contenu illisible : signalé, au lieu de passer pour un fichier sans risque.
        assert!(classify_file(&dir.path().join("absent.txt"), "absent.txt", 18).1);
        assert!(!classify_file(&dir.path().join("absent.pdf"), "absent.pdf", 18).1);
    }
}
