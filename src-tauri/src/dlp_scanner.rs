//! Classificateur DLP/RGPD 100 % local : chemin + échantillon texte léger.
//! Aucun réseau, aucune valeur sensible brute (catégories seulement).
//!
//! Le contenu des fichiers texte légers est lu ici ; celui des PDF, Word et
//! Excel l'est par `content_reader`, puis jugé par les mêmes règles.
use crate::db::SensitivityLevel;
use crate::text_match::{contains_term, count_term, decode_text, words, Tolerance};
use regex::Regex;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const MAX_TEXT_BYTES: u64 = 512 * 1024;
pub const SAMPLE_BYTES: usize = 64 * 1024;
/// Préfixe des motifs de santé ou sociaux dans `sensitivity_reasons`.
pub const HEALTH_REASON_PREFIX: &str = "sante:";
const TEXT_EXTS: &[&str] = &["txt", "csv", "md", "xml", "json", "log"];

/// Où chercher une expression : partout, ou seulement dans le chemin quand elle
/// serait trop ambiguë dans un contenu.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope { Anywhere, Path }

/// Famille d'expressions. Un motif s'enregistre sous la forme `code:expression`.
struct Family {
    code: &'static str,
    level: SensitivityLevel,
    scope: Scope,
    /// Comparées mot à mot, sans tenir compte des accents (pluriels admis).
    terms: &'static [&'static str],
    /// Contextes qui écartent l'expression, faute de désigner une personne.
    except: &'static [&'static str],
}

use Scope::{Anywhere, Path as InPath};
use SensitivityLevel::{Confidential, Restricted};

/// Commande publique et urbanisme : on y parle d'avenants, de candidatures et
/// de sanctions sans qu'aucun agent soit concerné.
const PUBLIC_CONTRACTS: &[&str] = &[
    "marché", "marché public", "marchés publics", "MAPA", "DCE", "appel d'offres", "appel à projets", "consultation", "lot",
    "entreprise", "fournisseur", "prestataire", "travaux", "voirie", "maîtrise d'œuvre", "délégation de service public", "DSP",
    "concession", "convention", "subvention", "bail", "assurance", "urbanisme", "PLU", "PLUi", "infraction", "label",
];
/// Les seuls contextes assez précis pour être cherchés dans un contenu : une
/// lettre de candidature parle aussi d'« entreprise ».
const PUBLIC_CONTRACT_CONTENT: &[&str] = &["marché public", "marchés publics", "appel d'offres", "MAPA", "DCE", "PLU", "PLUi"];
/// Contexte RH dans le chemin : il l'emporte sur les exceptions ci-dessus.
const HR_CONTEXT: &[&str] = &["RH", "ressources humaines", "paie", "personnel", "carrière", "recrutement", "contrat de travail"];

const FAMILIES: &[Family] = &[
    Family {
        code: "sante", level: Restricted, scope: Anywhere, except: &[],
        terms: &[
            "arrêt maladie", "arrêt de travail", "congé maladie", "certificat médical", "certificats médicaux",
            "visite médicale", "médecine du travail", "RQTH", "inaptitude", "accident de travail", "accident du travail",
            "dossier social", "dossier médical", "dossiers médicaux", "suivi médical", "restriction médicale", "expertise médicale",
            "ordonnance médicale", "carte vitale", "MDPH", "allocation adulte handicapé", "allocation aux adultes handicapés",
            "prestation de compensation du handicap", "allocation personnalisée d'autonomie", "revenu de solidarité active",
            "aide sociale", "projet d'accueil individualisé", "information préoccupante", "protection de l'enfance",
        ],
    },
    Family {
        code: "sante", level: Restricted, scope: InPath, except: &[],
        terms: &[
            "AAH", "AEEH", "allergie", "hospitalisation", "invalidité", "curatelle", "surendettement", "quotient familial",
            "carnet de santé", "vaccination", "médecin traitant", "secours financier",
        ],
    },
    // « Norme APA » et clé de chiffrement RSA mises à part.
    Family { code: "sante", level: Restricted, scope: InPath, except: &["norme", "style", "bibliographie"], terms: &["APA"] },
    Family { code: "sante", level: Restricted, scope: InPath, except: &["clé", "clef", "SSH", "SSL", "chiffrement", "certificat"], terms: &["RSA"] },
    Family { code: "sante", level: Restricted, scope: InPath, except: &["budget", "arrêté", "conseil", "mise sous tutelle administrative"], terms: &["tutelle"] },
    Family {
        code: "sante", level: Restricted, scope: InPath, terms: &["ordonnance"],
        except: &["ordonnance du", "ordonnance n", "ordonnance no", "ordonnance numéro", "ordonnance relative", "ordonnance portant", "juridique", "décret", "loi", "marchés publics", "tribunal"],
    },
    Family { code: "justice", level: Restricted, scope: Anywhere, except: &[], terms: &["casier judiciaire"] },
    Family {
        code: "secret", level: Restricted, scope: InPath,
        terms: &["mot de passe", "password", "identifiants de connexion", "keepass", "kdbx"],
        except: &["politique", "charte", "guide", "procédure", "sensibilisation", "affiche", "oublié", "réinitialiser", "réinitialisation"],
    },
    Family {
        code: "identite", level: Confidential, scope: InPath,
        terms: &[
            "passeport", "carte d'identité", "carte identité", "carte nationale d'identité", "CNI", "pièce d'identité", "pièce identité",
            "titre de séjour", "permis de conduire", "livret de famille", "acte de naissance", "acte de mariage", "acte de décès",
        ],
        except: &["vacances", "loisirs", "jeunes", "culture", "touristique", "civisme", "visuelle", "graphique"],
    },
    Family {
        code: "banque", level: Confidential, scope: InPath, except: &[],
        terms: &["RIB", "IBAN", "relevé d'identité bancaire", "relevé bancaire", "relevé de compte", "coordonnées bancaires", "mandat SEPA", "prélèvement SEPA"],
    },
    Family {
        code: "rh", level: Confidential, scope: Anywhere, except: &[],
        terms: &[
            "bulletin de paie", "bulletin paie", "bulletin de salaire", "fiche de paie", "fiche paie", "salaire",
            "évaluation annuelle", "entretien professionnel", "contrat de travail", "lettre de motivation",
        ],
    },
    Family { code: "rh", level: Confidential, scope: Anywhere, except: PUBLIC_CONTRACTS, terms: &["rémunération", "avenant", "sanction", "disciplinaire", "candidature"] },
    Family { code: "rh", level: Confidential, scope: InPath, except: &[], terms: &["CV"] },
];

/// Mots qui confirment qu'un IBAN sert de coordonnées bancaires.
const BANKING_WORDS: &[&str] = &["rib", "iban", "bic", "virement"];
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
/// Dans une longue liste de nombres, une clé sur 97 est juste par hasard : sans
/// contexte, une bonne part doit l'être.
fn contains_nir(text: &str, text_words: &[String]) -> bool {
    let (mut candidates, mut valid) = (0usize, 0usize);
    for c in nir_re().captures_iter(text) {
        candidates += 1;
        let body: String = (1..=6).map(|i| &c[i]).collect();
        valid += usize::from(c.get(7).is_some_and(|key| nir_key_is_valid(&body, key.as_str())));
    }
    candidates > 0
        && (valid * 5 >= candidates && valid > 0 || NIR_CONTEXT.iter().any(|w| contains_term(text_words, w, Tolerance::Plural)))
}

/// IBAN distincts, de longueur conforme à leur pays et de clé juste (ISO 7064, mod 97).
fn ibans(text: &str) -> std::collections::HashSet<String> {
    iban_re()
        .find_iter(text)
        .filter_map(|m| {
            let &(_, expected) = IBAN_LENGTHS.iter().find(|(country, _)| m.as_str().starts_with(country))?;
            let mut compact = String::with_capacity(expected);
            let mut previous_is_space = false;
            for c in text[m.start()..].chars() {
                if compact.len() == expected {
                    // L'IBAN doit s'arrêter là : sinon c'est un autre identifiant.
                    if c.is_ascii_alphanumeric() { return None; }
                    break;
                }
                if c.is_ascii_uppercase() || c.is_ascii_digit() {
                    compact.push(c);
                    previous_is_space = false;
                } else if matches!(c, ' ' | '\u{a0}') && !previous_is_space {
                    previous_is_space = true;
                } else {
                    return None;
                }
            }
            (compact.len() == expected && iban_key_is_valid(&compact)).then_some(compact)
        })
        .collect()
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

/// Niveau attaché à un motif enregistré.
fn reason_level(reason: &str) -> SensitivityLevel {
    match reason.split(':').next().unwrap_or_default() {
        "nir" | "sante" | "justice" | "secret" => Restricted,
        _ => Confidential,
    }
}

/// Motif en toutes lettres, pour les exports. (L'interface traduit les siens.)
pub fn reason_label(reason: &str) -> String {
    let (code, term) = reason.split_once(':').unwrap_or((reason, ""));
    let label = match code {
        "nir" => "Numéro de sécurité sociale",
        "nir_paie" => "Numéro de sécurité sociale sur un bulletin de paie",
        "iban" => "IBAN",
        "coordonnees_bancaires" => "Coordonnées bancaires",
        "bic_swift" => "BIC",
        "sante" => "Santé ou social",
        "justice" => "Justice",
        "secret" => "Accès",
        "identite" => "Pièce d'identité",
        "banque" => "Banque",
        "rh" => "Ressources humaines",
        other => other,
    };
    if term.is_empty() { label.to_string() } else { format!("{label} : {term}") }
}

pub fn reason_labels(reasons: &str) -> String {
    reasons.split(';').filter(|r| !r.is_empty()).map(reason_label).collect::<Vec<_>>().join(", ")
}

/// Au-delà, un texte est un long document : un mot isolé n'y prouve rien.
const SHORT_TEXT: usize = 4_000;
/// Le début d'un document en dit la nature.
const HEADING: usize = 1_500;
const REPEATED: usize = 3;
/// Documents de portée générale : ils parlent de santé ou de paie sans viser personne.
const GENERAL_DOCUMENTS: &[&str] = &[
    "délibération", "règlement", "procédure", "guide", "notice", "plaquette", "formation", "sensibilisation", "modèle",
    "convention collective", "document unique", "DUERP", "budget", "rapport d'activité", "cahier des charges", "CCTP", "CCAP", "procès-verbal",
];
/// Papiers d'entreprise : l'IBAN y est celui d'un fournisseur.
const COMPANY_PAPERS: &[&str] = &["facture", "devis", "SIRET", "TVA", "RCS", "bon de commande"];
const PAYSLIP_TITLES: &[&str] = &["bulletin de paie", "bulletin de paye", "bulletin de salaire", "fiche de paie"];
const PAYSLIP_LINES: &[&str] = &["net à payer", "salaire brut", "net imposable", "net social", "cotisations", "total brut"];

/// Contenu d'un fichier, préparé pour la recherche.
struct Content<'a> {
    text: &'a str,
    words: Vec<String>,
    heading: Vec<String>,
    /// Lettres du début, sans espaces : certains PDF séparent « CER TIFICAT ».
    heading_letters: String,
    long: bool,
}

impl<'a> Content<'a> {
    fn new(text: &'a str) -> Self {
        let end = text.char_indices().nth(HEADING).map_or(text.len(), |(i, _)| i);
        let heading = words(&text[..end]);
        let heading_letters = heading.concat();
        Self { text, words: words(text), heading, heading_letters, long: text.chars().nth(SHORT_TEXT).is_some() }
    }

    fn mentions(&self, term: &str) -> bool {
        contains_term(&self.words, term, Tolerance::Plural)
    }

    /// Vrai si l'expression caractérise le document, et n'y passe pas seulement.
    fn is_about(&self, term: &str) -> bool {
        if !self.long && self.mentions(term) || contains_term(&self.heading, term, Tolerance::Plural) {
            return true;
        }
        let letters = words(term).concat();
        letters.chars().count() >= 10 && self.heading_letters.contains(&letters)
            || self.long && count_term(&self.words, term, Tolerance::Plural) >= REPEATED
    }

    /// Bulletin de paie : on y trouve normalement un numéro de sécurité sociale,
    /// et des lignes « accidents du travail » qui ne disent rien de la personne.
    fn is_payslip(&self) -> bool {
        PAYSLIP_TITLES.iter().any(|t| self.is_about(t)) && PAYSLIP_LINES.iter().filter(|t| self.mentions(t)).count() >= 2
    }
}

pub fn classify_text(relative_path: &str, content: Option<&str>) -> SensitivityAssessment {
    let mut level = SensitivityLevel::Internal;
    let mut reasons = Vec::new();
    let path_words = words(relative_path);
    let content = Content::new(content.unwrap_or(""));
    let in_path = |term: &str| contains_term(&path_words, term, Tolerance::Plural);

    let payslip = content.is_payslip();
    let path_nir = contains_nir(relative_path, &path_words);
    let content_nir = contains_nir(content.text, &content.words);
    if path_nir || content_nir && !payslip {
        push(&mut level, &mut reasons, Restricted, "nir");
    } else if content_nir {
        push(&mut level, &mut reasons, Confidential, "nir_paie");
    }

    let found = ibans(content.text);
    let supplier = found.len() < 3 && COMPANY_PAPERS.iter().any(|w| in_path(w) || content.mentions(w));
    if !ibans(relative_path).is_empty() || !found.is_empty() && !supplier {
        push(&mut level, &mut reasons, Confidential, "iban");
        if BANKING_WORDS.iter().any(|w| in_path(w) || content.mentions(w)) {
            push(&mut level, &mut reasons, Confidential, "coordonnees_bancaires");
        }
    }

    // Un numéro de sécurité sociale montre qu'une personne est visée.
    let general = !content_nir && GENERAL_DOCUMENTS.iter().any(|t| in_path(t) || contains_term(&content.heading, t, Tolerance::Plural));
    for family in FAMILIES {
        let read = family.scope == Anywhere && !general && !(payslip && family.code == "sante");
        let mut found = family.terms.iter().filter(|t| in_path(t) || read && content.is_about(t)).peekable();
        if found.peek().is_none() || is_excluded(family, &path_words, &content) {
            continue;
        }
        for term in found {
            push(&mut level, &mut reasons, family.level, &format!("{}:{term}", family.code));
        }
    }
    SensitivityAssessment { level, reasons }
}

fn is_excluded(family: &Family, path_words: &[String], content: &Content) -> bool {
    let present = |haystack: &[String], terms: &[&str]| terms.iter().any(|t| contains_term(haystack, t, Tolerance::Plural));
    if family.code == "rh" && present(path_words, HR_CONTEXT) {
        return false;
    }
    present(path_words, family.except) || (!family.except.is_empty() && family.scope == Anywhere && present(&content.words, PUBLIC_CONTRACT_CONTENT))
}

/// Réévalue un fichier d'une analyse existante, sans relire le disque : son chemin
/// est repris avec les règles actuelles. Ce qu'un contenu avait révélé est gardé
/// (`content_read` pour un document), sauf ce que les règles actuelles écartent.
pub fn reassess(relative_path: &str, previous: Option<&str>, content_read: bool) -> SensitivityAssessment {
    let mut result = classify_text(relative_path, None);
    if !content_read && !is_light_text(relative_path, 0) {
        return result;
    }
    let path_words = words(relative_path);
    for reason in previous.unwrap_or_default().split(';').filter(|r| !r.is_empty()) {
        let current = match reason.split_once(':') {
            // Sans IBAN, « bic » n'était qu'un mot (stylos, imposition…).
            None if reason == "bic_swift" => continue,
            None => reason.to_string(),
            Some((code, term)) => {
                let known = FAMILIES.iter().filter(|f| f.code == code).find_map(|f| {
                    f.terms.iter().find(|t| words(t) == words(term)).map(|t| (f, t))
                });
                match known {
                    Some((family, _)) if is_excluded(family, &path_words, &Content::new("")) => continue,
                    Some((_, spelling)) => format!("{code}:{spelling}"),
                    None => reason.to_string(),
                }
            }
        };
        push(&mut result.level, &mut result.reasons, reason_level(&current), &current);
    }
    result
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
    #[test] fn donnees_personnelles_dans_les_noms() {
        for p in ["Social/Certificat MDPH.pdf", "Social/Dossier APA Durand.pdf", "Medical/Ordonnance Durand.pdf", "CCAS/RSA/liste.xlsx",
                  "Enfance/PAI/Projet d'accueil individualisé Léa.pdf", "RH/Casier judiciaire.pdf", "Informatique/mots de passe.xlsx", "DSI/coffre.kdbx"] {
            assert_eq!(lvl(p, None), SensitivityLevel::Restricted, "{p}");
        }
        for p in ["Compta/RIB Dupont.pdf", "Identite/passeport Durand.pdf", "Identite/carte_identite_Durand.pdf", "CNI Martin.jpg",
                  "Avenant Dupont.pdf", "RH/Marché du travail/Avenant Dupont.pdf", "Recrutement/Candidature Durand.pdf"] {
            assert_eq!(lvl(p, None), SensitivityLevel::Confidential, "{p}");
        }
    }
    #[test] fn contextes_sans_donnee_personnelle() {
        for p in ["Marches publics/Avenant n1 travaux voirie.pdf", "Marches publics/Lot 2/Candidature entreprise Dupont.pdf", "Fournitures/stylos bic.pdf",
                  "Urbanisme/Sanction infraction PLU.pdf", "Juridique/Ordonnance 2015-899.pdf", "Textes/ordonnance n° 2015-899.pdf", "Informatique/cle RSA serveur.txt",
                  "Informatique/Charte mots de passe.pdf", "Tourisme/Passeport loisirs 2026.pdf", "Communication/Carte identité visuelle.pdf", "Contributions/distribution.pdf"] {
            assert_eq!(lvl(p, None), SensitivityLevel::Internal, "{p}");
        }
        assert_eq!(lvl("notes.txt", Some("commander des stylos bic")), SensitivityLevel::Internal);
        assert_eq!(lvl("notes.txt", Some("avenant au marché public")), SensitivityLevel::Internal);
        assert_eq!(lvl("lettre.txt", Some("Ma candidature dans votre entreprise")), SensitivityLevel::Confidential);
    }
    #[test] fn analyse_existante_reevaluee() {
        // Chemin seul pour un PDF ; pour un texte, ce que le contenu avait révélé reste.
        assert_eq!(reassess("Social/Certificat MDPH.pdf", None, false).reasons, ["sante:MDPH"]);
        assert_eq!(reassess("Marchés/Avenant 1.pdf", Some("rh:avenant"), false).level, SensitivityLevel::Internal);
        let kept = reassess("notes.txt", Some("nir;sante:arret maladie;bic_swift"), false);
        assert_eq!((kept.level, kept.reasons), (SensitivityLevel::Restricted, vec!["nir".to_string(), "sante:arrêt maladie".to_string()]));
        assert_eq!(reassess("scan001.pdf", Some("nir"), true).level, SensitivityLevel::Restricted);
        assert_eq!(reassess("scan001.pdf", Some("nir_paie"), true).level, SensitivityLevel::Confidential);
        assert_eq!(reassess("Marchés/note.txt", Some("rh:avenant"), false).level, SensitivityLevel::Internal);
    }
    #[test] fn longs_documents() {
        let filler = "Le conseil examine les travaux de la salle des fêtes et la voirie communale. ".repeat(80);
        let l = |path: &str, text: String| classify_text(path, Some(&text));
        // Une mention isolée ne suffit pas ; le début du document, ou la répétition, oui.
        assert_eq!(l("cr.docx", format!("{filler} un arrêt de travail {filler}")).level, SensitivityLevel::Internal);
        assert_eq!(l("scan001.pdf", format!("CERTIFICAT MÉDICAL {filler}")).level, SensitivityLevel::Restricted);
        assert_eq!(l("scan001.pdf", "CER TIFICA T MÉDICAL Je soussigné".into()).reasons, ["sante:certificat médical"]);
        assert_eq!(l("suivi.docx", format!("{filler} casier judiciaire {filler} casier judiciaire {filler} casier judiciaire")).level, SensitivityLevel::Restricted);
        // Un document général parle de santé sans viser personne ; un numéro de sécurité sociale change la donne.
        assert_eq!(l("a.pdf", "Règlement intérieur. En cas d'arrêt maladie, prévenir le service.".into()).level, SensitivityLevel::Internal);
        assert_eq!(l("a.pdf", "Procédure. Arrêt maladie de M. Durand, n° 2 55 08 14 168 025 38".into()).level, SensitivityLevel::Restricted);
    }
    #[test] fn factures_et_bulletins_de_paie() {
        let iban = "FR76 3000 6000 0112 3456 7890 189";
        assert_eq!(classify_text("2024/F-12.pdf", Some(&format!("FACTURE n° 12 SIRET 123 IBAN {iban}"))).level, SensitivityLevel::Internal);
        assert_eq!(classify_text("2024/doc.pdf", Some(&format!("Merci de virer sur mon compte {iban}"))).level, SensitivityLevel::Confidential);
        let payslip = "BULLETIN DE PAIE N° SS 2 55 08 14 168 025 38 Salaire brut 2000 Cotisations Accidents du travail 12 Net à payer 1500";
        let a = classify_text("doc1.pdf", Some(payslip));
        assert_eq!(a.level, SensitivityLevel::Confidential, "{:?}", a.reasons);
        assert!(a.reasons.contains(&"nir_paie".to_string()) && !a.reasons.iter().any(|r| r.starts_with("sante")));
        // Une demande d'aide qui cite des bulletins de paie reste restreinte.
        assert_eq!(classify_text("d.pdf", Some("Demande d'aide sociale. Joindre trois bulletins de paie. N° SS 2 55 08 14 168 025 38")).level, SensitivityLevel::Restricted);
    }
    #[test] fn nombres_en_serie_sans_nir() {
        // Références à 15 chiffres : quelques clés sont justes par hasard.
        let list: String = (0..2000u64).map(|i| format!("{}\n", 255_081_416_800_000 + i * 7)).collect();
        assert_eq!(lvl("export.xlsx", Some(&list)), SensitivityLevel::Internal);
        assert_eq!(lvl("export.xlsx", Some(&format!("N° sécurité sociale\n{list}"))), SensitivityLevel::Restricted);
    }
    #[test] fn motifs_en_toutes_lettres() {
        assert_eq!(reason_labels("nir;rh:avenant"), "Numéro de sécurité sociale, Ressources humaines : avenant");
        for f in FAMILIES { for t in f.terms { assert!(!t.contains([';', ':'])); assert_eq!(reason_level(&format!("{}:{t}", f.code)), f.level, "{t}"); } }
    }
    #[test] fn iban_controle() {
        for c in ["FR76 3000 6000 0112 3456 7890 189 SARL", "DE89370400440532013000;x"] { assert!(!ibans(c).is_empty(), "{c}"); }
        for c in ["FR7630006000011234567890188", "FR76300060000112345678901891", "AB12 CDEF"] { assert!(ibans(c).is_empty(), "{c}"); }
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
