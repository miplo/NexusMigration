//! Comparaison de textes par mots entiers, commune à la détection DLP et à la
//! matrice de classification.
//!
//! Une recherche par sous-chaîne confond « rib » et « contribution », et ne
//! reconnaît pas « arret_maladie » : les textes sont donc découpés en mots,
//! sans accents, quels que soient les séparateurs employés.

/// Minuscules + suppression des accents (`Médiathèque` -> `mediatheque`), y
/// compris pour les accents décomposés (fichiers issus de macOS).
pub fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            '\u{300}'..='\u{36f}' => {}
            _ => {
                for lc in c.to_lowercase() {
                    out.push(match lc {
                        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
                        'ç' => 'c',
                        'é' | 'è' | 'ê' | 'ë' => 'e',
                        'ì' | 'í' | 'î' | 'ï' => 'i',
                        'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
                        'ù' | 'ú' | 'û' | 'ü' => 'u',
                        'ý' | 'ÿ' => 'y',
                        'ñ' => 'n',
                        other => other,
                    });
                }
            }
        }
    }
    out
}

/// Découpe un texte en mots normalisés. Séparateurs : tout caractère non
/// alphanumérique, passage lettre/chiffre et `motMot` (casse mixte).
pub fn words(text: &str) -> Vec<String> {
    #[derive(PartialEq, Clone, Copy)]
    enum Kind {
        Lower,
        Upper,
        Digit,
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut previous: Option<Kind> = None;
    for c in text.chars() {
        if matches!(c, '\u{300}'..='\u{36f}') {
            continue;
        }
        let kind = if c.is_numeric() {
            Some(Kind::Digit)
        } else if c.is_uppercase() {
            Some(Kind::Upper)
        } else if c.is_alphabetic() {
            Some(Kind::Lower)
        } else {
            None
        };
        let boundary = match (previous, kind) {
            (Some(p), Some(k)) => {
                (p == Kind::Digit) != (k == Kind::Digit) || (p == Kind::Lower && k == Kind::Upper)
            }
            _ => true,
        };
        if boundary && !current.is_empty() {
            out.push(fold(&current));
            current.clear();
        }
        if kind.is_some() {
            current.push(c);
        }
        previous = kind;
    }
    if !current.is_empty() {
        out.push(fold(&current));
    }
    out
}

/// Tolérance appliquée à chaque mot recherché.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tolerance {
    /// Mot exact, pluriel en `s`/`x` admis.
    Plural,
    /// Idem, et début de mot admis à partir de 5 lettres (`compta` -> `comptables`).
    Prefix,
}

fn word_matches(word: &str, term: &str, tolerance: Tolerance) -> bool {
    match word.strip_prefix(term) {
        Some("" | "s" | "x") => true,
        Some(_) => tolerance == Tolerance::Prefix && term.chars().count() >= 5,
        None => false,
    }
}

/// Vrai si l'expression `term` (un ou plusieurs mots) figure dans `haystack`.
pub fn contains_term(haystack: &[String], term: &str, tolerance: Tolerance) -> bool {
    let term = words(term);
    !term.is_empty()
        && haystack.windows(term.len()).any(|window| {
            window
                .iter()
                .zip(&term)
                .all(|(w, t)| word_matches(w, t, tolerance))
        })
}

/// Nombre de fois où l'expression figure dans `haystack`.
pub fn count_term(haystack: &[String], term: &str, tolerance: Tolerance) -> usize {
    let term = words(term);
    if term.is_empty() {
        return 0;
    }
    haystack.windows(term.len()).filter(|w| w.iter().zip(&term).all(|(w, t)| word_matches(w, t, tolerance))).count()
}

/// Décode un échantillon de fichier texte : UTF-8, UTF-16 (avec BOM) ou, à
/// défaut, Windows-1252 (« ANSI »), encodage courant des exports français.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| unit(*c)).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, u16::from_be_bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        // Seul le dernier caractère est incomplet : échantillon coupé, pas un autre encodage.
        Err(e) if e.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()
        }
        Err(_) => bytes.iter().map(|&b| windows_1252(b)).collect(),
    }
}

fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9F => HIGH[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoupe_en_mots() {
        assert_eq!(words("Arrêt_maladie-Dupont.pdf"), ["arret", "maladie", "dupont", "pdf"]);
        assert_eq!(words("PLUi2026 FranceServices"), ["plui", "2026", "france", "services"]);
        assert_eq!(words("me\u{301}decin"), ["medecin"]);
    }

    #[test]
    fn mots_entiers_seulement() {
        let has = |text: &str, term: &str, t| contains_term(&words(text), term, t);
        assert!(!has("Contributions", "rib", Tolerance::Prefix));
        assert!(!has("Bureau des programmes", "eau", Tolerance::Prefix));
        assert!(has("RIB_2026", "rib", Tolerance::Prefix));
        assert!(has("Bulletins de paie", "bulletin de paie", Tolerance::Plural));
        assert!(has("Pièces comptables", "compta", Tolerance::Prefix));
        assert!(!has("Pièces comptables", "compta", Tolerance::Plural));
        assert!(!has("texte", "", Tolerance::Prefix));
    }

    #[test]
    fn decode_les_encodages_courants() {
        assert_eq!(decode_text("médical".as_bytes()), "médical");
        assert_eq!(decode_text(b"m\xE9dical \x80"), "médical €");
        assert_eq!(decode_text(&[0xFF, 0xFE, 0xE9, 0x00]), "é");
        assert_eq!(decode_text(&[0xFE, 0xFF, 0x00, 0xE9]), "é");
        // Échantillon coupé au milieu d'un caractère UTF-8.
        assert_eq!(decode_text(&"né".as_bytes()[..2]), "n");
    }
}
