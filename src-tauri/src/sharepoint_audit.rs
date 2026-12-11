use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use thiserror::Error;

#[derive(Debug, Error)]
// Variantes réservées aux règles d'audit des lots suivants (taille, fichiers vides…).
#[allow(dead_code)]
pub enum AuditError {
    #[error("Path too long: {0}")]
    PathTooLong(String),
    #[error("Invalid character: {0}")]
    InvalidChar(String),
    #[error("Reserved name: {0}")]
    ReservedName(String),
    #[error("Empty file")]
    EmptyFile,
    #[error("Size exceeded")]
    MaxSizeExceeded(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceStatus {
    Ready,
    NameCorrected,
    PathTooLong,
    Blocked,
    Excluded,
    EmptyFile,
    ReservedName,
    InvalidChars,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    pub file_path: String,
    pub name: String,
    pub extension: Option<String>,
    pub size_bytes: u64,
    pub status: ComplianceStatus,
    pub issues: Vec<AuditIssue>,
    pub suggested_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditIssue {
    pub issue_type: AuditIssueType,
    pub severity: IssueSeverity,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditIssueType {
    PathTooLong,
    InvalidChars,
    ReservedName,
    LeadingSpaces,
    TrailingSpaces,
    TrailingDots,
    EmptyFile,
    MaxSizeExceeded,
    InvalidExtension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

/// Configuration d'audit SharePoint
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    pub max_path_length: usize,
    pub max_file_size_bytes: u64,
    pub forbidden_chars: Vec<char>,
    pub reserved_names: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_path_length: 400,
            max_file_size_bytes: 250 * 1024 * 1024 * 1024,
            // Les 9 caractères officiellement interdits par Microsoft
            // SharePoint Online (`&`, `#`, `%`, `{`, `}` sont autorisés).
            forbidden_chars: vec!['"', '*', ':', '<', '>', '?', '/', '\\', '|'],
            reserved_names: vec![
                "CON",
                "PRN",
                "AUX",
                "NUL",
                "COM0",
                "COM1",
                "COM2",
                "COM3",
                "COM4",
                "COM5",
                "COM6",
                "COM7",
                "COM8",
                "COM9",
                "LPT0",
                "LPT1",
                "LPT2",
                "LPT3",
                "LPT4",
                "LPT5",
                "LPT6",
                "LPT7",
                "LPT8",
                "LPT9",
                "_vti_",
                "desktop.ini",
                "forms",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }
    }
}

/// Point d'entrée d'audit pour un seul fichier (squelette typé)
pub fn check_file(path: &Path, config: &AuditConfig) -> Result<AuditResult, AuditError> {
    let path_str = path.to_string_lossy().to_string();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(AuditError::ReservedName(format!(
            "Cannot resolve file name from {:?}",
            path
        )))?
        .to_string();

    let mut issues: Vec<AuditIssue> = Vec::new();
    let mut status = ComplianceStatus::Ready;

    // Validation par composant : séparateurs (`\`, `/`), préfixes et racines
    // ne sont jamais contrôlés ; seuls les segments individuels (dossiers +
    // fichier) le sont. Sur Windows `components()` sépare déjà sur `\` et `/` ;
    // le re-split couvre les autres plateformes où `\` n'est pas un séparateur.
    let segments: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .flat_map(|s| s.split(['\\', '/']).map(str::to_string).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect();

    for segment in &segments {
        for c in segment.chars() {
            if c.is_control() || config.forbidden_chars.contains(&c) {
                issues.push(AuditIssue {
                    issue_type: AuditIssueType::InvalidChars,
                    severity: IssueSeverity::Error,
                    message: if c.is_control() {
                        format!(
                            "Control character U+{:04X} is forbidden in SharePoint file names",
                            c as u32
                        )
                    } else {
                        format!(
                            "Character '{}' is forbidden in SharePoint file names",
                            c
                        )
                    },
                    suggestion: Some("_".to_string()),
                });
                status = ComplianceStatus::InvalidChars;
            }
        }
        // Nom réservé : nom complet (`desktop.ini`) OU radical avant extension
        // (`CON.txt`) — Windows réserve le radical, comparaison insensible à la casse.
        let stem = match segment.rfind('.') {
            Some(pos) if pos > 0 => &segment[..pos],
            _ => segment.as_str(),
        };
        if config.reserved_names.iter().any(|r| {
            r.eq_ignore_ascii_case(segment) || r.eq_ignore_ascii_case(stem)
        }) {
            issues.push(AuditIssue {
                issue_type: AuditIssueType::ReservedName,
                severity: IssueSeverity::Critical,
                message: format!(
                    "Name '{}' is a reserved Windows/SharePoint name",
                    segment
                ),
                suggestion: Some(format!("_{}", segment)),
            });
            status = ComplianceStatus::ReservedName;
        }

        // Espaces/points en début ou fin de segment : interdits par SharePoint,
        // corrigibles par le remediator (`NameCorrected`, jamais bloquant).
        let starts_space_or_dot = segment.starts_with([' ', '.']);
        let ends_space = segment.ends_with(' ');
        let ends_dot = segment.ends_with('.');
        if starts_space_or_dot {
            issues.push(AuditIssue {
                issue_type: AuditIssueType::LeadingSpaces,
                severity: IssueSeverity::Warning,
                message: format!(
                    "Name segment '{}' starts with a space or a dot",
                    segment
                ),
                suggestion: Some("Remove leading spaces/dots".to_string()),
            });
            if status == ComplianceStatus::Ready {
                status = ComplianceStatus::NameCorrected;
            }
        }
        if ends_space {
            issues.push(AuditIssue {
                issue_type: AuditIssueType::TrailingSpaces,
                severity: IssueSeverity::Warning,
                message: format!("Name segment '{}' ends with a space", segment),
                suggestion: Some("Remove trailing spaces".to_string()),
            });
            if status == ComplianceStatus::Ready {
                status = ComplianceStatus::NameCorrected;
            }
        }
        if ends_dot {
            issues.push(AuditIssue {
                issue_type: AuditIssueType::TrailingDots,
                severity: IssueSeverity::Warning,
                message: format!("Name segment '{}' ends with a dot", segment),
                suggestion: Some("Remove trailing dots".to_string()),
            });
            if status == ComplianceStatus::Ready {
                status = ComplianceStatus::NameCorrected;
            }
        }
    }

    // Limite sur le chemin relatif complet normalisé (segments joints par `/`).
    let normalized_relative_path = segments.join("/");
    let normalized_len = normalized_relative_path.chars().count();
    if normalized_len > config.max_path_length {
        issues.push(AuditIssue {
            issue_type: AuditIssueType::PathTooLong,
            severity: IssueSeverity::Error,
            message: format!(
                "Path length {} exceeds SharePoint maximum of {} characters",
                normalized_len, config.max_path_length
            ),
            suggestion: Some(format!(
                "Truncate path to fit {} characters",
                config.max_path_length
            )),
        });
        if status == ComplianceStatus::Ready {
            status = ComplianceStatus::PathTooLong;
        }
    }

    if issues.is_empty() {
        status = ComplianceStatus::Ready;
    }

    Ok(AuditResult {
        file_path: path_str,
        name,
        extension: path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_string()),
        size_bytes: 0,
        status,
        issues,
        suggested_name: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Chemin imbriqué valide : le `\` est un séparateur, pas un caractère interdit.
    #[test]
    fn chemin_imbrique_valide_aucune_erreur() {
        let result =
            check_file(&PathBuf::from(r"SousDossier\Document_2026.pdf"), &AuditConfig::default())
                .unwrap();
        assert!(result.issues.is_empty(), "issues: {:?}", result.issues);
        assert_eq!(result.status, ComplianceStatus::Ready);
    }

    /// `&`, `#`, `%`, `{`, `}` sont autorisés par SharePoint Online :
    /// aucun de ces caractères ne doit générer d'erreur.
    #[test]
    fn esperluette_dans_nom_passe_l_audit_sans_erreur() {
        for name in [
            "Marché & Contrat_2026.pdf",
            "Doc#2026.pdf",
            "Rapport%2026.pdf",
            "Budget{2026}.pdf",
            "Note}finale.pdf",
        ] {
            let result = check_file(&PathBuf::from(name), &AuditConfig::default()).unwrap();
            assert!(
                result.issues.is_empty(),
                "{name:?} ne devrait générer aucune erreur, issues: {:?}",
                result.issues
            );
            assert_eq!(result.status, ComplianceStatus::Ready, "{name:?}");
        }
    }

    /// Les caractères officiellement interdits (`"`, `*`, `:`, `<`, `>`, `?`, `|`)
    /// dans un segment restent bloquants, même dans un chemin imbriqué.
    /// (`/` et `\` sont des séparateurs : ils ne peuvent pas figurer dans un
    /// segment après découpage, ils sont donc couverts hors de cette liste.)
    #[test]
    fn caracteres_interdits_dans_segment_generent_erreur() {
        let config = AuditConfig::default();
        for c in ['"', '*', ':', '<', '>', '?', '|'] {
            let path = PathBuf::from(format!(r"SousDossier\Doc{c}2026.pdf"));
            let result = check_file(&path, &config).unwrap();
            assert!(
                result
                    .issues
                    .iter()
                    .any(|i| i.issue_type == AuditIssueType::InvalidChars
                        && i.severity == IssueSeverity::Error),
                "caractère {c:?} non bloqué, issues: {:?}",
                result.issues
            );
            assert_eq!(result.status, ComplianceStatus::InvalidChars, "{c:?}");
        }
    }

    /// Caractère interdit après un antislash (segment suivant sur Windows,
    /// nom contenant `\` littéral sur non-Windows) : erreur dans tous les cas.
    #[test]
    fn caractere_interdit_apres_antislash_genere_erreur() {
        let result =
            check_file(&PathBuf::from(r"Nom\Avec*Antislash.pdf"), &AuditConfig::default())
                .unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.issue_type == AuditIssueType::InvalidChars),
            "issues: {:?}",
            result.issues
        );
    }

    /// Les caractères de contrôle sont interdits, indépendamment de la config.
    #[test]
    fn caractere_de_controle_genere_erreur() {
        let result =
            check_file(&PathBuf::from("Doc\u{1}2026.pdf"), &AuditConfig::default()).unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.issue_type == AuditIssueType::InvalidChars),
            "issues: {:?}",
            result.issues
        );
        assert_eq!(result.status, ComplianceStatus::InvalidChars);
    }

    /// Espaces/points en début ou fin de segment : corrigibles (`NameCorrected`),
    /// pas bloquants — le remediator les supprime.
    #[test]
    fn espaces_et_points_de_bord_segment_signales_sans_bloquer() {
        let cases: Vec<(PathBuf, AuditIssueType)> = vec![
            (PathBuf::from(" rapport.pdf"), AuditIssueType::LeadingSpaces),
            (PathBuf::from(".rapport.pdf"), AuditIssueType::LeadingSpaces),
            (PathBuf::from("rapport.pdf "), AuditIssueType::TrailingSpaces),
            (PathBuf::from("rapport.pdf."), AuditIssueType::TrailingDots),
        ];
        for (path, expected) in cases {
            let result = check_file(&path, &AuditConfig::default()).unwrap();
            assert!(
                result.issues.iter().any(|i| i.issue_type == expected),
                "{path:?} : issue {expected:?} absente, issues: {:?}",
                result.issues
            );
            assert_eq!(
                result.status,
                ComplianceStatus::NameCorrected,
                "{path:?}"
            );
        }
    }

    /// Nom réservé détecté sur un segment de dossier, pas seulement le fichier,
    /// et sur le radical avant extension (`CON.txt`) comme côté remediator.
    #[test]
    fn nom_reserve_sur_segment_parent_genere_erreur() {
        let config = AuditConfig::default();
        for path in [
            PathBuf::from(r"CON\Document_2026.pdf"),
            PathBuf::from("CON.txt"),
            PathBuf::from("aux.doc"),
            PathBuf::from("COM0.txt"),
            PathBuf::from("lpt9.txt"),
            PathBuf::from("_vti_"),
            PathBuf::from("desktop.ini"),
            PathBuf::from("forms"),
        ] {
            let result = check_file(&path, &config).unwrap();
            assert!(
                result
                    .issues
                    .iter()
                    .any(|i| i.issue_type == AuditIssueType::ReservedName),
                "{path:?} : nom réservé non détecté, issues: {:?}",
                result.issues
            );
            assert_eq!(result.status, ComplianceStatus::ReservedName, "{path:?}");
        }
    }

    /// Limite de 400 sur le chemin relatif complet normalisé (segments joints par `/`).
    #[test]
    fn chemin_relatif_superieur_400_genere_erreur() {
        let long_segment = "a".repeat(395);
        let path = PathBuf::from(format!(r"SousDossier\{long_segment}.pdf"));
        let result = check_file(&path, &AuditConfig::default()).unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.issue_type == AuditIssueType::PathTooLong),
            "issues: {:?}",
            result.issues
        );
    }
}

