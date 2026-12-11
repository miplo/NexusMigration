use serde::{Deserialize, Serialize};
use std::path::Path;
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
            forbidden_chars: vec![
                '"', '#', '%', '&', '*', ':', '<', '>', '?', '/', '\\', '{', '|', '}',
            ],
            reserved_names: vec![
                "CON",
                "PRN",
                "AUX",
                "NUL",
                "COM1",
                "COM2",
                "COM3",
                "COM4",
                "COM5",
                "COM6",
                "COM7",
                "COM8",
                "COM9",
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

    for c in path_str.chars() {
        if config.forbidden_chars.contains(&c) {
            issues.push(AuditIssue {
                issue_type: AuditIssueType::InvalidChars,
                severity: IssueSeverity::Error,
                message: format!("Character '{}' is forbidden in SharePoint file names", c),
                suggestion: Some("_".to_string()),
            });
            status = ComplianceStatus::InvalidChars;
        }
    }

    if config
        .reserved_names
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&name))
    {
        issues.push(AuditIssue {
            issue_type: AuditIssueType::ReservedName,
            severity: IssueSeverity::Critical,
            message: format!("Name '{}' is a reserved Windows/SharePoint name", name),
            suggestion: Some(format!("_{}", name)),
        });
        status = ComplianceStatus::ReservedName;
    }

    if path_str.chars().count() > config.max_path_length {
        issues.push(AuditIssue {
            issue_type: AuditIssueType::PathTooLong,
            severity: IssueSeverity::Error,
            message: format!(
                "Path length {} exceeds SharePoint maximum of {} characters",
                path_str.chars().count(),
                config.max_path_length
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

