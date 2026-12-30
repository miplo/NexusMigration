//! Export CSV des anomalies de noms. NexusMigration lit et signale : aucune
//! fonction ne copie, ne renomme ni ne supprime les fichiers analysés.

use std::path::Path;

use rusqlite::Connection;

use crate::db::{self, AuditExportRow};
use crate::sharepoint_audit::describe;

/// Ligne CSV séparée par des points-virgules (Excel en français), échappée
/// selon la RFC 4180.
pub fn csv_line(fields: &[&str]) -> String {
    let escaped: Vec<String> = fields
        .iter()
        .map(|f| if f.contains([';', '"', '\r', '\n']) { format!("\"{}\"", f.replace('"', "\"\"")) } else { (*f).to_string() })
        .collect();
    escaped.join(";") + "\r\n"
}

pub fn sensitivity_label(level: &str) -> &'static str {
    match level {
        "restricted" => "Restreint",
        "confidential" => "Confidentiel",
        _ => "",
    }
}

fn severity_label(severity: &str) -> &'static str {
    match severity {
        "info" => "Info",
        "warning" => "Avertissement",
        "error" => "Erreur",
        "critical" => "Critique",
        _ => "",
    }
}

pub fn build_audit_csv(rows: &[AuditExportRow]) -> String {
    let mut out = String::from("\u{FEFF}chemin;gravite;probleme;nom_propose;sensibilite;repere_par\r\n");
    for row in rows {
        out.push_str(&csv_line(&[
            &row.relative_path,
            severity_label(&row.severity),
            &describe(&row.issue_type, &row.relative_path),
            row.proposed_path.as_deref().unwrap_or_default(),
            sensitivity_label(&row.sensitivity_level),
            &crate::dlp_scanner::reason_labels(row.sensitivity_reasons.as_deref().unwrap_or_default()),
        ]));
    }
    out
}

/// Écrit les anomalies d'une analyse et retourne leur nombre.
pub fn export_audit_csv_to_file(conn: &Connection, session_id: i64, output_path: &Path) -> Result<usize, String> {
    let rows = db::get_audit_export_rows(conn, session_id).map_err(|e| format!("Lecture des anomalies impossible : {e}"))?;
    std::fs::write(output_path, build_audit_csv(&rows))
        .map_err(|e| format!("Écriture impossible ({}) : {e}", output_path.display()))?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_des_anomalies() {
        let row = AuditExportRow {
            relative_path: "A/note; \"v1\" .pdf ".into(),
            proposed_path: Some("A/note; _v1_ .pdf".into()),
            issue_type: "leading_trailing_spaces".into(),
            severity: "warning".into(),
            sensitivity_level: "confidential".into(),
            sensitivity_reasons: Some("iban;bic_swift".into()),
        };
        let csv = build_audit_csv(&[row]);
        assert!(csv.starts_with('\u{FEFF}'));
        assert_eq!(
            csv.lines().nth(1).unwrap(),
            "\"A/note; \"\"v1\"\" .pdf \";Avertissement;Espace au début ou à la fin du nom;\"A/note; _v1_ .pdf\";Confidentiel;IBAN, BIC"
        );
    }
}
