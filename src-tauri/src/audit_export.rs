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

/// Décision en toutes lettres : choix, destination, responsable, commentaire, date.
pub fn decision_fields(decision: Option<&db::FileDecision>) -> [String; 5] {
    let Some(d) = decision else { return Default::default() };
    let choice = match d.choice.as_str() {
        "migrate" => "Migrer",
        "keep" => "Laisser hors de SharePoint",
        "archive" => "Archiver",
        "delete" => "À supprimer",
        "waiting" => "En attente",
        other => other,
    };
    let choice = if d.outdated { format!("{choice} (à revoir : fichier modifié depuis)") } else { choice.to_string() };
    let date = d.decided_at.get(..10).unwrap_or_default().to_string();
    [choice, d.target.clone(), d.owner.clone(), d.comment.clone(), date]
}

pub fn build_sensitive_csv(rows: &[db::SensitiveRow]) -> String {
    let mut out = String::from("\u{FEFF}chemin;sensibilite;repere_par;contenu;taille_octets;modifie_le;decision;destination_retenue;responsable;commentaire;decide_le\r\n");
    for row in rows {
        let d = decision_fields(row.decision.as_ref());
        out.push_str(&csv_line(&[
            &row.relative_path,
            sensitivity_label(&row.level),
            &crate::dlp_scanner::reason_labels(row.reasons.as_deref().unwrap_or_default()),
            crate::doc_text::describe(row.content_status.as_deref().unwrap_or_default()),
            &row.size_bytes.to_string(),
            row.modified_at.get(..10).unwrap_or_default(),
            &d[0],
            &d[1],
            &d[2],
            &d[3],
            &d[4],
        ]));
    }
    out
}

/// Écrit la liste des fichiers sensibles d'une analyse et retourne leur nombre.
pub fn export_sensitive_csv_to_file(conn: &Connection, session_id: i64, output_path: &Path) -> Result<usize, String> {
    let rows = db::list_sensitive_rows(conn, session_id).map_err(|e| format!("Lecture des fichiers sensibles impossible : {e}"))?;
    std::fs::write(output_path, build_sensitive_csv(&rows))
        .map_err(|e| format!("Écriture impossible ({}) : {e}", output_path.display()))?;
    Ok(rows.len())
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
    fn csv_des_fichiers_sensibles() {
        let decision = db::FileDecision { choice: "keep".into(), target: String::new(), owner: "DRH".into(), comment: "Voir; archives".into(), decided_at: "2026-12-30T10:00:00Z".into(), outdated: true };
        let row = db::SensitiveRow { relative_path: "RH/a.pdf".into(), level: "restricted".into(), reasons: Some("nir;sante:MDPH".into()), size_bytes: 12, modified_at: "2026-01-02T00:00:00Z".into(), content_status: Some("partial".into()), decision: Some(decision) };
        assert_eq!(
            build_sensitive_csv(&[row]).lines().nth(1).unwrap(),
            "RH/a.pdf;Restreint;Numéro de sécurité sociale, Santé ou social : MDPH;Lu en partie;12;2026-01-02;Laisser hors de SharePoint (à revoir : fichier modifié depuis);;DRH;\"Voir; archives\";2026-12-30"
        );
    }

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
