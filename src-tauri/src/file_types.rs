//! Types de fichiers que SharePoint Online accepte, mais où ils ne rendront pas
//! le service attendu.

use crate::db::AuditIssueType;

const TYPES: &[(AuditIssueType, &[&str])] = &[
    (AuditIssueType::TypeDatabase, &["accdb", "accde", "accdr", "mdb", "mde", "adp", "odb", "dbf", "mdf", "ldf", "fdb", "sqlite", "sqlite3", "db3"]),
    (AuditIssueType::TypeMailbox, &["pst", "ost"]),
    (AuditIssueType::TypeShortcut, &["lnk"]),
    (AuditIssueType::TypeNotebook, &["one", "onetoc2"]),
    (AuditIssueType::TypeProgram, &["exe", "msi", "dll", "bat", "cmd", "ps1", "vbs", "scr"]),
    (AuditIssueType::TypeDiskImage, &["iso", "vhd", "vhdx", "vmdk", "vdi", "ova", "wim"]),
    (AuditIssueType::TypeLinked, &["dwg", "rvt", "qgs", "qgz", "indd", "prproj"]),
];

pub fn unsuitable(name: &str) -> Option<AuditIssueType> {
    let (stem, extension) = name.trim_end().rsplit_once('.')?;
    let extension = extension.to_lowercase();
    if stem.is_empty() {
        return None;
    }
    TYPES.iter().find(|(_, list)| list.contains(&extension.as_str())).map(|(kind, _)| *kind)
}

/// Vrai si le fichier demande un autre traitement qu'une copie. Un plan ou une
/// mise en page se migre, une fois ses liens vérifiés.
pub fn needs_other_handling(kind: AuditIssueType) -> bool {
    kind != AuditIssueType::TypeLinked
}

/// Explication du CSV. (L'interface a la sienne, dans la langue choisie.)
pub fn describe(code: &str) -> Option<&'static str> {
    Some(match code {
        "type_database" => "Base de données : le travail à plusieurs n'y fonctionnerait pas ; la laisser sur un serveur ou la remplacer",
        "type_mailbox" => "Archive Outlook : l'importer plutôt dans une boîte aux lettres",
        "type_shortcut" => "Raccourci Windows : il pointera vers l'ancien emplacement",
        "type_notebook" => "Bloc-notes OneNote : le déplacer depuis OneNote, pas par copie",
        "type_program" => "Programme ou script : à laisser hors de SharePoint",
        "type_disk_image" => "Image disque : à laisser sur un espace de stockage",
        "type_linked" => "Peut dépendre d'autres fichiers : vérifier les liens après la migration",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_inadaptes() {
        assert_eq!(unsuitable("Suivi.ACCDB"), Some(AuditIssueType::TypeDatabase));
        assert_eq!(unsuitable("archive.pst"), Some(AuditIssueType::TypeMailbox));
        assert!(!needs_other_handling(unsuitable("plan.dwg").unwrap()));
        for name in ["rapport.docx", "sans extension", ".exe", "tableau.xlsx"] {
            assert_eq!(unsuitable(name), None, "{name}");
        }
        for (kind, _) in TYPES {
            assert!(describe(kind.as_str()).is_some());
        }
    }
}
