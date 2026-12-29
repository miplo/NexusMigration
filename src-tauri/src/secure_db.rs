//! Base locale chiffrée (SQLCipher, AES-256).
//!
//! L'inventaire désigne les fichiers contenant des données de santé, bancaires
//! ou RH : cette cartographie est elle-même sensible. La clé, propre au poste et
//! au compte Windows, n'existe que dans le Gestionnaire d'identifiants.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rusqlite::Connection;

const KEYRING_SERVICE: &str = "NexusMigration";
const KEYRING_ACCOUNT: &str = "database-key";
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

type Key = [u8; 32];

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn is_plaintext(path: &Path) -> bool {
    let mut head = [0u8; 16];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == SQLITE_MAGIC
}

fn exists_with_content(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.len() > 0)
}

/// Clé enregistrée, ou `None` si le Gestionnaire confirme son absence. Toute
/// autre erreur remonte : elle ne doit pas conduire à créer une nouvelle clé.
fn load_key(entry: &keyring::Entry) -> Result<Option<Key>, String> {
    match entry.get_password() {
        Ok(secret) => B64
            .decode(secret.trim())
            .ok()
            .and_then(|b| Key::try_from(b).ok())
            .map(Some)
            .ok_or_else(|| "Clé de la base invalide dans le Gestionnaire d'identifiants Windows.".to_string()),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(format!("Gestionnaire d'identifiants Windows inaccessible : {e}")),
    }
}

fn create_key(entry: &keyring::Entry) -> Result<Key, String> {
    let mut key = Key::default();
    getrandom::fill(&mut key).map_err(|e| format!("Génération de la clé impossible : {e}"))?;
    entry
        .set_password(&B64.encode(key))
        .map_err(|e| format!("Enregistrement de la clé impossible : {e}"))?;
    match load_key(entry)? {
        Some(stored) if stored == key => Ok(key),
        _ => Err("La clé de la base n'a pas été conservée par le Gestionnaire d'identifiants Windows.".to_string()),
    }
}

/// Ouvre la base de l'application, en la chiffrant au besoin.
pub fn open(path: &Path) -> Result<Connection, String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .map_err(|e| format!("Gestionnaire d'identifiants Windows inaccessible : {e}"))?;
    let key = match load_key(&entry)? {
        Some(key) => key,
        None => {
            // Clé perdue (compte Windows réinitialisé) : la base est illisible. Elle est mise de
            // côté, jamais effacée ; les analyses peuvent être relancées depuis les sources.
            if exists_with_content(path) && !is_plaintext(path) {
                let aside = with_suffix(path, &format!(".illisible-{}", chrono::Utc::now().format("%Y%m%d%H%M%S")));
                fs::rename(path, &aside).map_err(|e| format!("Mise de côté de la base illisible impossible : {e}"))?;
            }
            create_key(&entry)?
        }
    };
    open_with_key(path, &key)
}

fn key_literal(key: &Key) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    format!("x'{hex}'")
}

fn unlock(path: &Path, key: &Key) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| format!("Ouverture de la base impossible : {e}"))?;
    conn.pragma_update(None, "key", key_literal(key)).map_err(|e| format!("Déverrouillage de la base impossible : {e}"))?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|e| format!("Déchiffrement de la base impossible ({}) : {e}", path.display()))?;
    Ok(conn)
}

pub fn open_with_key(path: &Path, key: &Key) -> Result<Connection, String> {
    if is_plaintext(path) {
        encrypt_in_place(path, key)?;
    }
    let conn = unlock(path, key)?;
    crate::db::prepare(&conn).map_err(|e| format!("Échec initialisation DB : {e}"))?;
    Ok(conn)
}

/// Remplace une base en clair (≤ v2.0.0) par sa copie chiffrée, une fois
/// celle-ci relue et contrôlée. En cas d'échec, l'original reste intact.
fn encrypt_in_place(path: &Path, key: &Key) -> Result<(), String> {
    let tmp = with_suffix(path, ".chiffrement");
    let _ = fs::remove_file(&tmp);
    let fail = |e: rusqlite::Error| format!("Chiffrement de la base existante impossible : {e}");
    let count = |c: &Connection| -> rusqlite::Result<(i64, i64, i64)> {
        let user_version = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let objects = c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
        let has_files: bool = c.query_row("SELECT count(*) > 0 FROM sqlite_master WHERE name = 'scanned_files'", [], |r| r.get(0))?;
        let files = if has_files { c.query_row("SELECT count(*) FROM scanned_files", [], |r| r.get(0))? } else { 0 };
        Ok((user_version, objects, files))
    };
    let result = (|| {
        let expected = {
            let plain = Connection::open(path).map_err(fail)?;
            let expected = count(&plain).map_err(fail)?;
            let target = tmp.to_str().ok_or("Chemin de base invalide.")?;
            plain
                .execute("ATTACH DATABASE ?1 AS chiffree KEY ?2", rusqlite::params![target, key_literal(key)])
                .map_err(fail)?;
            plain.query_row("SELECT sqlcipher_export('chiffree')", [], |_| Ok(())).map_err(fail)?;
            plain.execute_batch(&format!("PRAGMA chiffree.user_version = {}; DETACH DATABASE chiffree;", expected.0)).map_err(fail)?;
            expected
        };
        if count(&unlock(&tmp, key)?).map_err(fail)? != expected {
            return Err("Chiffrement de la base existante : contrôle de la copie échoué.".to_string());
        }
        fs::rename(&tmp, path).map_err(|e| format!("Remplacement de la base impossible : {e}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = [7; 32];
    const WITNESS: &str = "arret maladie TEMOIN";

    fn contains_witness(path: &Path) -> bool {
        let bytes = fs::read(path).unwrap();
        bytes.windows(WITNESS.len()).any(|w| w == WITNESS.as_bytes())
    }

    #[test]
    fn base_existante_chiffree_sans_perte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nexus_migrate.db");
        {
            let c = crate::db::init_db(path.to_str().unwrap()).unwrap();
            crate::db::create_session(&c, WITNESS, "source").unwrap();
        }
        assert!(contains_witness(&path));
        for _ in 0..2 {
            let c = open_with_key(&path, &KEY).unwrap();
            let sessions = crate::db::list_sessions(&c).unwrap();
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].name, WITNESS);
        }
        assert!(!is_plaintext(&path) && !contains_witness(&path));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        // Mauvaise clé : refus, base inchangée.
        let before = fs::read(&path).unwrap();
        assert!(open_with_key(&path, &[8; 32]).is_err());
        assert_eq!(before, fs::read(&path).unwrap());
    }

    #[test]
    fn nouvelle_base_chiffree() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("neuve.db");
        let c = open_with_key(&path, &KEY).unwrap();
        crate::db::create_session(&c, WITNESS, "source").unwrap();
        drop(c);
        assert!(!is_plaintext(&path) && !contains_witness(&path));
    }

    #[test]
    fn rapports_anterieurs_ecartes_une_seule_fois() {
        let c = Connection::open_in_memory().unwrap();
        crate::db::prepare(&c).unwrap();
        let sid = crate::db::create_session(&c, "s", "src").unwrap();
        crate::db::save_org_report(&c, sid, "{}", "2026-12-01").unwrap();
        crate::db::prepare(&c).unwrap();
        assert!(crate::db::load_org_report(&c, sid).unwrap().is_some());
        c.pragma_update(None, "user_version", 0).unwrap();
        crate::db::prepare(&c).unwrap();
        assert!(crate::db::load_org_report(&c, sid).unwrap().is_none());
        assert_eq!(crate::db::list_sessions(&c).unwrap().len(), 1);
    }
}
