//! Recherche de doublons par le contenu, quel que soit le nom des fichiers.
//!
//! Seules des tailles identiques sont comparées : d'abord le début et la fin,
//! puis le contenu entier (SHA-256). Sans lecture complète, un doublon reste
//! une possibilité, jamais une certitude.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use regex::Regex;

use crate::org_analyzer::{hash_file, Sha256State};
use crate::text_match::fold;

/// Au-delà, le contenu n'est pas lu en entier.
pub const FULL_READ_MAX: i64 = 100 * 1024 * 1024;
const SAMPLE: u64 = 64 * 1024;
/// Erreur retournée quand l'utilisateur arrête l'opération (reconnue par l'interface).
pub const STOPPED: &str = "operation_stopped";

pub struct Candidate<'a> {
    pub path: &'a str,
    pub size: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doubt {
    /// Même taille, même début et même fin, mais trop gros pour une lecture entière.
    Large,
    /// Même taille et même nom, mais contenu illisible.
    Unreadable,
}

/// Groupes d'au moins deux fichiers, désignés par leur rang dans la liste reçue.
#[derive(Debug, Default)]
pub struct Found {
    pub identical: Vec<Vec<usize>>,
    pub doubtful: Vec<(Vec<usize>, Doubt)>,
}

/// Avancement : part accomplie (0 à 1), fichiers comparés, total.
pub type Progress<'a> = &'a dyn Fn(f64, i64, i64);

pub fn find(root: &Path, files: &[Candidate], stop: &AtomicBool, progress: Progress) -> Result<Found, String> {
    let mut by_size: HashMap<i64, Vec<usize>> = HashMap::new();
    for (i, f) in files.iter().enumerate().filter(|(_, f)| f.size > 0) {
        by_size.entry(f.size).or_default().push(i);
    }
    let mut groups: Vec<Vec<usize>> = by_size.into_values().filter(|g| g.len() > 1).collect();
    groups.sort_unstable();
    let total: usize = groups.iter().map(Vec::len).sum();
    let mut done = 0;
    let mut step = |offset: f64, count: usize| -> Result<(), String> {
        done += 1;
        if done % 100 == 0 || done == count {
            progress(offset + 0.5 * done as f64 / count as f64, done as i64, count as i64);
        }
        if done == count {
            done = 0;
        }
        if stop.load(Ordering::SeqCst) { Err(STOPPED.to_string()) } else { Ok(()) }
    };

    let mut found = Found::default();
    let mut to_read: Vec<Vec<usize>> = Vec::new();
    for group in groups {
        let size = files[group[0]].size;
        let mut alike: HashMap<String, Vec<usize>> = HashMap::new();
        let mut unreadable = Vec::new();
        for &i in &group {
            match sample_hash(&full_path(root, files[i].path), size as u64) {
                Some(hash) => alike.entry(hash).or_default().push(i),
                None => unreadable.push(i),
            }
            step(0.0, total)?;
        }
        found.doubtful.extend(same_name_groups(files, &group, &unreadable).into_iter().map(|g| (g, Doubt::Unreadable)));
        for same in alike.into_values().filter(|g| g.len() > 1) {
            if size as u64 <= SAMPLE {
                found.identical.push(same);
            } else if size > FULL_READ_MAX {
                found.doubtful.push((same, Doubt::Large));
            } else {
                to_read.push(same);
            }
        }
    }

    let total: usize = to_read.iter().map(Vec::len).sum();
    for group in to_read {
        let mut alike: HashMap<String, Vec<usize>> = HashMap::new();
        let mut unreadable = Vec::new();
        for &i in &group {
            match hash_file(&full_path(root, files[i].path)) {
                Some(hash) => alike.entry(hash).or_default().push(i),
                None => unreadable.push(i),
            }
            step(0.5, total)?;
        }
        found.doubtful.extend(same_name_groups(files, &group, &unreadable).into_iter().map(|g| (g, Doubt::Unreadable)));
        found.identical.extend(alike.into_values().filter(|g| g.len() > 1));
    }
    found.identical.sort_unstable();
    Ok(found)
}

fn full_path(root: &Path, relative: &str) -> PathBuf {
    root.join(relative.replace('/', std::path::MAIN_SEPARATOR_STR))
}

/// Empreinte du début et de la fin ; du fichier entier s'il est petit. `None`
/// s'il est illisible, ou si sa taille a changé depuis l'analyse.
fn sample_hash(path: &Path, size: u64) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() != size {
        return None;
    }
    let mut state = Sha256State::new();
    let mut buffer = Vec::with_capacity(SAMPLE as usize);
    (&mut file).take(SAMPLE).read_to_end(&mut buffer).ok()?;
    state.update(&buffer);
    if size > SAMPLE {
        buffer.clear();
        file.seek(SeekFrom::Start(size.saturating_sub(SAMPLE).max(SAMPLE))).ok()?;
        file.read_to_end(&mut buffer).ok()?;
        state.update(&buffer);
    }
    Some(state.finish_hex())
}

/// Fichiers illisibles qui portent le même nom qu'un autre fichier du groupe.
fn same_name_groups(files: &[Candidate], group: &[usize], unreadable: &[usize]) -> Vec<Vec<usize>> {
    if unreadable.is_empty() {
        return Vec::new();
    }
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for &i in group {
        by_name.entry(original_name(files[i].path)).or_default().push(i);
    }
    let mut same: Vec<Vec<usize>> = by_name.into_values().filter(|g| g.len() > 1 && g.iter().any(|i| unreadable.contains(i))).collect();
    same.sort_unstable();
    same
}

/// Marques ajoutées par Windows, les navigateurs ou l'usage : « Copie de x »,
/// « x - Copie », « x - Copie (2) », « x (1) ».
fn copy_marks() -> &'static [Regex; 2] {
    static RE: OnceLock<[Regex; 2]> = OnceLock::new();
    RE.get_or_init(|| {
        [
            Regex::new(r"^(?:copie|copy)(?: \(\d{1,2}\))? (?:de|of) ").expect("préfixe de copie"),
            Regex::new(r"(?:[ _-]+(?:copie|copy)(?: ?\(?\d{1,2}\)?)?| ?\(\d{1,2}\))$").expect("suffixe de copie"),
        ]
    })
}

/// Nom de fichier normalisé, sans les marques de copie.
fn original_name(path: &str) -> String {
    let name = fold(path.rsplit('/').next().unwrap_or(path));
    let (stem, extension) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name.as_str(), ""),
    };
    let [prefix, suffix] = copy_marks();
    let stem = prefix.replace(stem, "");
    format!("{}{extension}", suffix.replace(&stem, ""))
}

/// Vrai si le nom désigne une copie : l'autre exemplaire est alors préféré.
pub fn looks_like_copy(path: &str) -> bool {
    original_name(path) != fold(path.rsplit('/').next().unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(root: &Path, names: &[(&str, i64)]) -> Found {
        let files: Vec<Candidate> = names.iter().map(|&(path, size)| Candidate { path, size }).collect();
        find(root, &files, &AtomicBool::new(false), &|_, _, _| {}).unwrap()
    }

    #[test]
    fn doublons_quel_que_soit_le_nom() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &[u8]| std::fs::write(dir.path().join(name), content).unwrap();
        for name in ["rapport.docx", "rapport - Copie.docx", "autre nom.docx"] { write(name, b"ABCDEFGH"); }
        write("different.docx", b"ABCDEFGX");
        // Même début et même fin, milieu différent : pas un doublon.
        let mut big = vec![1u8; 300_000];
        write("a.bin", &big);
        write("b.bin", &big);
        big[150_000] = 2;
        write("c.bin", &big);
        let found = run(dir.path(), &[("rapport.docx", 8), ("rapport - Copie.docx", 8), ("autre nom.docx", 8), ("different.docx", 8), ("a.bin", 300_000), ("b.bin", 300_000), ("c.bin", 300_000)]);
        assert_eq!(found.identical, [vec![0, 1, 2], vec![4, 5]]);
        assert!(found.doubtful.is_empty());
    }

    #[test]
    fn illisible_ou_trop_gros_reste_un_doute() {
        let dir = tempfile::tempdir().unwrap();
        // Illisibles : seul un nom identique, marques de copie à part, éveille un doute.
        let found = run(dir.path(), &[("a/plan.pdf", 9), ("b/plan (2).pdf", 9), ("b/note.pdf", 9)]);
        assert_eq!((found.identical.len(), found.doubtful), (0, vec![(vec![0, 1], Doubt::Unreadable)]));
        for name in ["x.iso", "y.iso"] {
            std::fs::File::create(dir.path().join(name)).unwrap().set_len(FULL_READ_MAX as u64 + 1).unwrap();
        }
        let found = run(dir.path(), &[("x.iso", FULL_READ_MAX + 1), ("y.iso", FULL_READ_MAX + 1)]);
        assert_eq!((found.identical.len(), found.doubtful), (0, vec![(vec![0, 1], Doubt::Large)]));
    }

    #[test]
    fn arret_demande() {
        let files = [Candidate { path: "a", size: 1 }, Candidate { path: "b", size: 1 }];
        assert_eq!(find(Path::new("/absent"), &files, &AtomicBool::new(true), &|_, _, _| {}).unwrap_err(), STOPPED);
    }

    #[test]
    fn noms_de_copie() {
        for name in ["Copie de plan.pdf", "plan - Copie.pdf", "plan - Copie (2).pdf", "plan (1).pdf", "Copy of plan.pdf", "plan_copie.pdf"] {
            assert!(looks_like_copy(name), "{name}");
            assert_eq!(original_name(name), "plan.pdf");
        }
        for name in ["plan.pdf", "Budget (2024).pdf", "photocopie.pdf", "Copieur.pdf"] {
            assert!(!looks_like_copy(name), "{name}");
        }
    }
}
