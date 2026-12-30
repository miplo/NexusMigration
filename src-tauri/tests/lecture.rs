//! Lecture du contenu par de vrais processus séparés.
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use tauri_app_lib::content_reader::{ContentReader, Document};

fn reader() -> ContentReader {
    ContentReader::new(Some(PathBuf::from(env!("CARGO_BIN_EXE_tauri-app"))))
}

/// PDF minimal, texte en clair.
fn pdf(text: &str) -> Vec<u8> {
    let stream = format!("BT /F1 12 Tf 50 700 Td ({text}) Tj ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_string(),
        format!("<< /Length {} >>\nstream\n{stream}\nendstream", stream.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut out = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", i + 1));
    }
    let start = out.len();
    out.push_str("xref\n0 6\n0000000000 65535 f \n");
    offsets.iter().for_each(|o| out.push_str(&format!("{o:010} 00000 n \n")));
    out.push_str(&format!("trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF"));
    out.into_bytes()
}

#[test]
fn contenus_lus_et_fichiers_abimes_sans_consequence() {
    let dir = tempfile::tempdir().unwrap();
    let good = pdf("Certificat medical : N. secu 2 55 08 14 168 025 38, arret de travail");
    let mut names = Vec::new();
    // Un bon document sur cinq, entouré de copies abîmées au hasard.
    let mut seed = 7u64;
    for i in 0..100 {
        let name = format!("scan{i:03}.pdf");
        let mut bytes = good.clone();
        if i % 5 != 0 {
            for _ in 0..12 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let at = (seed >> 33) as usize % bytes.len();
                bytes[at] = (seed >> 24) as u8;
            }
        }
        std::fs::write(dir.path().join(&name), bytes).unwrap();
        names.push(name);
    }
    let paths: Vec<PathBuf> = names.iter().map(|n| dir.path().join(n)).collect();
    let documents: Vec<Document> = paths.iter().zip(&names).map(|(path, name)| Document { path, relative_path: name }).collect();
    let results = reader().read(&documents, &AtomicBool::new(false));
    assert_eq!(results.len(), 100);
    for (i, (found, status)) in results.iter().enumerate().filter(|(i, _)| i % 5 == 0) {
        assert_eq!(status.unwrap().as_str(), "read", "{i}");
        assert!(found.reasons.iter().any(|r| r == "nir") && found.reasons.iter().any(|r| r == "sante:certificat médical"), "{:?}", found.reasons);
    }
}

#[test]
fn sans_processus_ou_a_l_arret_le_nom_suffit() {
    let documents = [Document { path: std::path::Path::new("/absent/RH/arret maladie.pdf"), relative_path: "RH/arret maladie.pdf" }];
    let absent = ContentReader::new(Some(PathBuf::from("/programme/absent"))).read(&documents, &AtomicBool::new(false));
    assert_eq!((absent[0].0.reasons.as_slice(), absent[0].1.unwrap().as_str()), (["sante:arrêt maladie".to_string()].as_slice(), "error"));
    let stopped = reader().read(&documents, &AtomicBool::new(true));
    assert_eq!((stopped[0].0.reasons.len(), stopped[0].1), (1, None));
}
