//! Texte des documents PDF, Word, Excel et assimilés.
//!
//! Exécuté seulement dans le processus de lecture (`content_reader`) : un fichier
//! abîmé peut faire échouer ces bibliothèques sans toucher à l'application.
//! Le format est reconnu au contenu : un « .xls » exporté d'un logiciel métier
//! est souvent une page HTML.

use std::io::{Cursor, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use calamine::{Data, Reader as _};
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::text_match::decode_text;

pub const EXTENSIONS: &[&str] = &[
    "pdf", "doc", "dot", "docx", "docm", "dotx", "odt", "rtf", "xls", "xlsx", "xlsm", "xlsb", "ods", "pptx", "pptm", "odp",
];
/// Au-delà, le fichier n'est pas lu.
pub const MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Texte gardé : largement de quoi reconnaître un document.
const MAX_CHARS: usize = 400_000;
/// Temps accordé à un document avant de se contenter de ce qui est lu.
const SOFT_LIMIT: Duration = Duration::from_secs(10);
/// Moins de lettres et de chiffres par page : une image, pas du texte.
const MIN_CHARS_PER_PAGE: usize = 15;

/// Ce qu'a donné la lecture du contenu d'un document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStatus {
    Read,
    /// Seul le début a été lu.
    Partial,
    /// PDF numérisé : des images, sans texte.
    NoText,
    /// Protégé par un mot de passe.
    Protected,
    TooLarge,
    /// Conservé hors ligne : le lire le ferait télécharger.
    Offline,
    /// Abîmé, ou format non reconnu.
    Error,
}

impl ContentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Partial => "partial",
            Self::NoText => "no_text",
            Self::Protected => "protected",
            Self::TooLarge => "too_large",
            Self::Offline => "offline",
            Self::Error => "error",
        }
    }
}

/// Explication du CSV. (L'interface a la sienne, dans la langue choisie.)
pub fn describe(status: &str) -> &'static str {
    match status {
        "read" => "Lu",
        "partial" => "Lu en partie",
        "no_text" => "Numérisé, sans texte : à vérifier à l'œil",
        "protected" => "Protégé par un mot de passe",
        "too_large" => "Non lu : plus de 50 Mo",
        "offline" => "Non lu : conservé hors ligne",
        "error" => "Non lu : abîmé ou format non reconnu",
        _ => "",
    }
}

pub fn is_document(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, e)| EXTENSIONS.contains(&e.trim_end().to_lowercase().as_str()))
}

pub fn extract(path: &Path) -> (ContentStatus, String) {
    let Ok(metadata) = std::fs::metadata(path) else { return (ContentStatus::Error, String::new()) };
    if is_offline(&metadata) {
        return (ContentStatus::Offline, String::new());
    }
    if metadata.len() > MAX_BYTES {
        return (ContentStatus::TooLarge, String::new());
    }
    match std::fs::read(path) {
        Ok(bytes) => extract_bytes(bytes),
        Err(_) => (ContentStatus::Error, String::new()),
    }
}

#[cfg(windows)]
fn is_offline(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    metadata.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(not(windows))]
fn is_offline(_metadata: &std::fs::Metadata) -> bool {
    false
}

type Extracted = Result<(ContentStatus, String), ContentStatus>;

fn extract_bytes(bytes: Vec<u8>) -> (ContentStatus, String) {
    let head = &bytes[..bytes.len().min(1024)];
    let result = if head.windows(5).any(|w| w == b"%PDF-") {
        pdf(&bytes)
    } else if bytes.starts_with(b"PK\x03\x04") {
        zipped(bytes)
    } else if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        compound(bytes)
    } else if bytes.starts_with(b"{\\rtf") {
        Ok(finish(rtf(&bytes)))
    } else {
        plain(&bytes)
    };
    result.unwrap_or_else(|status| (status, String::new()))
}

/// Statut selon la quantité de texte, et coupe à la limite.
fn finish(text: String) -> (ContentStatus, String) {
    // Ligatures et coupures de fin de ligne des PDF : « ﬁche », « médi-\ncal ».
    let mut text = [("ﬁ", "fi"), ("ﬂ", "fl"), ("ﬀ", "ff"), ("ﬃ", "ffi"), ("ﬄ", "ffl"), ("\u{ad}", ""), ("-\r\n", ""), ("-\n", "")]
        .iter()
        .fold(text, |t, (from, to)| if t.contains(from) { t.replace(from, to) } else { t });
    match text.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => {
            text.truncate(end);
            (ContentStatus::Partial, text)
        }
        None => (ContentStatus::Read, text),
    }
}

// ---------------------------------------------------------------- PDF

fn pdf(bytes: &[u8]) -> Extracted {
    let mut doc = pdf_extract::Document::load_mem(bytes).map_err(|e| {
        let reason = format!("{e:?}").to_lowercase();
        if reason.contains("password") || reason.contains("decrypt") { ContentStatus::Protected } else { ContentStatus::Error }
    })?;
    // Un PDF peut limiter l'impression sans demander de mot de passe à l'ouverture.
    if doc.is_encrypted() && doc.decrypt("").is_err() {
        return Err(ContentStatus::Protected);
    }
    let started = Instant::now();
    let pages: Vec<u32> = doc.get_pages().into_keys().collect();
    let (mut text, mut read, mut failed) = (String::new(), 0usize, 0usize);
    for &page in &pages {
        if text.len() > MAX_CHARS * 2 || started.elapsed() > SOFT_LIMIT {
            break;
        }
        let mut output = pdf_extract::PlainTextOutput::new(&mut text);
        if pdf_extract::output_doc_page(&doc, &mut output, page).is_err() {
            failed += 1;
        }
        text.push('\n');
        read += 1;
    }
    if read == 0 || failed == read {
        return Err(ContentStatus::Error);
    }
    let useful = text.chars().filter(|c| c.is_alphanumeric()).count();
    let (status, text) = finish(text);
    Ok(if useful < MIN_CHARS_PER_PAGE * read {
        (ContentStatus::NoText, text)
    } else if read < pages.len() || failed > 0 {
        (ContentStatus::Partial, text)
    } else {
        (status, text)
    })
}

// ---------------------------------------------------------------- Word, PowerPoint, OpenDocument

fn zipped(bytes: Vec<u8>) -> Extracted {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| ContentStatus::Error)?;
    let names: Vec<String> = archive.file_names().filter_map(|n| Some(n.ok()?.into_owned())).collect();
    let has = |start: &str| names.iter().any(|n| n.starts_with(start));
    if has("xl/") {
        return workbook(archive.into_inner().into_inner());
    }
    let mut parts: Vec<&String> = if has("word/") {
        names.iter().filter(|n| is_part(n, "word/", &["document", "header", "footer", "footnotes", "endnotes"])).collect()
    } else if has("ppt/") {
        names.iter().filter(|n| is_part(n, "ppt/slides/", &["slide"]) || is_part(n, "ppt/notesSlides/", &["notesSlide"])).collect()
    } else if let Some(content) = names.iter().find(|n| *n == "content.xml") {
        let mut kind = String::new();
        if let Ok(f) = archive.by_name("mimetype") {
            let _ = f.take(200).read_to_string(&mut kind);
        }
        if kind.contains("spreadsheet") {
            return workbook(archive.into_inner().into_inner());
        }
        let manifest = part_text(&mut archive, "META-INF/manifest.xml").unwrap_or_default();
        if manifest.contains("encryption-data") {
            return Err(ContentStatus::Protected);
        }
        let xml = part_text(&mut archive, content).ok_or(ContentStatus::Error)?;
        return Ok(finish(xml_text(&xml, true)));
    } else {
        return Err(ContentStatus::Error);
    };
    // Le corps d'abord : c'est lui qui dit de quel document il s'agit.
    parts.sort_by_key(|n| (!n.ends_with("/document.xml"), n.len(), (*n).clone()));
    let mut text = String::new();
    for part in &parts {
        let xml = part_text(&mut archive, part).ok_or(ContentStatus::Error)?;
        text.push_str(&xml_text(&xml, false));
        text.push('\n');
        if text.len() > MAX_CHARS * 2 {
            break;
        }
    }
    if parts.is_empty() { Err(ContentStatus::Error) } else { Ok(finish(text)) }
}

fn is_part(name: &str, folder: &str, kinds: &[&str]) -> bool {
    name.strip_prefix(folder).is_some_and(|n| !n.contains('/') && n.ends_with(".xml") && kinds.iter().any(|k| n.starts_with(k)))
}

/// Une partie de l'archive, sans dépasser 64 Mo une fois décompressée.
fn part_text(archive: &mut zip::ZipArchive<Cursor<Vec<u8>>>, name: &str) -> Option<String> {
    let mut bytes = Vec::new();
    archive.by_name(name).ok()?.take(64 * 1024 * 1024).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Texte d'un XML de traitement de texte. OpenXML ne met le texte visible que
/// dans `<w:t>` ou `<a:t>` ; OpenDocument, dans tout le corps (`everywhere`).
fn xml_text(xml: &str, everywhere: bool) -> String {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().check_end_names = false;
    let mut out = String::new();
    let mut inside = 0usize;
    while out.len() <= MAX_CHARS * 4 {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "t" if !everywhere => inside += 1,
                "body" if everywhere => inside += 1,
                _ => {}
            },
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "t" if !everywhere => inside = inside.saturating_sub(1),
                "body" if everywhere => inside = inside.saturating_sub(1),
                "p" | "h" | "tr" => out.push('\n'),
                "tc" => out.push('\t'),
                _ => {}
            },
            Ok(Event::Empty(e)) if matches!(e.local_name().as_ref(), "tab" | "br" | "s" | "cr" | "line-break") => out.push(' '),
            Ok(Event::Text(t)) if inside > 0 => out.push_str(&t),
            Ok(Event::GeneralRef(r)) if inside > 0 => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) => c,
                    _ => match r.as_ref() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => ' ',
                    },
                };
                out.push(resolved);
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    out
}

// ---------------------------------------------------------------- Excel et tableurs

fn workbook(bytes: Vec<u8>) -> Extracted {
    let started = Instant::now();
    let mut book = calamine::open_workbook_auto_from_rs(Cursor::new(bytes)).map_err(|e| {
        let reason = format!("{e:?}").to_lowercase();
        if reason.contains("password") || reason.contains("encrypt") { ContentStatus::Protected } else { ContentStatus::Error }
    })?;
    let sheets = book.sheet_names().to_vec();
    let mut text = String::new();
    let (mut read, mut failed) = (0usize, 0usize);
    for name in &sheets {
        if text.len() > MAX_CHARS * 2 || started.elapsed() > SOFT_LIMIT {
            break;
        }
        read += 1;
        text.push_str(name);
        text.push('\n');
        let Ok(range) = book.worksheet_range(name) else {
            failed += 1;
            continue;
        };
        for row in range.rows() {
            for cell in row {
                match cell {
                    Data::Empty | Data::Error(_) => continue,
                    // Un numéro saisi comme un nombre garde tous ses chiffres.
                    Data::Float(f) if f.fract() == 0.0 && f.abs() < 1e16 => text.push_str(&format!("{f:.0}")),
                    other => text.push_str(&other.to_string()),
                }
                text.push('\t');
            }
            text.push('\n');
            if text.len() > MAX_CHARS * 4 {
                break;
            }
        }
    }
    if !sheets.is_empty() && failed == read {
        return Err(ContentStatus::Error);
    }
    let (status, text) = finish(text);
    Ok((if read < sheets.len() || failed > 0 { ContentStatus::Partial } else { status }, text))
}

// ---------------------------------------------------------------- Formats antérieurs à 2007

fn compound(bytes: Vec<u8>) -> Extracted {
    let mut file = cfb::CompoundFile::open(Cursor::new(&bytes[..])).map_err(|_| ContentStatus::Error)?;
    if file.exists("/EncryptedPackage") {
        return Err(ContentStatus::Protected);
    }
    if file.exists("/Workbook") || file.exists("/Book") {
        drop(file);
        return workbook(bytes);
    }
    let mut stream = |name: &str| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        file.open_stream(name).ok()?.read_to_end(&mut out).ok()?;
        Some(out)
    };
    let document = stream("/WordDocument").ok_or(ContentStatus::Error)?;
    let flags = u16_at(&document, 0x0A).ok_or(ContentStatus::Error)?;
    if flags & 0x0100 != 0 {
        return Err(ContentStatus::Protected);
    }
    let table = stream(if flags & 0x0200 != 0 { "/1Table" } else { "/0Table" }).ok_or(ContentStatus::Error)?;
    word97(&document, &table).map(finish).ok_or(ContentStatus::Error)
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2)?.try_into().ok().map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 4)?.try_into().ok().map(|b| u32::from_le_bytes(b) as usize)
}

/// Texte d'un « .doc » (Word 97 à 2003) : la table des morceaux dit où il se
/// trouve et comment il est codé ([MS-DOC] 2.4.1).
fn word97(document: &[u8], table: &[u8]) -> Option<String> {
    let start = u32_at(document, 0x01A2)?;
    let clx = table.get(start..start.checked_add(u32_at(document, 0x01A6)?)?)?;
    let mut at = 0;
    while *clx.get(at)? == 1 {
        at += 3 + usize::from(u16_at(clx, at + 1)?);
    }
    if clx[at] != 2 {
        return None;
    }
    let pieces = clx.get(at + 5..at + 5 + u32_at(clx, at + 1)?)?;
    let count = pieces.len().checked_sub(4)? / 12;
    let mut raw = String::new();
    for i in 0..count {
        let length = u32_at(pieces, (i + 1) * 4)?.checked_sub(u32_at(pieces, i * 4)?)?;
        let position = u32_at(pieces, (count + 1) * 4 + i * 8 + 2)?;
        if position & 0x4000_0000 != 0 {
            let from = (position & 0x3FFF_FFFF) / 2;
            raw.push_str(&encoding_rs::WINDOWS_1252.decode(document.get(from..from.checked_add(length)?)?).0);
        } else {
            let part = document.get(position..position.checked_add(length.checked_mul(2)?)?)?;
            raw.push_str(&encoding_rs::UTF_16LE.decode_without_bom_handling(part).0);
        }
        if raw.len() > MAX_CHARS * 4 {
            break;
        }
    }
    // Un champ s'écrit : 0x13 code 0x14 résultat 0x15. Seul le résultat se lit.
    let mut out = String::with_capacity(raw.len());
    let mut fields: Vec<bool> = Vec::new();
    for c in raw.chars() {
        match c {
            '\u{13}' => fields.push(true),
            '\u{14}' => {
                if let Some(code) = fields.last_mut() {
                    *code = false;
                }
            }
            '\u{15}' => {
                fields.pop();
            }
            _ if fields.contains(&true) => {}
            '\u{7}' => out.push('\t'),
            c if c.is_control() => out.push('\n'),
            c => out.push(c),
        }
    }
    Some(out)
}

fn rtf(bytes: &[u8]) -> String {
    const HIDDEN: &[&str] = &["fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "themedata", "listtable", "listoverridetable", "rsidtbl", "generator", "fldinst"];
    let mut out: Vec<u8> = Vec::new();
    let mut text = String::new();
    let flush = |out: &mut Vec<u8>, text: &mut String| {
        text.push_str(&encoding_rs::WINDOWS_1252.decode(out).0);
        out.clear();
    };
    // Une valeur par groupe ouvert : vrai si son contenu ne s'affiche pas.
    let mut hidden = vec![false];
    let mut i = 0;
    while i < bytes.len() && text.len() + out.len() < MAX_CHARS * 2 {
        let visible = !hidden.last().copied().unwrap_or(false);
        match bytes[i] {
            b'{' => hidden.push(!visible),
            b'}' => {
                if hidden.len() > 1 {
                    hidden.pop();
                }
            }
            b'\\' => {
                i += 1;
                let Some(&c) = bytes.get(i) else { break };
                if c == b'\'' {
                    let code = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
                    if let (true, Some(code)) = (visible, code) {
                        out.push(code);
                    }
                    i += 2;
                } else if c.is_ascii_alphabetic() {
                    let from = i;
                    while bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&bytes[from..i]).unwrap_or_default();
                    let digits = i;
                    while bytes.get(i).is_some_and(|b| b.is_ascii_digit() || (*b == b'-' && i == digits)) {
                        i += 1;
                    }
                    let value: Option<i32> = std::str::from_utf8(&bytes[digits..i]).ok().and_then(|v| v.parse().ok());
                    if HIDDEN.contains(&word) {
                        if let Some(last) = hidden.last_mut() {
                            *last = true;
                        }
                    } else if visible {
                        match word {
                            "par" | "line" | "row" | "sect" | "page" => out.push(b'\n'),
                            "tab" | "cell" => out.push(b'\t'),
                            "u" => {
                                flush(&mut out, &mut text);
                                text.extend(value.and_then(|v| char::from_u32((if v < 0 { v + 65536 } else { v }) as u32)));
                                // Caractère de remplacement destiné aux anciens logiciels.
                                if bytes.get(i) == Some(&b' ') { i += 1; }
                                if bytes.get(i..i + 2) == Some(&b"\\'"[..]) { i += 4; } else if bytes.get(i).is_some_and(|b| !matches!(b, b'\\' | b'{' | b'}')) { i += 1; }
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if bytes.get(i) != Some(&b' ') {
                        continue;
                    }
                } else if c == b'*' {
                    if let Some(last) = hidden.last_mut() {
                        *last = true;
                    }
                } else if visible {
                    out.push(if c == b'~' { b' ' } else { c });
                }
            }
            b'\r' | b'\n' => {}
            c if visible => out.push(c),
            _ => {}
        }
        i += 1;
    }
    flush(&mut out, &mut text);
    text
}

/// Texte ou page HTML enregistrée sous une extension Word ou Excel.
fn plain(bytes: &[u8]) -> Extracted {
    let sample = &bytes[..bytes.len().min(MAX_CHARS * 4)];
    let raw = decode_text(sample);
    let odd = raw.chars().take(4000).filter(|c| c.is_control() && !c.is_whitespace() || *c == '\u{FFFD}').count();
    if raw.trim().is_empty() || odd > 40 {
        return Err(ContentStatus::Error);
    }
    if !raw.trim_start().starts_with('<') {
        return Ok(finish(raw));
    }
    let mut out = String::with_capacity(raw.len() / 2);
    let mut rest = raw.as_str();
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        out.push(' ');
        let tag = rest[open..].to_ascii_lowercase();
        let end = ["style", "script"]
            .iter()
            .find(|t| tag.starts_with(&format!("<{t}")))
            .and_then(|t| tag.find(&format!("</{t}")).map(|e| e + t.len() + 2))
            .unwrap_or_else(|| tag.find('>').unwrap_or(tag.len() - 1));
        rest = rest[open..].get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    let decoded = [("&nbsp;", " "), ("&eacute;", "é"), ("&egrave;", "è"), ("&agrave;", "à"), ("&ecirc;", "ê"), ("&ccedil;", "ç"), ("&#39;", "'"), ("&amp;", "&")]
        .iter()
        .fold(out, |text, (from, to)| text.replace(from, to));
    Ok(finish(decoded))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn zip_of(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in parts {
            writer.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            writer.write_all(content.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn word_recent() {
        let body = r#"<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>Arr&#234;t &amp; cong</w:t></w:r><w:r><w:t>é</w:t></w:r></w:p><w:p><w:r><w:instrText>PAGE</w:instrText><w:t>Suite</w:t></w:r></w:p></w:body></w:document>"#;
        let (status, text) = extract_bytes(zip_of(&[("word/header1.xml", r#"<w:hdr xmlns:w="w"><w:p><w:r><w:t>Service</w:t></w:r></w:p></w:hdr>"#), ("word/document.xml", body)]));
        assert_eq!((status, text.split_whitespace().collect::<Vec<_>>().join(" ")), (ContentStatus::Read, "Arrêt & congé Suite Service".to_string()));
    }

    #[test]
    fn formats_simples_et_deguises() {
        let read = |bytes: &[u8]| {
            let (status, text) = extract_bytes(bytes.to_vec());
            (status, text.split_whitespace().collect::<Vec<_>>().join(" "))
        };
        assert_eq!(read(br"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Outil;}Certificat m\'e9dical\par Caf\u233\'e9 {\b fin}}"), (ContentStatus::Read, "Certificat médical Café fin".into()));
        assert_eq!(read(b"<html><style>td{color:red}</style><td>Nom</td><td>Salaire &eacute;lev&eacute;</td></html>"), (ContentStatus::Read, "Nom Salaire élevé".into()));
        for broken in [&b"PK\x03\x04abime"[..], b"%PDF-1.7 tronque", b"\xD0\xCF\x11\xE0abime", b"", b"\x00\x01\x02\x03"] {
            let (status, text) = extract_bytes(if broken.len() == 4 { broken.repeat(100) } else { broken.to_vec() });
            assert_eq!((status, text.as_str()), (ContentStatus::Error, ""));
        }
    }

    #[test]
    fn champs_des_anciens_word() {
        // Un morceau compressé à 0x200, décrit par une table minimale.
        let text = b"Voir \x13 PAGE \x14note\x15 et \x13 DATE \x15fin\r";
        let mut document = vec![0u8; 0x200];
        document.extend_from_slice(text);
        let mut table = vec![2u8];
        table.extend_from_slice(&16u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&(text.len() as u32).to_le_bytes());
        table.extend_from_slice(&[0, 0]);
        table.extend_from_slice(&(0x4000_0000u32 | 0x400).to_le_bytes());
        table.extend_from_slice(&[0, 0]);
        document[0x1A6..0x1AA].copy_from_slice(&(table.len() as u32).to_le_bytes());
        assert_eq!(word97(&document, &table).unwrap(), "Voir note et fin\n");
        assert!(word97(&document, &table[..9]).is_none());
    }

    #[test]
    fn extensions() {
        for name in ["a.PDF", "b.docx", "c.xls", "d.xlsm ", "e.odt"] { assert!(is_document(name), "{name}"); }
        for name in ["a.txt", "pdf", "b.png", "c.accdb"] { assert!(!is_document(name), "{name}"); }
    }
}
