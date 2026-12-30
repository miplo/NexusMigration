//! Lecture du contenu des documents dans des processus séparés.
//!
//! L'application se relance elle-même avec `READER_ARGUMENT`. Chaque processus
//! reçoit un chemin par ligne et répond par le seul résultat : le texte lu ne
//! quitte jamais sa mémoire. S'il s'arrête, dépasse son temps ou sa mémoire, le
//! fichier est noté illisible et un autre processus prend la suite.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::db::SensitivityLevel;
use crate::dlp_scanner::{classify_text, SensitivityAssessment};
use crate::doc_text::{extract, ContentStatus};

pub const READER_ARGUMENT: &str = "--lecture-contenu";
/// Distingue les réponses de ce que les bibliothèques écrivent parfois.
const MARK: &str = "NEXUS-LECTURE ";
/// Un document bloqué est abandonné.
const HARD_LIMIT: Duration = Duration::from_secs(40);
const WORKERS: usize = 3;
#[cfg(windows)]
const MEMORY_LIMIT: usize = 1024 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Request {
    path: PathBuf,
    relative_path: String,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    status: ContentStatus,
    level: SensitivityLevel,
    reasons: Vec<String>,
}

fn judge(request: &Request) -> Answer {
    let (status, text) = extract(&request.path);
    let found = classify_text(&request.relative_path, Some(&text));
    Answer { status, level: found.level, reasons: found.reasons }
}

/// Boucle du processus de lecture : s'arrête quand l'application se ferme.
pub fn serve() {
    // Certains PDF s'imbriquent profondément : pile confortable.
    let worker = std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(|| {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let Ok(request) = serde_json::from_str::<Request>(&line) else { break };
            let Ok(json) = serde_json::to_string(&judge(&request)) else { break };
            let mut out = std::io::stdout().lock();
            // Un retour à la ligne d'abord : la sortie peut être au milieu d'une autre.
            if writeln!(out, "\n{MARK}{json}").and_then(|()| out.flush()).is_err() {
                break;
            }
        }
    });
    if worker.map(std::thread::JoinHandle::join).is_ok_and(|r| r.is_ok()) {
        std::process::exit(0);
    }
    std::process::exit(1);
}

struct Worker {
    child: Child,
    input: ChildStdin,
    answers: Receiver<String>,
    /// Limite la mémoire, et arrête le processus si l'application disparaît.
    #[cfg(windows)]
    _job: Option<job::Job>,
}

impl Worker {
    fn start(program: &Path) -> std::io::Result<Self> {
        let mut command = Command::new(program);
        command.arg(READER_ARGUMENT).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const BELOW_NORMAL_PRIORITY: u32 = 0x4000;
            command.creation_flags(CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY);
        }
        let mut child = command.spawn()?;
        let missing = || std::io::Error::other("processus de lecture sans entrée ni sortie");
        let input = child.stdin.take().ok_or_else(missing)?;
        let output = child.stdout.take().ok_or_else(missing)?;
        let (sender, answers) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(output);
            let mut line = Vec::new();
            while lines.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                if let Some(json) = String::from_utf8_lossy(&line).trim_end().strip_prefix(MARK)
                    && sender.send(json.to_string()).is_err()
                {
                    break;
                }
                line.clear();
            }
        });
        Ok(Self {
            #[cfg(windows)]
            _job: job::Job::limit(&child, MEMORY_LIMIT),
            child,
            input,
            answers,
        })
    }

    /// `None` si le processus s'est arrêté, bloqué, ou si l'arrêt est demandé.
    fn ask(&mut self, request: &Request, stop: &AtomicBool) -> Option<Answer> {
        let json = serde_json::to_string(request).ok()?;
        writeln!(self.input, "{json}").and_then(|()| self.input.flush()).ok()?;
        let started = Instant::now();
        while started.elapsed() < HARD_LIMIT && !stop.load(Ordering::SeqCst) {
            match self.answers.recv_timeout(Duration::from_millis(200)) {
                Ok(json) => return serde_json::from_str(&json).ok(),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
        None
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Processus de lecture d'une analyse, réutilisés d'un document à l'autre.
pub struct ContentReader {
    program: Option<PathBuf>,
    workers: Vec<Mutex<Option<Worker>>>,
}

/// Document à lire : chemin sur le disque et chemin dans le dossier analysé.
pub struct Document<'a> {
    pub path: &'a Path,
    pub relative_path: &'a str,
}

impl ContentReader {
    /// `program` : exécutable qui répond à `READER_ARGUMENT`.
    pub fn new(program: Option<PathBuf>) -> Self {
        Self { program, workers: (0..WORKERS).map(|_| Mutex::new(None)).collect() }
    }

    /// Résultats dans l'ordre reçu. Sans lecture possible, un document est jugé
    /// sur son chemin et noté illisible.
    pub fn read(&self, documents: &[Document], stop: &AtomicBool) -> Vec<(SensitivityAssessment, Option<ContentStatus>)> {
        let next = AtomicUsize::new(0);
        let results: Vec<Mutex<Option<Answer>>> = documents.iter().map(|_| Mutex::new(None)).collect();
        std::thread::scope(|scope| {
            for slot in self.workers.iter().take(documents.len()) {
                scope.spawn(|| {
                    let Ok(mut worker) = slot.lock() else { return };
                    while !stop.load(Ordering::SeqCst) {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(document) = documents.get(index) else { break };
                        let answer = self.read_one(&mut worker, document, stop);
                        if let Ok(mut result) = results[index].lock() {
                            *result = answer;
                        }
                    }
                });
            }
        });
        let stopped = stop.load(Ordering::SeqCst);
        documents
            .iter()
            .zip(results)
            .map(|(document, result)| match result.into_inner().ok().flatten() {
                Some(a) => (SensitivityAssessment { level: a.level, reasons: a.reasons }, Some(a.status)),
                // Arrêt demandé : le contenu n'a pas été lu, sans être en cause.
                None => (classify_text(document.relative_path, None), (!stopped).then_some(ContentStatus::Error)),
            })
            .collect()
    }

    fn read_one(&self, worker: &mut Option<Worker>, document: &Document, stop: &AtomicBool) -> Option<Answer> {
        if worker.is_none() {
            *worker = Worker::start(self.program.as_deref()?).ok();
        }
        let request = Request { path: document.path.to_path_buf(), relative_path: document.relative_path.to_string() };
        let answer = worker.as_mut()?.ask(&request, stop);
        if answer.is_none() {
            // Ce processus n'est plus sûr : le suivant repartira d'un neuf.
            *worker = None;
        }
        answer
    }
}

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };

    pub struct Job(HANDLE);

    // SAFETY : une poignée d'objet Windows s'emploie depuis n'importe quel fil.
    unsafe impl Send for Job {}

    impl Job {
        pub fn limit(child: &std::process::Child, memory: usize) -> Option<Self> {
            // SAFETY : la structure est initialisée à zéro, valide pour ce type, et
            // les poignées restent ouvertes pendant les appels.
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return None;
                }
                let job = Self(handle);
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                limits.ProcessMemoryLimit = memory;
                let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
                let set = SetInformationJobObject(handle, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size);
                let assigned = AssignProcessToJobObject(handle, child.as_raw_handle() as HANDLE);
                (set != 0 && assigned != 0).then_some(job)
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY : poignée ouverte par `limit`, fermée une seule fois.
            unsafe { CloseHandle(self.0) };
        }
    }
}
