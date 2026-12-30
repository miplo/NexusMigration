/**
 * Contrats TypeScript miroirs des structs/enums Rust de `src-tauri/src/db.rs`.
 *
 * Correspondances de sérialisation (serde -> JSON via Tauri) :
 * - `i64` / `i32`        -> `number`
 * - `String` / `bool`    -> `string` / `boolean`
 * - `DateTime<Utc>`      -> `string` (ISO 8601 / RFC 3339, cf. `to_rfc3339()`)
 * - `Option<T>`          -> `T | null` (serde sérialise `None` en `null`)
 * - enums `snake_case`   -> unions de littéraux string (valeurs wire)
 */

/** `SessionStatus` (Rust) — `#[serde(rename_all = "snake_case")]`. */
export type SessionStatus =
  | "pending"
  | "scanning"
  | "scanned"
  | "auditing"
  | "audited"
  | "migrating"
  | "migrated"
  | "failed"
  | "cancelled"
  | "interrupted";

/** `Session` (Rust). */
export interface Session {
  id: number;
  name: string;
  source_path: string;
  target_site_url: string | null;
  target_library: string | null;
  target_folder: string | null;
  status: SessionStatus;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  total_files: number;
  total_size_bytes: number;
  scanned_files: number;
  scanned_size_bytes: number;
  /** Éléments non lus ; `null` pour une analyse antérieure à la v2.6. */
  unreadable_count: number | null;
  /** Éléments ignorés (cachés, temporaires) ; `null` avant la v2.6. */
  skipped_count: number | null;
}

/**
 * `FileAttributes` (Rust) — `#[serde(rename_all = "snake_case")]`.
 * Les discriminants numériques Rust (0, 1, 2, 4, 16, 32, 256, 2048, 16384)
 * ne servent qu'au cast DB (`file.attributes as i32`, colonne `attributes`
 * INTEGER) : sur le wire JSON, serde émet les chaînes ci-dessous.
 */
export type FileAttributes =
  | "none" // 0
  | "read_only" // 1
  | "hidden" // 2
  | "system" // 4
  | "directory" // 16
  | "archive" // 32
  | "temporary" // 256
  | "compressed" // 2048
  | "encrypted"; // 16384

/** `AuditStatus` (Rust) — `#[serde(rename_all = "snake_case")]`. */
export type AuditStatus =
  | "ready"
  | "name_fixed"
  | "path_too_long"
  | "blocked"
  | "excluded"
  | "empty_file"
  | "reserved_name"
  | "invalid_chars"
  | "max_size_exceeded";

/** `SensitivityLevel` (Rust, DLP) — `#[serde(rename_all = "snake_case")]`. */
export type SensitivityLevel = "public" | "internal" | "confidential" | "restricted";

/** `ScannedFile` (Rust). */
export interface ScannedFile {
  id: number;
  session_id: number;
  relative_path: string;
  name: string;
  extension: string | null;
  size_bytes: number;
  created_at: string;
  modified_at: string;
  accessed_at: string | null;
  attributes: FileAttributes;
  audit_status: AuditStatus | null;
  audit_details: string | null;
  proposed_name: string | null;
  proposed_path: string | null;
  sensitivity_level: SensitivityLevel;
  sensitivity_reasons: string | null;
}

/** `AuditIssueType` (Rust) — `#[serde(rename_all = "snake_case")]`. */
export type AuditIssueType =
  | "path_too_long"
  | "invalid_chars"
  | "reserved_name"
  | "leading_trailing_spaces"
  | "trailing_dots"
  | "empty_file"
  | "max_size_exceeded"
  | "invalid_extension"
  | UnsuitableType;

/** Types de fichiers inadaptés à SharePoint (Rust `file_types`). */
export type UnsuitableType = "type_database" | "type_mailbox" | "type_shortcut" | "type_notebook" | "type_program" | "type_disk_image" | "type_linked";

/** `IssueSeverity` (Rust) — `#[serde(rename_all = "snake_case")]`. */
export type IssueSeverity = "info" | "warning" | "error" | "critical";

/** `AuditIssue` (Rust). */
export interface AuditIssue {
  id: number;
  file_id: number;
  relative_path: string;
  sensitivity_level: SensitivityLevel;
  sensitivity_reasons: string | null;
  session_id: number;
  issue_type: AuditIssueType;
  severity: IssueSeverity;
  message: string;
  suggested_fix: string | null;
  created_at: string;
}

/** `RenameRule` (Rust). */
export interface RenameRule {
  id: number;
  session_id: number;
  pattern: string;
  replacement: string;
  is_regex: boolean;
  priority: number;
  enabled: boolean;
  created_at: string;
}

/** Étape A — `OrgPriority` (Rust). */
export type OrgPriority = "high" | "medium" | "low";
/** Étape A — `OrgRecommendationKind` (Rust). */
export type OrgRecommendationKind = "rot_purge" | "flatten_deep_tree" | "dlp_partition" | "catchall_cleanup" | "deduplicate";

export interface OrgRecommendation {
  kind: OrgRecommendationKind;
  priority: OrgPriority;
  impact_bytes: number;
  impact_files: number;
  /** Dossiers ou groupes concernés. */
  count: number;
  details: string[];
}

export interface RotBreakdown {
  trivial_files: number;
  trivial_bytes: number;
  obsolete_files: number;
  obsolete_bytes: number;
  duplicate_groups: number;
  duplicate_files: number;
  duplicate_wasted_bytes: number;
  confirmed_duplicate_groups: number;
  confirmed_duplicate_wasted_bytes: number;
  /** Doublons ni anciens, ni vides : chaque octet n'est compté qu'une fois. */
  exclusive_duplicate_bytes: number;
  reclaimable_bytes: number;
  reclaimable_files: number;
}

export interface DepthHistogram {
  level_0_2_files: number;
  level_0_2_bytes: number;
  level_3_4_files: number;
  level_3_4_bytes: number;
  level_5_plus_files: number;
  level_5_plus_bytes: number;
}

export interface TopBranch {
  path: string;
  file_count: number;
  total_bytes: number;
  last_modified_at: string | null;
  restricted_files: number;
  confidential_files: number;
}

/** `CatchallFolder` (Rust, Étape A). */

export interface CatchallFolder {
  path: string;
  file_count: number;
  total_bytes: number;
}

export interface DuplicateGroup {
  file_name: string;
  size_bytes: number;
  count: number;
  wasted_bytes: number;
  confirmed: boolean;
  paths: string[];
}

export interface OrgDiagnosticReport {
  session_id: number;
  source_path: string;
  generated_at: string;
  obsolete_threshold_days: number;
  total_files: number;
  total_size_bytes: number;
  useful_size_bytes: number;
  rot: RotBreakdown;
  rot_percent: number;
  max_depth: number;
  average_depth: number;
  depth_histogram: DepthHistogram;
  deep_files: number;
  deep_branches: string[];
  top_branches: TopBranch[];
  catchall_folders: CatchallFolder[];
  duplicate_groups: DuplicateGroup[];
  restricted_files: number;
  confidential_files: number;
  public_files: number;
  internal_files: number;
  sensitive_bytes: number;
  recommendations: OrgRecommendation[];
}

/** Payload `org-analysis-progress` (Rust `OrgAnalysisProgressPayload`, v1.2.0). */
export type OrgAnalysisStep = "metrics" | "duplicates" | "depth" | "recommendations" | "done";

export interface OrgAnalysisProgressPayload {
  session_id: number;
  step: OrgAnalysisStep;
  percent: number;
  files_processed: number;
  total_files: number;
  finished: boolean;
}

/** Rapport de récupération au démarrage (Rust `RecoveryInfo`, v1.2.0). */
export interface RecoveryInfo {
  recovered_count: number;
  recovered_session_ids: number[];
}

/** V1.2.1 — `ClassificationRule` (Rust `db::ClassificationRule`, matrice pôles). */
export interface ClassificationRule {
  id: number;
  name: string;
  priority: number;
  keywords: string;
  required_sensitivity: string | null;
  target_site: string;
  target_library: string;
  target_subfolder: string | null;
  enabled: boolean;
}

/** Proposition du plan pour un fichier (Rust `projector::ProjectionAction`). */
export type ProjectionAction = "migrate" | "arbitrate" | "separate" | "classify" | "examine" | "duplicate" | "empty";

export interface Tally {
  files: number;
  bytes: number;
}

/** Fichiers proposés pour un site (Rust `projector::ProjectionSiteSummary`). */
export interface ProjectionSiteSummary {
  target_site: string;
  files: number;
  bytes: number;
  confidential: number;
  restricted: number;
}

/** Plan proposé (Rust `projector::ProjectionSummary`). */
export interface ProjectionSummary extends Record<ProjectionAction, Tally> {
  session_id: number;
  generated_at: string;
  sites: ProjectionSiteSummary[];
  unverified_duplicates: number;
  obsolete_threshold_days: number;
}

/** Fichier du plan (Rust `db::TargetMigrationRow`). */
export interface PlanFile {
  relative_path: string;
  size_bytes: number;
  projected_site: string | null;
  projected_library: string | null;
  projected_path: string | null;
  projection_action: ProjectionAction;
  sensitivity_level: SensitivityLevel;
  /** Règle, catégories repérées, date ou copie retenue, selon la proposition. */
  projection_reason: string | null;
  projection_note: "unverified_large" | "unverified_unreadable" | null;
  decision: FileDecision | null;
}

export const DECISION_CHOICES = ["migrate", "keep", "archive", "delete", "waiting"] as const;
export type DecisionChoice = (typeof DECISION_CHOICES)[number];

/** Ce qu'une personne a décidé pour un fichier (Rust `db::FileDecision`). */
export interface FileDecision {
  choice: DecisionChoice;
  target: string;
  owner: string;
  comment: string;
  decided_at: string;
  /** Le fichier a changé depuis : à revoir. */
  outdated: boolean;
}

/** Avancement des décisions d'une catégorie (Rust `db::DecisionProgress`). */
export interface DecisionProgress {
  action: ProjectionAction;
  files: number;
  decided: number;
}

/** Élément que l'analyse n'a pas pu lire (Rust `db::UnreadableItem`). */
export interface UnreadableItem {
  relative_path: string;
  reason: "denied" | "missing" | "content" | "other";
}

/** Payload `projection-progress` (Rust `ProjectionProgressPayload`, v1.2.3). */
export type ProjectionStep = "classifying" | "deduplicating" | "persisting" | "done";

export interface ProjectionProgressPayload {
  session_id: number;
  step: ProjectionStep;
  percent: number;
  files_processed: number;
  total_files: number;
  finished: boolean;
}

/** V1.2.2 — `PrescanEntry` (Rust `structure_prescan::PrescanEntry`). */
export interface PrescanEntry {
  rel_path: string;
  depth: number;
  direct_dir_count: number;
  modified_at: string | null;
}

/**
 * V1.2.2 — `PrescanResults` (Rust `structure_prescan::PrescanResults`).
 * Les tuples Rust `(String, Vec<String>)` / `(PrescanEntry, String)` sont
 * sérialisés en tableaux JSON `[clé, valeur]`.
 */
export interface PrescanResults {
  entries: PrescanEntry[];
  potential_duplicates: [string, string[]][];
  dormant_folders: PrescanEntry[];
  old_folders: PrescanEntry[];
  deep_trees: PrescanEntry[];
  fourre_tout_folders: [PrescanEntry, string][];
  total_dirs: number;
}

/** Dernière pré-analyse rapide (Rust `LatestPrescan`). */
export interface LatestPrescan {
  root_path: string;
  generated_at: string;
  results: PrescanResults;
}

/** Payload de l'événement `scan-progress` (Rust `ScanProgressPayload`). */
export interface ScanProgressPayload {
  session_id: number;
  current_path: string;
  files_scanned: number;
  dirs_scanned: number;
  total_size_bytes: number;
  errors: number;
  issues_found: number;
  sensitive_files_found: number;
  finished: boolean;
}

/** Résultat de la lecture du contenu d'un document (Rust `doc_text::ContentStatus`). */
export type ContentStatus = "read" | "partial" | "no_text" | "protected" | "too_large" | "offline" | "error" | "not_read";

export interface ContentCount {
  status: ContentStatus;
  files: number;
}

export interface ContentGap {
  relative_path: string;
  status: ContentStatus;
}
