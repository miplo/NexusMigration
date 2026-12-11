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
  | "cancelled";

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
  | "invalid_extension";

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

/** `RemediationMode` (Rust, Lot 3) — `#[serde(rename_all = "snake_case")]`. */
export type RemediationMode = "copy" | "rename_in_place";

/** `RemediationStatus` (Rust, Lot 3). */
export type RemediationStatus = "applied" | "skipped" | "failed";

/**
 * `RemediationOutcome` (Rust `remediation_exec::RemediationOutcome`, Lot 3).
 * Retourné par la commande `apply_remediation` pour chaque fichier traité.
 */
export interface RemediationOutcome {
  file_id: number;
  relative_path: string;
  proposed_path: string | null;
  destination_path: string | null;
  status: RemediationStatus;
  message: string | null;
}

/** `ApplyRemediationReport` (Rust, Lot 3) — bilan complet d'`apply_remediation`. */
export interface ApplyRemediationReport {
  outcomes: RemediationOutcome[];
  applied_count: number;
  skipped_count: number;
  failed_count: number;
}

/** `SharePointMapping` (Rust). */
export interface SharePointMapping {
  id: number;
  session_id: number;
  source_path: string;
  target_site_url: string;
  target_library: string;
  target_folder: string | null;
  created_at: string;
}
