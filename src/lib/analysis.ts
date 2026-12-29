import type { AuditIssue, OrgDiagnosticReport, PrescanResults, ProjectionSummary, ScannedFile, Session } from "../types/migration";

export type View = "new" | "list" | "overview" | "structure" | "names" | "sensitive" | "diagnostic" | "target";
/** Pages qui portent sur l'analyse sélectionnée. */
export const ANALYSIS_VIEWS = ["overview", "structure", "names", "sensitive", "diagnostic", "target"] as const satisfies readonly View[];

/**
 * Tout ce que l'on sait de l'analyse affichée. `undefined` : en cours de
 * lecture ; `null` : jamais calculé.
 */
export interface AnalysisData {
  sessionId: number;
  structure?: PrescanResults;
  issues?: AuditIssue[];
  sensitive?: ScannedFile[];
  org?: OrgDiagnosticReport | null;
  projection?: ProjectionSummary | null;
}

export type TaskKind = "scan" | "prescan" | "org" | "projection";
export interface Task {
  kind: TaskKind;
  /** Dossier concerné, pour situer l'opération depuis n'importe quelle page. */
  folder: string;
  percent?: number;
  step?: string;
  detail?: string;
  scan?: { files: number; dirs: number; bytes: number; errors: number; issues: number; sensitive: number };
}

export interface ViewProps {
  session: Session;
  data: AnalysisData;
  busy: boolean;
  task: Task | null;
}
