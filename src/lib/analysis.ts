import type { AuditIssue, ContentCount, DecisionProgress, OrgDiagnosticReport, PrescanResults, ProjectionAction, ProjectionSummary, ScannedFile, Session } from "../types/migration";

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
  progress?: DecisionProgress[];
  content?: ContentCount[];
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

/** Catégories du plan qui attendent une décision. */
export const TO_DECIDE = ["arbitrate", "separate", "classify", "examine"] as const satisfies readonly ProjectionAction[];

export const thresholdYears = (days: number) => Math.round(days / 365);
