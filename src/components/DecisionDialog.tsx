import { useState } from "react";
import { useTranslation } from "react-i18next";
import { invoke } from "@tauri-apps/api/core";
import { errorText, formatNumber } from "../lib/format";
import { DECISION_CHOICES, type DecisionChoice, type FileDecision, type PlanFile } from "../types/migration";
import { Button, inputClass, Modal, PathText } from "./ui";

interface Props {
  sessionId: number;
  files: PlanFile[];
  /** Responsables déjà saisis, proposés à la frappe. */
  owners: string[];
  onSaved: (decision: FileDecision | null) => void;
  onClose: () => void;
}

/** Note ce qu'une personne a décidé. Rien n'est exécuté sur les fichiers. */
export default function DecisionDialog({ sessionId, files, owners, onSaved, onClose }: Props) {
  const { t } = useTranslation();
  const current = files.length === 1 ? files[0].decision : null;
  const [choice, setChoice] = useState<DecisionChoice | null>(current?.choice ?? null);
  const [target, setTarget] = useState(current?.target ?? "");
  const [owner, setOwner] = useState(current?.owner ?? "");
  const [comment, setComment] = useState(current?.comment ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Sans proposition du plan, « Migrer » n'a de sens qu'avec une destination.
  const needsTarget = choice === "migrate" && target.trim() === "" && files.some((f) => !f.projected_site);

  const save = async (decision: FileDecision | null) => {
    setSaving(true);
    setError(null);
    try {
      await invoke("save_decisions", { sessionId: String(sessionId), paths: files.map((f) => f.relative_path), decision });
      onSaved(decision);
    } catch (e) {
      setError(errorText(e));
      setSaving(false);
    }
  };
  const submit = () => {
    if (choice && !needsTarget) void save({ choice, target: choice === "migrate" || choice === "archive" ? target.trim() : "", owner: owner.trim(), comment: comment.trim(), decided_at: new Date().toISOString(), outdated: false });
  };
  return (
    <Modal
      title={t("decision.title", { count: files.length, files: formatNumber(files.length) })}
      onClose={onClose}
      footer={
        <>
          {files.some((f) => f.decision) ? <Button variant="ghost" className="mr-auto" onClick={() => void save(null)} disabled={saving}>{t("decision.clear")}</Button> : null}
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={submit} disabled={!choice || needsTarget || saving}>{t("rules.save")}</Button>
        </>
      }
    >
      <form onSubmit={(e) => { e.preventDefault(); submit(); }} className="space-y-4">
        {files.length === 1 ? <p className="font-medium"><PathText path={files[0].relative_path} /></p> : null}
        <fieldset className="space-y-1.5">
          <legend className="mb-1.5 font-semibold">{t("decision.label")}</legend>
          {DECISION_CHOICES.map((value) => (
            <label key={value} className="flex cursor-pointer items-start gap-2.5">
              <input type="radio" name="choice" value={value} checked={choice === value} onChange={() => setChoice(value)} className="mt-1" />
              <span>{t(`decision.${value}`)} <span className="text-muted">{t(`decision.${value}Help`)}</span></span>
            </label>
          ))}
        </fieldset>
        {choice === "migrate" || choice === "archive" ? (
          <label className="block">
            <span className="mb-1 block font-semibold">{t("decision.target")}</span>
            <input value={target} onChange={(e) => setTarget(e.currentTarget.value)} placeholder={files[0].projected_site ?? "SITE-…"} className={`${inputClass} w-full`} />
            {needsTarget ? <span className="mt-1 block text-muted">{t("decision.targetNeeded")}</span> : null}
          </label>
        ) : null}
        <label className="block">
          <span className="mb-1 block font-semibold">{t("decision.owner")}</span>
          <input value={owner} onChange={(e) => setOwner(e.currentTarget.value)} list="decision-owners" className={`${inputClass} w-full`} />
          <datalist id="decision-owners">{owners.map((o) => <option key={o} value={o} />)}</datalist>
        </label>
        <label className="block">
          <span className="mb-1 block font-semibold">{t("decision.comment")}</span>
          <textarea value={comment} onChange={(e) => setComment(e.currentTarget.value)} rows={3} maxLength={1000} className={`${inputClass} w-full`} />
        </label>
        <p className="text-muted">{t("decision.note")}</p>
        {error ? <p role="alert" className="text-red-800">{error}</p> : null}
        <button type="submit" className="hidden" />
      </form>
    </Modal>
  );
}
