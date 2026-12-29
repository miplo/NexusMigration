import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ClassificationRule } from "../types/migration";
import Icon from "./Icon";
import { Button, inputClass, Modal } from "./ui";

const BLANK: ClassificationRule = { id: 0, name: "", priority: 100, keywords: "", required_sensitivity: null, target_site: "", target_library: "Documents", target_subfolder: null, enabled: true };

interface Props {
  rules: ClassificationRule[];
  onSave: (rule: ClassificationRule) => Promise<boolean>;
  onDelete: (id: number) => Promise<void>;
  onClose: () => void;
}

function RuleRow({ rule, onSave, onDelete }: { rule: ClassificationRule; onSave: Props["onSave"]; onDelete?: () => void }) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState(rule);
  const isNew = rule.id === 0;
  const patch = (values: Partial<ClassificationRule>) => setDraft((d) => ({ ...d, ...values }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(rule);
  const valid = draft.name.trim() !== "" && draft.target_site.trim() !== "";
  const save = async () => {
    if (await onSave(draft)) {
      if (isNew) setDraft(BLANK);
    }
  };
  const field = (label: string, control: React.ReactNode, className = "") => (
    <label className={`block ${className}`}><span className="mb-1 block text-muted">{label}</span>{control}</label>
  );
  return (
    <div className={`grid grid-cols-12 gap-3 py-4 ${draft.enabled ? "" : "opacity-60"}`}>
      {field(t("rules.name"), <input value={draft.name} onChange={(e) => patch({ name: e.currentTarget.value })} className={`${inputClass} w-full`} />, "col-span-4")}
      {field(t("rules.site"), <input value={draft.target_site} onChange={(e) => patch({ target_site: e.currentTarget.value })} placeholder="SITE-…" className={`${inputClass} w-full`} />, "col-span-3")}
      {field(t("rules.library"), <input value={draft.target_library} onChange={(e) => patch({ target_library: e.currentTarget.value })} className={`${inputClass} w-full`} />, "col-span-2")}
      {field(t("rules.subfolder"), <input value={draft.target_subfolder ?? ""} onChange={(e) => patch({ target_subfolder: e.currentTarget.value || null })} className={`${inputClass} w-full`} />, "col-span-3")}
      {field(t("rules.keywords"), <input value={draft.keywords} onChange={(e) => patch({ keywords: e.currentTarget.value })} className={`${inputClass} w-full`} />, "col-span-12")}
      <div className="col-span-12 flex flex-wrap items-center gap-4">
        <label className="flex items-center gap-2">{t("rules.priority")}<input type="number" value={draft.priority} onChange={(e) => patch({ priority: Number(e.currentTarget.value) })} className={`${inputClass} w-20`} /></label>
        <label className="flex items-center gap-2">{t("rules.sensitivity")}
          <select value={draft.required_sensitivity ?? ""} onChange={(e) => patch({ required_sensitivity: e.currentTarget.value || null })} className={inputClass}>
            <option value="">{t("rules.anySensitivity")}</option>
            <option value="restricted">{t("level.restricted")}</option>
            <option value="confidential">{t("level.confidential")}</option>
          </select>
        </label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={draft.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} className="h-4 w-4 accent-action" />{t("rules.enabled")}</label>
        <span className="ml-auto flex gap-2">
          {onDelete ? <Button variant="ghost" className="text-red-800 hover:bg-red-50" onClick={onDelete}>{t("rules.delete")}</Button> : null}
          <Button variant="primary" onClick={() => void save()} disabled={!valid || (!isNew && !dirty)}>{isNew ? t("rules.add") : t("rules.save")}</Button>
        </span>
      </div>
    </div>
  );
}

export default function RulesDialog({ rules, onSave, onDelete, onClose }: Props) {
  const { t } = useTranslation();
  const [adding, setAdding] = useState(false);
  return (
    <Modal wide title={t("target.rules")} onClose={onClose} footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
      <div className="flex items-start justify-between gap-6">
        <p className="max-w-prose text-muted">{t("rules.intro")}</p>
        {adding ? null : <Button icon="plus" onClick={() => setAdding(true)}>{t("rules.new")}</Button>}
      </div>
      {adding ? <div className="mt-4 rounded-md bg-surface px-4"><p className="flex items-center gap-2 pt-4 font-semibold"><Icon name="plus" />{t("rules.new")}</p><RuleRow rule={BLANK} onSave={async (r) => { const ok = await onSave(r); if (ok) setAdding(false); return ok; }} /></div> : null}
      <div className="mt-2 divide-y divide-line">
        {rules.map((rule) => <RuleRow key={`${rule.id}-${JSON.stringify(rule)}`} rule={rule} onSave={onSave} onDelete={() => void onDelete(rule.id)} />)}
      </div>
    </Modal>
  );
}
