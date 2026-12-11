import { useEffect, useRef, useState, type CSSProperties } from "react";

interface HelpTooltipProps {
  /** Texte explicatif déjà traduit (FR/EN) par l'appelant. */
  text: string;
  /** Libellé accessible du bouton (optionnel). */
  label?: string;
}

/**
 * Bulle d'aide pédagogique réutilisable (v1.2.0) : icône `?` discrète qui
 * affiche une infobulle lisible au survol, au focus et au clic. Le panneau
 * est positionné fixe via `getBoundingClientRect` et clampé dans le viewport
 * (largeur max 320 px, marges de 8 px) pour ne jamais déborder de l'écran.
 * Fermeture : clic extérieur, touche Échap, ou second clic sur le bouton.
 */
export default function HelpTooltip({ text, label }: HelpTooltipProps) {
  const [open, setOpen] = useState(false);
  const [style, setStyle] = useState<CSSProperties>({});
  const buttonRef = useRef<HTMLButtonElement>(null);

  const place = () => {
    const el = buttonRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const width = 320;
    const margin = 8;
    const viewportWidth = window.innerWidth;
    const left = Math.max(
      margin,
      Math.min(rect.left, viewportWidth - width - margin),
    );
    const top = rect.bottom + 6;
    setStyle({ left, top, width });
  };

  useEffect(() => {
    if (!open) return undefined;
    place();
    const onResize = () => place();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const onPointerDown = (e: PointerEvent) => {
      if (buttonRef.current && !buttonRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      window.removeEventListener("resize", onResize);
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [open]);

  return (
    <span className="relative inline-flex align-middle">
      <button
        ref={buttonRef}
        type="button"
        aria-label={label ?? text}
        aria-expanded={open}
        onMouseEnter={() => {
          setOpen(true);
          place();
        }}
        onMouseLeave={() => setOpen(false)}
        onFocus={() => {
          setOpen(true);
          place();
        }}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((v) => !v)}
        className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-neutral-300 bg-white text-[10px] font-bold leading-none text-neutral-500 hover:border-neutral-500 hover:text-neutral-800 focus:outline-none focus:ring-2 focus:ring-neutral-400"
      >
        ?
      </button>
      {open ? (
        <span
          role="tooltip"
          style={style}
          className="fixed z-50 max-h-[60vh] overflow-y-auto rounded-lg border border-neutral-200 bg-neutral-900 px-3 py-2 text-xs font-normal leading-relaxed text-white shadow-xl"
        >
          {text}
        </span>
      ) : null}
    </span>
  );
}
