import type { ReactNode } from "react";

/** Rendu Markdown minimal du journal des versions ; le texte est échappé. */
function renderInlineMarkdown(text: string): string {
  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return escaped
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, '<code class="rounded bg-surface px-1 py-0.5 text-xs">$1</code>');
}

export default function ReleaseNotes({ markdown }: { markdown: string }) {
  const blocks: ReactNode[] = [];
  // Le README décrit aussi l'installation : seul le journal des versions est utile ici.
  const start = markdown.search(/^## (Release notes|Notes de version)\s*$/m);
  const history = start < 0 ? markdown : markdown.slice(markdown.indexOf("\n", start) + 1);
  const lines = history.split(/\r?\n/);
  let listItems: string[] = [];
  const flushList = () => {
    if (listItems.length > 0) {
      const items = listItems;
      listItems = [];
      blocks.push(
        <ul key={`list-${blocks.length}`} className="list-inside list-disc space-y-1 pl-2">
          {items.map((item, i) => (
            <li
              key={i}
              // Contenu 100 % local et échappé (renderInlineMarkdown) : sûr.
              dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(item) }}
            />
          ))}
        </ul>,
      );
    }
  };
  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (/^\s*-\s+/.test(line)) {
      listItems.push(line.replace(/^\s*-\s+/, ""));
      continue;
    }
    // Suite d'un élément de liste coupé sur plusieurs lignes.
    if (listItems.length > 0 && /^\s+\S/.test(line)) {
      listItems[listItems.length - 1] += ` ${line.trim()}`;
      continue;
    }
    flushList();
    if (line.startsWith("### ")) {
      blocks.push(
        <h3
          key={blocks.length}
          className="mt-4 text-sm font-semibold text-ink first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(4)) }}
        />,
      );
    } else if (line.startsWith("## ")) {
      blocks.push(
        <h2
          key={blocks.length}
          className="mt-4 text-base font-semibold text-ink first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(3)) }}
        />,
      );
    } else if (line.startsWith("# ")) {
      blocks.push(
        <h1
          key={blocks.length}
          className="mt-4 text-lg font-bold text-ink first:mt-0"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line.slice(2)) }}
        />,
      );
    } else if (line.trim() === "") {
      continue;
    } else {
      blocks.push(
        <p
          key={blocks.length}
          className="mt-2 leading-relaxed"
          dangerouslySetInnerHTML={{ __html: renderInlineMarkdown(line) }}
        />,
      );
    }
  }
  flushList();
  return <div className="space-y-1 text-sm text-ink">{blocks}</div>;
}
