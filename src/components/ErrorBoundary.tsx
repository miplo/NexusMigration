import { Component, type ReactNode } from "react";
import i18n from "../locales/i18n";

/** Sans elle, une erreur d'affichage laisserait une fenêtre blanche et muette. */
export default class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <main role="alert" className="mx-auto max-w-2xl space-y-4 p-10">
        <h1 className="text-2xl font-semibold">{i18n.t("crash.title")}</h1>
        <p>{i18n.t("crash.body")}</p>
        <button type="button" onClick={() => window.location.reload()} className="rounded-md bg-action px-3 py-1.5 font-medium text-white hover:bg-action-strong">{i18n.t("crash.reload")}</button>
        <pre className="overflow-auto whitespace-pre-wrap rounded-md border border-line bg-card p-4 text-xs">{error.message}</pre>
      </main>
    );
  }
}
