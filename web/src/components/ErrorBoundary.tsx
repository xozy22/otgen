import { AlertTriangle, RotateCcw } from "lucide-react";
import { Component, type ReactNode } from "react";
import { Button, Card } from "./ui";

/** Catches rendering errors of a page so the rest of the app (navigation, emergency stop) keeps working. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error("otgen page error", error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="p-6 max-w-2xl mx-auto">
        <Card className="p-6">
          <div className="flex items-start gap-3">
            <AlertTriangle className="size-6 text-amber-500 shrink-0" />
            <div className="space-y-2">
              <h2 className="font-semibold">This page could not be displayed</h2>
              <p className="text-sm text-muted">
                Something unexpected happened while showing this page. Running traffic is not affected and the rest of
                otgen keeps working. Reloading usually helps; if it happens again, please note what you did.
              </p>
              <pre className="text-xs mono bg-panel-2 rounded-lg p-2 overflow-x-auto">{this.state.error.message}</pre>
              <Button variant="primary" onClick={() => location.reload()}><RotateCcw className="size-4" />Reload page</Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }
}
