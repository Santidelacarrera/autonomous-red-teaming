import { Component, type ErrorInfo, type ReactNode } from "react";

/** Last-resort boundary: a render error shows a recoverable message instead of a blank page. Error details are not rendered. */
export class ErrorBoundary extends Component<{ readonly children: ReactNode }, { readonly failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError(): { failed: boolean } { return { failed: true }; }
  componentDidCatch(error: Error, info: ErrorInfo): void { console.error("Dashboard render error", error, info.componentStack); }
  render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return <main className="login-shell"><section className="login-panel" role="alert">
      <h1>Something went wrong</h1>
      <p>The dashboard hit an unexpected error. Your session data is unchanged.</p>
      <button className="primary-button" onClick={() => this.setState({ failed: false })}>Try again</button>
    </section></main>;
  }
}
