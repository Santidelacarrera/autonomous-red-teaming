import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "./ErrorBoundary";

afterEach(cleanup);

describe("ErrorBoundary", () => {
  it("shows a recoverable alert instead of a blank page, without leaking the error text", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    let broken = true;
    const Child = () => { if (broken) throw new RangeError("secret internal detail"); return <p>healthy</p>; };
    render(<ErrorBoundary><Child /></ErrorBoundary>);
    expect(screen.getByRole("alert")).toHaveTextContent(/Something went wrong/);
    expect(screen.queryByText(/secret internal detail/)).toBeNull();
    broken = false;
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(screen.getByText("healthy")).toBeInTheDocument();
  });
});
