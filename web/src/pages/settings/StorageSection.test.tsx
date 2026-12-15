import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { formatBytes } from "../../lib/format";
import { StorageSection } from "./StorageSection";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("StorageSection", () => {
  it("shows the database total and the tables in the order the server sent them", async () => {
    const fetchMock = vi.fn(() =>
      Promise.resolve(
        json({
          databaseBytes: 5 * 1024 * 1024,
          tables: [
            { name: "metric_samples", bytes: 3 * 1024 * 1024 },
            { name: "audit_entries", bytes: 1024 },
          ],
        }),
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(<StorageSection isAdmin />);

    expect(await screen.findByText(formatBytes(5 * 1024 * 1024))).toBeTruthy();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      `metric_samples${formatBytes(3 * 1024 * 1024)}`,
      `audit_entries${formatBytes(1024)}`,
    ]);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/settings/storage",
      expect.anything(),
    );
    expect(
      screen.getByText(/Retention for logs and metrics is set with environment variables/),
    ).toBeTruthy();
  });

  it("says so when the server returns no tables", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.resolve(json({ databaseBytes: 0, tables: [] }))),
    );

    render(<StorageSection isAdmin />);

    expect(await screen.findByText("No tables found.")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows the server's error message when the size cannot be read", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.resolve(json({ error: "could not read storage size" }, 500))),
    );

    render(<StorageSection isAdmin />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("could not read storage size");
    await waitFor(() => expect(screen.queryByRole("table")).toBeNull());
  });

  it("does not call the API for members", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    render(<StorageSection isAdmin={false} />);

    expect(screen.getByText("Admins only")).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
