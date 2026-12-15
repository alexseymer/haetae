import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HostChangesTab } from "./HostChangesTab";

afterEach(() => {
  vi.unstubAllGlobals();
});

function jsonResponse(body: unknown) {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

describe("HostChangesTab", () => {
  it("shows the baseline message before a second snapshot exists", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() => jsonResponse({ baseline: true, changes: [] })),
    );
    render(<HostChangesTab hostId="h1" active />);
    expect(
      await screen.findByText(
        "The first snapshot is the baseline. Changes appear from the next day.",
      ),
    ).toBeInTheDocument();
  });

  it("lists changes grouped by Stack with the deployed badge", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() =>
        jsonResponse({
          host_id: "h1",
          from: "2026-12-14T00:00:00Z",
          to: "2026-12-15T00:00:00Z",
          baseline: false,
          changes: [
            {
              kind: "image_ref_changed",
              stack: "blog",
              container: "blog-web-1",
              detail: "image nginx:1 → nginx:2",
              deployed: true,
            },
            {
              kind: "container_new",
              container: "loose",
              detail: "new, image redis:7",
              deployed: false,
            },
          ],
        }),
      ),
    );
    render(<HostChangesTab hostId="h1" active />);
    expect(await screen.findByRole("heading", { name: "blog" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "(no Stack)" })).toBeInTheDocument();
    expect(screen.getByText("Image changed")).toBeInTheDocument();
    expect(screen.getByText("deployed")).toBeInTheDocument();
    expect(screen.getByText("new, image redis:7")).toBeInTheDocument();
  });

  it("shows the empty state when nothing changed", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() =>
        jsonResponse({
          host_id: "h1",
          from: "2026-12-14T00:00:00Z",
          to: "2026-12-15T00:00:00Z",
          baseline: false,
          changes: [],
        }),
      ),
    );
    render(<HostChangesTab hostId="h1" active />);
    expect(await screen.findByText(/^No changes since /)).toBeInTheDocument();
  });
});
