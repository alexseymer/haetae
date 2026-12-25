import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useEffect, type ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { User } from "../api/types";
import { AuthProvider, useAuth } from "../auth";
import { expectNoDialogScroll } from "../test/dialogGuard";
import { HostSecurityTab, UpdateConfirm, updateRunLabel } from "./HostSecurityTab";

afterEach(() => {
  vi.unstubAllGlobals();
});

function Seed({ user, children }: { user: User; children: ReactNode }) {
  const { setSession } = useAuth();
  useEffect(() => {
    setSession(user, "Acme");
  }, [setSession, user]);
  return children;
}

const admin: User = { id: "1", email: "a@b.c", role: "admin", disabled: false };
const member: User = { id: "2", email: "m@b.c", role: "member", disabled: false };

function payload(over: {
  scanStatus?: string;
  matchStatus?: string;
  scanError?: string;
  urls?: string[];
  conntrackState?: string;
  conntrackReason?: string;
  unreadableCount?: number;
  unreadableFiles?: string[];
  findingsEmpty?: boolean;
} = {}) {
  return {
    security: {
      conntrack: {
        state: over.conntrackState ?? "ok",
        reason: over.conntrackReason ?? "",
        notMonitored: ["hostnet1"],
      },
      misconfigs: [
        {
          containerId: "c1",
          containerName: "web",
          kind: "privileged",
          severity: "high",
          detail: "privileged=true",
          firstSeen: "2026-01-01T00:00:00Z",
          lastSeen: "2026-01-01T00:00:00Z",
        },
      ],
      summary: { critical: 0, high: 1, medium: 0, low: 0 },
      scanFailed: over.scanStatus === "failed",
    },
    vulns: {
      containers: [
        {
          containerId: "c1",
          name: "web",
          image: "nginx:1",
          imageId: "sha256:1",
          scan: {
            status: over.scanStatus ?? "ok",
            error: over.scanError ?? "",
            at: "2026-01-01T00:00:00Z",
            tool: "syft",
            unreadableCount: over.unreadableCount ?? 0,
            unreadableFiles: over.unreadableFiles ?? [],
          },
          match: {
            status: over.matchStatus ?? "ok",
            error: "",
            dbBuiltAt: "2026-01-01T00:00:00Z",
          },
          counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 },
          findings:
            over.findingsEmpty
              ? []
              : (over.scanStatus ?? "ok") === "ok" && (over.matchStatus ?? "ok") === "ok"
              ? [
                  {
                    vulnId: "CVE-2024-1",
                    package: "openssl",
                    version: "1.0",
                    fixedVersion: "1.1",
                    severity: "critical",
                    description: "bad",
                    urls: over.urls ?? [
                      "https://nvd.nist.gov/vuln/detail/CVE-2024-1",
                      "http://evil.example/x",
                    ],
                  },
                ]
              : [],
        },
        {
          containerId: "c2",
          name: "db",
          image: "postgres:16",
          imageId: "",
          scan: { status: "none", error: "", at: null, tool: "", unreadableCount: 0, unreadableFiles: [] },
          match: { status: "none", error: "", dbBuiltAt: null },
          counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
          findings: [],
        },
      ],
      db: {
        status: "ok",
        builtAt: "2026-01-01T00:00:00Z",
        checkedAt: "2026-01-01T00:00:00Z",
        error: "",
        configured: true,
      },
    },
    outbound: {
      conns: [
        {
          containerId: "c1",
          containerName: "web",
          dstIp: "1.2.3.4",
          dstPort: 443,
          proto: "tcp",
          count: 2,
          firstSeen: "2026-01-01T00:00:00Z",
          lastSeen: "2026-01-01T00:00:00Z",
        },
      ],
    },
    updates: {
      updates: [
        {
          containerId: "c1",
          containerName: "web",
          image: "nginx:1",
          runningDigest: "sha256:a",
          candidateDigest: "sha256:b",
          candidateCreated: "2026-01-01T00:00:00Z",
          decision: "wait",
          reason: "young",
          decidedAt: "2026-01-01T00:00:00Z",
          sourceUrl: "",
          version: "",
        },
      ],
    },
    settings: { autoPull: false },
  };
}

function stubFetch(data = payload()) {
  return vi.fn().mockImplementation((url: string, init?: RequestInit) => {
    if (url.endsWith("/security")) {
      return Promise.resolve(
        new Response(JSON.stringify(data.security), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url.endsWith("/vulnerabilities")) {
      return Promise.resolve(
        new Response(JSON.stringify(data.vulns), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url.includes("/outbound")) {
      return Promise.resolve(
        new Response(JSON.stringify(data.outbound), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url.endsWith("/image-updates")) {
      return Promise.resolve(
        new Response(JSON.stringify(data.updates), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url === "/api/settings/updates") {
      if (init?.method === "PUT") {
        return Promise.resolve(
          new Response(JSON.stringify({ autoPull: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify(data.settings), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url.endsWith("/scan")) {
      return Promise.resolve(
        new Response(JSON.stringify({ accepted: true, scanId: "s1" }), {
          status: 202,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    if (url.includes("/update-runs")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            runs: [
              {
                id: "r1",
                containerId: "c1",
                imageRef: "nginx:1",
                fromDigest: "sha256:a",
                toDigest: "sha256:b",
                status: "healthy",
                detail: "",
                trigger: "ui",
                createdAt: "2026-01-01T00:00:00Z",
                updatedAt: "2026-01-01T00:00:00Z",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );
    }
    if (url.endsWith("/update") && init?.method === "POST") {
      return Promise.resolve(
        new Response(JSON.stringify({ runId: "r1" }), {
          status: 202,
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    return Promise.resolve(new Response("{}", { status: 404 }));
  });
}

function renderTab(user: User, fetchImpl: typeof fetch) {
  vi.stubGlobal("fetch", fetchImpl);
  return render(
    <MemoryRouter>
      <AuthProvider>
        <Seed user={user}>
          <HostSecurityTab hostId="h1" active />
        </Seed>
      </AuthProvider>
    </MemoryRouter>,
  );
}

function eligibleUpdate() {
  return {
    containerId: "c1",
    containerName: "web",
    image: "nginx:1",
    runningDigest: "sha256:a",
    candidateDigest: "sha256:b",
    candidateCreated: "2026-01-01T00:00:00Z",
    decision: "eligible",
    reason: "old enough",
    decidedAt: "2026-01-01T00:00:00Z",
    sourceUrl: "",
    version: "",
  };
}

describe("HostSecurityTab", () => {
  it("renders vulnerability, misconfig, outbound, and image update sections", async () => {
    renderTab(admin, stubFetch() as unknown as typeof fetch);
    expect(await screen.findByRole("heading", { name: "Vulnerabilities" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Misconfigurations" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Outbound connections" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Image updates" })).toBeInTheDocument();
    expect(screen.getByRole("tabpanel")).toHaveAttribute("id", "panel-security");
    expect(await screen.findByText("privileged: privileged=true")).toBeInTheDocument();
    expect(screen.getByText("waiting 48 h")).toBeInTheDocument();
    expect(screen.getByText("1.2.3.4")).toBeInTheDocument();
  });

  it("shows failed-scan wording and never implies clean zero vulns", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({ scanStatus: "failed", scanError: "helper oom" }),
      ) as unknown as typeof fetch,
    );
    expect(await screen.findByText("Scan failed: helper oom")).toBeInTheDocument();
    expect(screen.queryByText(/^critical 0$/)).not.toBeInTheDocument();
    expect(screen.getByText("Not scanned yet")).toBeInTheDocument();
  });

  it("shows matching pending, never clean, when scan ok but match is pending", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({ scanStatus: "ok", matchStatus: "pending" }),
      ) as unknown as typeof fetch,
    );
    expect(await screen.findByText("Matching pending")).toBeInTheDocument();
    expect(screen.queryByText(/^critical 0$/)).not.toBeInTheDocument();
  });

  it("shows unreadable files while the match is pending", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({ scanStatus: "ok", matchStatus: "pending", unreadableCount: 2, unreadableFiles: ["/a", "/b"] }),
      ) as unknown as typeof fetch,
    );
    expect(await screen.findByText("Matching pending")).toBeInTheDocument();
    expect(screen.getByText("/a")).toBeInTheDocument();
  });

  it("shows degraded conntrack banner with reason", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({
          conntrackState: "degraded",
          conntrackReason: "permission denied",
        }),
      ) as unknown as typeof fetch,
    );
    expect(
      await screen.findByText(/Conntrack degraded: permission denied/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Not monitored \(host network\): hostnet1/)).toBeInTheDocument();
  });

  it("links CVE ids only to https URLs", async () => {
    const user = userEvent.setup();
    renderTab(admin, stubFetch() as unknown as typeof fetch);
    const show = await screen.findByRole("button", { name: /Show findings/ });
    await user.click(show);
    const cards = screen.getByRole("list", { name: "Findings" });
    const link = within(cards).getByRole("link", { name: "CVE-2024-1" });
    expect(link).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2024-1");
    expect(within(cards).queryByRole("link", { name: /evil/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /evil/ })).not.toBeInTheDocument();
  });

  it("shows each finding as a card with id, severity, package, version and fixed-in", async () => {
    const user = userEvent.setup();
    renderTab(admin, stubFetch() as unknown as typeof fetch);
    await user.click(await screen.findByRole("button", { name: /Show findings/ }));
    const cards = screen.getByRole("list", { name: "Findings" });
    const card = within(cards).getAllByRole("listitem")[0]!;
    expect(within(card).getByRole("link", { name: "CVE-2024-1" }).closest(".mono")).not.toBeNull();
    expect(within(card).getByText("critical")).toBeInTheDocument();
    expect(within(card).getByText("openssl 1.0")).toBeInTheDocument();
    expect(within(card).getByText("Fixed in 1.1")).toBeInTheDocument();
    expect(within(card).queryByText("bad")).not.toBeInTheDocument();
  });

  it("omits the fixed-in line when the finding has no fixed version", async () => {
    const user = userEvent.setup();
    const data = payload();
    data.vulns.containers[0]!.findings[0]!.fixedVersion = "";
    renderTab(admin, stubFetch(data) as unknown as typeof fetch);
    await user.click(await screen.findByRole("button", { name: /Show findings/ }));
    const cards = screen.getByRole("list", { name: "Findings" });
    expect(within(cards).queryByText(/Fixed in/)).not.toBeInTheDocument();
    expect(within(cards).getByText("openssl 1.0")).toBeInTheDocument();
  });

  it("shows Scan now for admins and hides it for members", async () => {
    const { unmount } = renderTab(admin, stubFetch() as unknown as typeof fetch);
    expect(await screen.findAllByRole("button", { name: "Scan now" })).toHaveLength(2);
    expect(screen.getByRole("checkbox")).toBeInTheDocument();
    unmount();
    renderTab(member, stubFetch() as unknown as typeof fetch);
    await screen.findByRole("heading", { name: "Vulnerabilities" });
    expect(screen.queryByRole("button", { name: "Scan now" })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.getByText(/Auto-pull is off/)).toBeInTheDocument();
  });

  it("disables Scan now while a request is pending", async () => {
    let resolveScan: (r: Response) => void = () => {};
    const fetchMock = stubFetch();
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url.endsWith("/scan")) {
        return new Promise<Response>((resolve) => {
          resolveScan = resolve;
        });
      }
      return stubFetch()(url, init);
    });
    const user = userEvent.setup();
    renderTab(admin, fetchMock as unknown as typeof fetch);
    const buttons = await screen.findAllByRole("button", { name: "Scan now" });
    await user.click(buttons[0]!);
    expect(await screen.findByRole("button", { name: "Scanning…" })).toBeDisabled();
    resolveScan(
      new Response(JSON.stringify({ accepted: true, scanId: "s1" }), {
        status: 202,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await waitFor(() => expect(screen.getAllByRole("button", { name: "Scan now" }).length).toBe(2));
  });

  it("marks digest-pinned image references so long refs can wrap", async () => {
    const digest =
      "postgres:17-alpine@sha256:eee6c6e1b0894fa4fe0075eb054af9fd1cf39a35321c2d4110626cfe506411fb";
    const data = payload();
    data.vulns.containers[0]!.image = digest;
    data.updates.updates[0]!.image = digest;
    renderTab(admin, stubFetch(data) as unknown as typeof fetch);
    const refs = await screen.findAllByText(digest);
    expect(refs).toHaveLength(2);
    for (const el of refs) {
      expect(el).toHaveClass("image-ref");
    }
    expect(refs.some((el) => el.tagName === "SPAN")).toBe(true);
    expect(refs.some((el) => el.tagName === "TD")).toBe(true);
  });

  it("links a GitHub changelog and omits other schemes", async () => {
    const data = payload();
    data.updates.updates[0]!.sourceUrl = "https://github.com/acme/app";
    data.updates.updates[0]!.version = "1.2.3";
    data.updates.updates.push({
      ...data.updates.updates[0]!,
      containerId: "c2",
      containerName: "db",
      sourceUrl: "http://example.com/app",
      version: "9",
    });
    renderTab(admin, stubFetch(data) as unknown as typeof fetch);
    const link = await screen.findByRole("link", { name: "Changelog" });
    expect(link).toHaveAttribute("href", "https://github.com/acme/app/releases/tag/1.2.3");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link).toHaveAttribute("target", "_blank");
    expect(screen.getAllByRole("link", { name: "Changelog" })).toHaveLength(1);
  });

  it("exposes severity as text badges", async () => {
    renderTab(admin, stubFetch() as unknown as typeof fetch);
    expect(await screen.findByText("critical 1")).toBeInTheDocument();
    const mis = screen.getByText(/privileged:/).closest("li");
    expect(mis).toBeTruthy();
    expect(within(mis!).getByText("high")).toBeInTheDocument();
  });

  it("keeps the dialog open and shows the reason when the update does not start", async () => {
    const data = payload();
    data.updates = { updates: [eligibleUpdate()] };
    const base = stubFetch(data);
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith("/update") && init?.method === "POST") {
        return Promise.resolve(
          new Response(JSON.stringify({ error: "an update is already running" }), {
            status: 409,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return base(input, init);
    });
    const user = userEvent.setup();
    renderTab(admin, fetchMock as unknown as typeof fetch);
    await user.click(await screen.findByRole("button", { name: "Update now" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm update" });
    expectNoDialogScroll();
    await user.click(within(dialog).getByRole("button", { name: "Update" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("an update is already running");
    expect(within(dialog).getByRole("button", { name: "Update" })).toBeEnabled();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows the version, the full digests on hover and the changelog link", async () => {
    const data = payload();
    data.updates = {
      updates: [
        {
          ...eligibleUpdate(),
          runningDigest: "sha256:" + "a".repeat(64),
          candidateDigest: "sha256:" + "b".repeat(64),
          sourceUrl: "https://github.com/acme/app",
          version: "1.2.3",
        },
      ],
    };
    const user = userEvent.setup();
    renderTab(admin, stubFetch(data) as unknown as typeof fetch);
    await user.click(await screen.findByRole("button", { name: "Update now" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm update" });
    expect(within(dialog).getByText("sha256:" + "a".repeat(12))).toHaveAttribute("title", "sha256:" + "a".repeat(64));
    expect(within(dialog).getByText("sha256:" + "b".repeat(12))).toHaveAttribute("title", "sha256:" + "b".repeat(64));
    expect(within(dialog).getByText(/version 1\.2\.3/)).toBeInTheDocument();
    const link = within(dialog).getByRole("link", { name: "Read the changelog" });
    expect(link).toHaveAttribute("href", "https://github.com/acme/app/releases/tag/1.2.3");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("starts an update for an administrator and shows the run status", async () => {
    const data = payload();
    data.updates = {
      updates: [
        {
          containerId: "c1",
          containerName: "web",
          image: "nginx:1",
          runningDigest: "sha256:a",
          candidateDigest: "sha256:b",
          candidateCreated: "2026-01-01T00:00:00Z",
          decision: "eligible",
          reason: "old enough",
          decidedAt: "2026-01-01T00:00:00Z",
          sourceUrl: "",
          version: "",
        },
        {
          containerId: "c2",
          containerName: "db",
          image: "postgres:16",
          runningDigest: "sha256:c",
          candidateDigest: "sha256:d",
          candidateCreated: "2026-01-01T00:00:00Z",
          decision: "wait",
          reason: "young",
          decidedAt: "2026-01-01T00:00:00Z",
          sourceUrl: "",
          version: "",
        },
        {
          containerId: "c3",
          containerName: "api",
          image: "app:1",
          runningDigest: "sha256:e",
          candidateDigest: "sha256:f",
          candidateCreated: "2026-01-01T00:00:00Z",
          decision: "eligible_critical_fix",
          reason: "critical cve",
          decidedAt: "2026-01-01T00:00:00Z",
          sourceUrl: "",
          version: "",
        },
      ],
    };
    const periods: number[] = [];
    const real = window.setInterval.bind(window);
    const spy = vi.spyOn(window, "setInterval").mockImplementation((fn, ms, ...args) => {
      if (typeof ms === "number") periods.push(ms);
      return real(fn, ms, ...args);
    });
    const fetchMock = stubFetch(data);
    const user = userEvent.setup();
    try {
      const { unmount } = renderTab(admin, fetchMock as unknown as typeof fetch);
      const eligibleRow = (await screen.findByText("eligible")).closest("tr");
      expect(eligibleRow).toBeTruthy();
      const waitRow = screen.getByText("waiting 48 h").closest("tr");
      expect(within(waitRow!).queryByRole("button", { name: "Update now" })).not.toBeInTheDocument();
      expect(within(waitRow!).queryByRole("button", { name: "Apply critical fix" })).not.toBeInTheDocument();
      expect(screen.getByText(/Younger than 48 hours; it fixes a critical CVE/)).toBeInTheDocument();
      await user.click(within(eligibleRow!).getByRole("button", { name: "Update now" }));
      // The button only opens the dialog; nothing is sent before the confirmation.
      const dialog = await screen.findByRole("dialog", { name: "Confirm update" });
      expect(within(dialog).getByText("nginx:1")).toBeInTheDocument();
      expect(within(dialog).getByText("sha256:a")).toBeInTheDocument();
      expect(within(dialog).getByText("sha256:b")).toBeInTheDocument();
      expect(within(dialog).getByText(/the image names none/)).toBeInTheDocument();
      expect(fetchMock.mock.calls.some((call) => String(call[0]).endsWith("/update"))).toBe(false);
      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(fetchMock.mock.calls.some((call) => String(call[0]).endsWith("/update"))).toBe(false);
      await user.click(within(eligibleRow!).getByRole("button", { name: "Update now" }));
      await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Update" }));
      expect(await within(eligibleRow!).findByRole("status")).toHaveTextContent("Update healthy");
      const started = fetchMock.mock.calls.find((call) => String(call[0]).endsWith("/containers/c1/update"));
      expect(started?.[1]?.method).toBe("POST");
      expect(JSON.parse(String(started?.[1]?.body))).toEqual({});
      await user.click(screen.getByRole("button", { name: "Apply critical fix" }));
      const crit = await screen.findByRole("dialog", { name: "Confirm critical fix" });
      expect(within(crit).getByText(/fixes a critical CVE/)).toBeInTheDocument();
      await user.click(within(crit).getByRole("button", { name: "Apply fix" }));
      await waitFor(() => {
        const critical = fetchMock.mock.calls.find((call) =>
          String(call[0]).endsWith("/containers/c3/update"),
        );
        expect(JSON.parse(String(critical?.[1]?.body))).toEqual({ critical: true });
      });
      expect(periods).toContain(3000);
      unmount();

      renderTab(member, stubFetch(data) as unknown as typeof fetch);
      await screen.findByRole("heading", { name: "Image updates" });
      expect(screen.queryByRole("button", { name: "Update now" })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Apply critical fix" })).not.toBeInTheDocument();
    } finally {
      spy.mockRestore();
    }
  });
});

describe("result of an update", () => {
  it("stays visible with its note after the container was replaced", async () => {
    const data = { ...payload(), updates: { updates: [eligibleUpdate()] } };
    const base = stubFetch(data);
    const note = "healthy; the compose configuration of the service changed";
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const res: Response = await base(url, init);
      if (!url.includes("/update-runs")) return res;
      const body = await res.json();
      body.runs[0].detail = note;
      return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    });
    const user = userEvent.setup();
    renderTab(admin, fetchMock as unknown as typeof fetch);
    await user.click(await screen.findByRole("button", { name: "Update now" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Update" }));
    expect(await screen.findByText(`Update ${note}`)).toBeInTheDocument();
    expect(screen.queryByText(`web: Update ${note}`)).not.toBeInTheDocument();

    data.updates = { updates: [] };
    // Leaving the page and coming back reads the list again.
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    document.dispatchEvent(new Event("visibilitychange"));
    visibility.mockRestore();
    document.dispatchEvent(new Event("visibilitychange"));
    expect(await screen.findByText(`web: Update ${note}`)).toBeInTheDocument();
  });
});

describe("updateRunLabel", () => {
  it("adds the detail of a final run without repeating the status", () => {
    expect(updateRunLabel("pulling", "pulling")).toBe("Update pulling");
    expect(updateRunLabel("starting", "x")).toBe("Update starting");
    expect(updateRunLabel("healthy", "")).toBe("Update healthy");
    expect(updateRunLabel("healthy", "healthy; labels changed")).toBe("Update healthy; labels changed");
    expect(updateRunLabel("rolled_back", "rolled back")).toBe("Update rolled back");
    expect(updateRunLabel("refused", "compose file drifted")).toBe("Update refused: compose file drifted");
  });
});

describe("UpdateConfirm", () => {
  it("offers no confirmation when the update is gone or no longer eligible", async () => {
    const noop = () => {};
    const gone = render(
      <UpdateConfirm update={null} critical={false} busy={false} error="" onCancel={noop} onConfirm={noop} />,
    );
    expect(screen.getByText(/no longer offered/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Update" })).not.toBeInTheDocument();
    gone.unmount();
    render(
      <UpdateConfirm
        update={{ ...eligibleUpdate(), decision: "wait" }}
        critical={false}
        busy={false}
        error=""
        onCancel={noop}
        onConfirm={noop}
      />,
    );
    expect(screen.getByText(/no longer offered/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Update" })).not.toBeInTheDocument();
  });

  it("warns when one file could not be read fully", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({
          unreadableCount: 1,
          unreadableFiles: ["/var/lib/dpkg/status"],
          findingsEmpty: true,
        }),
      ) as unknown as typeof fetch,
    );
    expect(
      await screen.findByText("1 file could not be read fully. Vulnerabilities can be missing."),
    ).toBeInTheDocument();
    expect(screen.getByText("Show files")).toBeInTheDocument();
    expect(screen.getByText("/var/lib/dpkg/status")).toBeInTheDocument();
    expect(
      screen.getByText("No known vulnerabilities found in the files that could be read."),
    ).toBeInTheDocument();
  });

  it("warns when many files could not be read fully", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({
          unreadableCount: 3,
          unreadableFiles: ["/a", "/b", "/c"],
        }),
      ) as unknown as typeof fetch,
    );
    expect(
      await screen.findByText("3 files could not be read fully. Vulnerabilities can be missing."),
    ).toBeInTheDocument();
    expect(screen.getByText("/a")).toBeInTheDocument();
    expect(screen.getByText("/c")).toBeInTheDocument();
  });

  it("says and N more when the path list is shorter than the count", async () => {
    renderTab(
      admin,
      stubFetch(
        payload({
          unreadableCount: 25,
          unreadableFiles: Array.from({ length: 20 }, (_, i) => `/f${i}`),
        }),
      ) as unknown as typeof fetch,
    );
    expect(
      await screen.findByText("25 files could not be read fully. Vulnerabilities can be missing."),
    ).toBeInTheDocument();
    expect(screen.getByText("and 5 more")).toBeInTheDocument();
  });

  it("does not warn when every file could be read", async () => {
    renderTab(admin, stubFetch() as unknown as typeof fetch);
    expect(await screen.findByText(/Scanned /)).toBeInTheDocument();
    expect(screen.queryByText(/could not be read fully/)).not.toBeInTheDocument();
  });

  it("treats missing unreadable fields from an older server as none", async () => {
    const data = payload({ findingsEmpty: true });
    const scan = data.vulns.containers[0]?.scan as {
      unreadableCount?: number;
      unreadableFiles?: string[];
    };
    if (!scan) throw new Error("missing scan fixture");
    delete scan.unreadableCount;
    delete scan.unreadableFiles;
    renderTab(admin, stubFetch(data) as unknown as typeof fetch);
    expect(
      await screen.findByText("No known vulnerabilities found in the last completed scan."),
    ).toBeInTheDocument();
    expect(screen.queryByText(/could not be read fully/)).not.toBeInTheDocument();
  });
});
