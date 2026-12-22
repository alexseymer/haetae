import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useEffect, type ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi, type Mock } from "vitest";
import type { UpdatePolicy } from "../api/securityTypes";
import type { User } from "../api/types";
import { AuthProvider, useAuth } from "../auth";
import { HostPage } from "../pages/Host";
import { expectNoDialogScroll } from "../test/dialogGuard";
import { StackUpdatePolicy, updatePolicySummary } from "./StackUpdatePolicy";

afterEach(() => {
  seedRole = "admin";
  vi.unstubAllGlobals();
});

let seedRole: User["role"] = "admin";

function Seed({ children }: { children: ReactNode }) {
  const { setSession } = useAuth();
  useEffect(() => {
    setSession({ id: "1", email: "a@b.c", role: seedRole, disabled: false } satisfies User, "Acme");
  }, [setSession]);
  return children;
}

function policy(over: Partial<UpdatePolicy> = {}): UpdatePolicy {
  return {
    stack: "shop",
    mode: "manual",
    window: "",
    patchOnly: true,
    paused: false,
    pausedReason: "",
    pausedAt: "",
    updatedAt: "2026-12-22T00:00:00Z",
    ...over,
  };
}

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

function renderPolicy(
  props: Partial<Parameters<typeof StackUpdatePolicy>[0]> = {},
  fetchImpl?: Mock,
) {
  const fetchMock =
    fetchImpl ??
    vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.method === "PUT") {
        return json(policy({ mode: "auto" }));
      }
      return json({}, 404);
    });
  vi.stubGlobal("fetch", fetchMock);
  const onSaved = vi.fn();
  render(
    <StackUpdatePolicy
      hostId="h1"
      stack="shop"
      policy={null}
      isAdmin
      deployMode
      onSaved={onSaved}
      {...props}
    />,
  );
  return { fetchMock: fetchMock as Mock, onSaved };
}

describe("updatePolicySummary", () => {
  it("covers the summary line variants", () => {
    expect(updatePolicySummary(null)).toBe("Updates: manual");
    expect(updatePolicySummary(policy({ mode: "manual" }))).toBe("Updates: manual");
    expect(
      updatePolicySummary(policy({ mode: "auto", patchOnly: true, window: "02:00-05:00" })),
    ).toBe("Updates: automatic, patch versions only, 02:00-05:00 UTC");
    expect(updatePolicySummary(policy({ mode: "auto", patchOnly: false, window: "" }))).toBe(
      "Updates: automatic, all versions",
    );
    expect(updatePolicySummary(policy({ mode: "auto", patchOnly: true, window: "" }))).toBe(
      "Updates: automatic, patch versions only",
    );
  });
});

describe("StackUpdatePolicy", () => {
  it("shows the summary line variants", () => {
    const { rerender } = render(
      <StackUpdatePolicy
        hostId="h1"
        stack="shop"
        policy={policy({ mode: "auto", patchOnly: true, window: "02:00-05:00" })}
        isAdmin
        deployMode
        onSaved={() => {}}
      />,
    );
    expect(screen.getByText("Updates: automatic, patch versions only, 02:00-05:00 UTC")).toBeInTheDocument();
    rerender(
      <StackUpdatePolicy
        hostId="h1"
        stack="shop"
        policy={policy({ mode: "auto", patchOnly: false, window: "" })}
        isAdmin
        deployMode
        onSaved={() => {}}
      />,
    );
    expect(screen.getByText("Updates: automatic, all versions")).toBeInTheDocument();
    rerender(
      <StackUpdatePolicy
        hostId="h1"
        stack="shop"
        policy={null}
        isAdmin
        deployMode
        onSaved={() => {}}
      />,
    );
    expect(screen.getByText("Updates: manual")).toBeInTheDocument();
  });

  it("hides Change and Resume from members", () => {
    renderPolicy({
      isAdmin: false,
      policy: policy({
        mode: "auto",
        paused: true,
        pausedReason: "rolled_back",
      }),
    });
    expect(screen.getByText("Updates: automatic, patch versions only")).toBeInTheDocument();
    expect(screen.getByText("automatic updates paused")).toBeInTheDocument();
    expect(screen.getByText("the last update was rolled back")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Change updates for shop" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume updates for shop" })).not.toBeInTheDocument();
  });

  it("defaults patch-only on for a new policy and sends nothing before Save", async () => {
    const user = userEvent.setup();
    const { fetchMock } = renderPolicy({ policy: null });
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog", { name: "Updates for shop" });
    expectNoDialogScroll();
    await user.click(within(dialog).getByRole("radio", { name: "Automatic" }));
    expect(within(dialog).getByRole("checkbox", { name: "Patch versions only (1.2.3 to 1.2.4)" })).toBeChecked();
    expect(within(dialog).getByText("Images without a version label stay manual.")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some((call) => (call[1] as RequestInit | undefined)?.method === "PUT")).toBe(
      false,
    );
  });

  it("puts the exact auto body with a window", async () => {
    const user = userEvent.setup();
    const { fetchMock, onSaved } = renderPolicy({ policy: null, stack: "shop" });
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: "Automatic" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "Only in a daily time window" }));
    fireEvent.change(within(dialog).getByLabelText("From (UTC)"), { target: { value: "02:00" } });
    fireEvent.change(within(dialog).getByLabelText("To (UTC)"), { target: { value: "05:00" } });
    expectNoDialogScroll();
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    const put = fetchMock.mock.calls.find((call) => (call[1] as RequestInit | undefined)?.method === "PUT");
    expect(put?.[0]).toBe("/api/hosts/h1/stacks/shop/update-policy");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({
      mode: "auto",
      window: "02:00-05:00",
      patchOnly: true,
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("puts the exact manual body", async () => {
    const user = userEvent.setup();
    const { fetchMock, onSaved } = renderPolicy({
      policy: policy({ mode: "auto", window: "02:00-05:00", patchOnly: false }),
    });
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: "Manual" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    const put = fetchMock.mock.calls.find((call) => (call[1] as RequestInit | undefined)?.method === "PUT");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({
      mode: "manual",
      window: "02:00-05:00",
      patchOnly: false,
    });
  });

  it("puts the current policy with resume true", async () => {
    const user = userEvent.setup();
    const current = policy({
      mode: "auto",
      window: "02:00-05:00",
      patchOnly: true,
      paused: true,
      pausedReason: "failed",
    });
    const { fetchMock, onSaved } = renderPolicy({ policy: current });
    await user.click(screen.getByRole("button", { name: "Resume updates for shop" }));
    const dialog = await screen.findByRole("dialog", { name: "Resume updates for shop" });
    expect(dialog).toHaveTextContent("The failed image is not tried again automatically. The next one is.");
    expectNoDialogScroll();
    expect(fetchMock.mock.calls.some((call) => (call[1] as RequestInit | undefined)?.method === "PUT")).toBe(
      false,
    );
    await user.click(within(dialog).getByRole("button", { name: "Resume" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    const put = fetchMock.mock.calls.find((call) => (call[1] as RequestInit | undefined)?.method === "PUT");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({
      mode: "auto",
      window: "02:00-05:00",
      patchOnly: true,
      resume: true,
    });
  });

  it("keeps an API error in the dialog", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.method === "PUT") {
        return json({ error: "host is not in deploy mode" }, 409);
      }
      return json({}, 404);
    });
    renderPolicy({ policy: null }, fetchMock);
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("host is not in deploy mode");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("rejects equal times", async () => {
    const user = userEvent.setup();
    const { fetchMock } = renderPolicy({ policy: null });
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: "Automatic" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "Only in a daily time window" }));
    fireEvent.change(within(dialog).getByLabelText("From (UTC)"), { target: { value: "02:00" } });
    fireEvent.change(within(dialog).getByLabelText("To (UTC)"), { target: { value: "02:00" } });
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(within(dialog).getByRole("alert")).toHaveTextContent("From and To must be different.");
    expect(fetchMock.mock.calls.some((call) => (call[1] as RequestInit | undefined)?.method === "PUT")).toBe(
      false,
    );
  });

  it("disables Automatic when the host is not in deploy mode", async () => {
    const user = userEvent.setup();
    renderPolicy({ policy: null, deployMode: false });
    await user.click(screen.getByRole("button", { name: "Change updates for shop" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: "Automatic" })).toBeDisabled();
    expect(within(dialog).getByText("Automatic updates need deploy mode on this host.")).toBeInTheDocument();
    expectNoDialogScroll();
  });

  it("encodes the stack name in the PUT path", async () => {
    const user = userEvent.setup();
    const { fetchMock, onSaved } = renderPolicy({ stack: "my/app shop", policy: null });
    await user.click(screen.getByRole("button", { name: "Change updates for my/app shop" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    const put = fetchMock.mock.calls.find((call) => (call[1] as RequestInit | undefined)?.method === "PUT");
    expect(put?.[0]).toBe("/api/hosts/h1/stacks/my%2Fapp%20shop/update-policy");
  });

  it("shows pause reasons", () => {
    const cases: Array<[string, string]> = [
      ["rolled_back", "the last update was rolled back"],
      ["rollback_failed", "the last update failed and could not be rolled back"],
      ["failed", "the last update failed"],
      ["unknown", "the outcome of the last update is unknown"],
    ];
    for (const [reason, text] of cases) {
      const view = render(
        <StackUpdatePolicy
          hostId="h1"
          stack="shop"
          policy={policy({ mode: "auto", paused: true, pausedReason: reason })}
          isAdmin
          deployMode
          onSaved={() => {}}
        />,
      );
      expect(screen.getByText(text)).toBeInTheDocument();
      view.unmount();
    }
  });
});

function hostPayload(mode = "deploy") {
  return {
    host: {
      id: "h1",
      name: "web-1",
      hostname: "web-1.local",
      os: "linux",
      kernel: "6.1",
      arch: "amd64",
      dockerVersion: "24",
      agentVersion: "0.1.0",
      mode,
      connected: true,
      lastSeen: new Date().toISOString(),
      enrolledAt: new Date().toISOString(),
      containers: { running: 1, total: 1 },
    },
    logStats: null,
  };
}

function container(stack: string, id: string) {
  return {
    id,
    name: id,
    stack,
    managed: true,
    service: "web",
    image: "nginx:1",
    imageVersion: "1.2.3",
    state: "running",
    status: "Up",
    health: "healthy",
    restartCount: 0,
    oomKilled: false,
    exitCode: 0,
    ports: [],
    createdAt: null,
    startedAt: null,
  };
}

function renderHost() {
  return render(
    <MemoryRouter initialEntries={["/hosts/h1?tab=containers"]}>
      <AuthProvider>
        <Seed>
          <Routes>
            <Route path="/hosts/:id" element={<HostPage />} />
          </Routes>
        </Seed>
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("Host update policies", () => {
  it("loads policies once per host and shows an orphan policy", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/api/hosts/h1") return json(hostPayload());
      if (url.startsWith("/api/hosts/h1/containers")) {
        return json({ containers: [container("shop", "c1"), container("blog", "c2")] });
      }
      if (url === "/api/hosts/h1/update-policies") {
        return json({
          policies: [
            policy({ stack: "shop", mode: "auto", patchOnly: true, window: "" }),
            policy({ stack: "gone", mode: "auto", paused: true, pausedReason: "failed" }),
          ],
        });
      }
      if (url.startsWith("/api/incidents")) return json({ incidents: [] });
      return json({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderHost();
    expect(await screen.findByRole("heading", { name: "shop" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "blog" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "gone" })).toBeInTheDocument();
    expect(screen.getAllByText("Updates: automatic, patch versions only").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Change updates for gone" })).toBeInTheDocument();
    const policyCalls = fetchMock.mock.calls.filter((call) => String(call[0]) === "/api/hosts/h1/update-policies");
    expect(policyCalls).toHaveLength(1);
  });

  it("shows nothing for policies when loading fails and keeps the page", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/api/hosts/h1") return json(hostPayload());
      if (url.startsWith("/api/hosts/h1/containers")) {
        return json({ containers: [container("shop", "c1")] });
      }
      if (url === "/api/hosts/h1/update-policies") {
        return json({ error: "try again" }, 503);
      }
      if (url.startsWith("/api/incidents")) return json({ incidents: [] });
      return json({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderHost();
    expect(await screen.findByRole("heading", { name: "shop" })).toBeInTheDocument();
    expect(screen.getByText("nginx:1:1.2.3")).toBeInTheDocument();
    expect(screen.queryByText("Updates: manual")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Change updates for shop" })).not.toBeInTheDocument();
  });

  it("does not show a policy line for the (no stack) group", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/api/hosts/h1") return json(hostPayload());
      if (url.startsWith("/api/hosts/h1/containers")) {
        return json({ containers: [container("", "c1")] });
      }
      if (url === "/api/hosts/h1/update-policies") {
        return json({ policies: [] });
      }
      if (url.startsWith("/api/incidents")) return json({ incidents: [] });
      return json({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderHost();
    expect(await screen.findByRole("heading", { name: "(no stack)" })).toBeInTheDocument();
    expect(screen.queryByText("Updates: manual")).not.toBeInTheDocument();
  });
});
