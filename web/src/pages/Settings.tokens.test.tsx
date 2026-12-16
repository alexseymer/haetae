import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useEffect, type ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { User } from "../api/types";
import { AuthProvider, useAuth } from "../auth";
import { SettingsPage } from "./Settings";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  sessionStorage.clear();
  localStorage.clear();
});

function Seed({ user, children }: { user: User; children: ReactNode }) {
  const { setSession } = useAuth();
  useEffect(() => {
    setSession(user, "Acme");
  }, [setSession, user]);
  return children;
}

function renderSettings(user: User, fetchImpl: typeof fetch) {
  vi.stubGlobal("fetch", fetchImpl);
  return render(
    <MemoryRouter initialEntries={["/settings"]}>
      <AuthProvider>
        <Seed user={user}>
          <Routes>
            <Route path="/settings" element={<SettingsPage />} />
          </Routes>
        </Seed>
      </AuthProvider>
    </MemoryRouter>,
  );
}

const admin: User = { id: "1", email: "a@b.c", role: "admin", disabled: false };
const member: User = { id: "2", email: "m@b.c", role: "member", disabled: false };

const secret = "hae_shown_once_secret";

interface Call {
  url: string;
  method: string;
  body: string | null;
}

function json(status: number, body: unknown) {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

function record(calls: Call[], url: string, init?: RequestInit): { url: string; method: string } {
  const method = init?.method ?? "GET";
  calls.push({
    url: String(url),
    method,
    body: init?.body == null ? null : String(init.body),
  });
  return { url: String(url), method };
}

const listedToken = {
  id: "tok-1",
  name: "ci",
  scope: "read",
  createdBy: "1",
  createdAt: "2026-06-01T00:00:00.000Z",
  expiresAt: "2026-07-01T00:00:00.000Z",
  revokedAt: null as string | null,
  lastUsedAt: null,
};

describe("Settings tokens and users", () => {
  it("shows a new token once and drops it on dismiss and when leaving the tab", async () => {
    const user = userEvent.setup();
    const calls: Call[] = [];
    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      const req = record(calls, url, init);
      if (req.url === "/api/users") return json(200, { users: [admin] });
      if (req.url === "/api/tokens" && req.method === "GET") return json(200, { tokens: [] });
      if (req.url === "/api/tokens" && req.method === "POST") {
        return json(201, {
          token: secret,
          id: "tok-new",
          name: "ci",
          scope: "read",
          expiresAt: "2026-07-01T00:00:00.000Z",
        });
      }
      return json(404, { error: "not found" });
    });
    renderSettings(admin, fetchMock as unknown as typeof fetch);

    await user.click(screen.getByRole("tab", { name: "API tokens" }));
    expect(await screen.findByText("Read everything, change nothing.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Name"), "ci");
    await user.click(screen.getByRole("button", { name: "Create token" }));

    const field = await screen.findByLabelText("API token");
    expect(field).toHaveValue(secret);
    expect(field).toHaveAttribute("readonly");
    expect(screen.getByText("Shown once. Store it now.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy" })).toBeInTheDocument();
    // A second token cannot replace a secret that was not stored yet.
    expect(screen.getByRole("button", { name: "Create token" })).toBeDisabled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    const post = calls.find((c) => c.method === "POST" && c.url === "/api/tokens");
    expect(JSON.parse(post!.body!)).toEqual({ name: "ci", scope: "read", ttlDays: 30 });

    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    await waitFor(() => {
      expect(screen.queryByLabelText("API token")).not.toBeInTheDocument();
    });
    expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create token" })).toBeEnabled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    await user.type(screen.getByLabelText("Name"), "ci");
    await user.click(screen.getByRole("button", { name: "Create token" }));
    expect(await screen.findByDisplayValue(secret)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Account" }));
    expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "API tokens" }));
    await screen.findByLabelText("Name");
    expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("asks for confirmation before revoking a token", async () => {
    const user = userEvent.setup();
    const calls: Call[] = [];
    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      const req = record(calls, url, init);
      if (req.url === "/api/users") return json(200, { users: [admin] });
      if (req.url === "/api/tokens" && req.method === "GET") {
        return json(200, { tokens: [listedToken] });
      }
      if (req.url === "/api/tokens/tok-1" && req.method === "DELETE") {
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return json(404, { error: "not found" });
    });
    renderSettings(admin, fetchMock as unknown as typeof fetch);

    await user.click(screen.getByRole("tab", { name: "API tokens" }));
    await user.click(await screen.findByRole("button", { name: "Revoke ci" }));
    expect(screen.getByRole("dialog", { name: "Revoke token" })).toBeInTheDocument();
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);

    await user.click(screen.getByRole("button", { name: "Revoke ci" }));
    await user.click(screen.getByRole("button", { name: "Revoke token" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE" && c.url === "/api/tokens/tok-1")).toBe(true);
    });
  });

  it("shows the server message when changing a user is rejected", async () => {
    const user = userEvent.setup();
    const calls: Call[] = [];
    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      const req = record(calls, url, init);
      if (req.url === "/api/users" && req.method === "GET") {
        return json(200, { users: [admin] });
      }
      if (req.url === "/api/users/1" && req.method === "PATCH") {
        return json(409, { error: "the last administrator cannot be demoted or disabled" });
      }
      return json(404, { error: "not found" });
    });
    renderSettings(admin, fetchMock as unknown as typeof fetch);

    const select = await screen.findByRole("combobox", { name: "Role for a@b.c" });
    await user.selectOptions(select, "member");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "the last administrator cannot be demoted or disabled",
    );
    const patch = calls.find((c) => c.method === "PATCH");
    expect(JSON.parse(patch!.body!)).toEqual({ role: "member" });
  });

  it("does not offer user or token controls to a member", async () => {
    const user = userEvent.setup();
    const urls: string[] = [];
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      urls.push(String(url));
      if (url === "/api/users") return json(200, { users: [admin, member] });
      return json(404, { error: "not found" });
    });
    renderSettings(member, fetchMock as unknown as typeof fetch);

    expect(await screen.findByText("a@b.c")).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: /Role for/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Disable/ })).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "API tokens" }));
    expect(await screen.findByText(/administrators of this Organisation/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
    expect(urls.filter((u) => u === "/api/tokens")).toEqual([]);
  });
});
