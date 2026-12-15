import { describe, expect, it } from "vitest";
import type { Change } from "../api/changesTypes";
import { groupByStack, kindLabel, stackLabel } from "./changes";

describe("kindLabel", () => {
  it.each([
    ["container_new", "New container"],
    ["container_gone", "Container gone"],
    ["image_changed", "Image replaced"],
    ["image_ref_changed", "Image changed"],
    ["state_changed", "State changed"],
    ["port_published", "Port published"],
    ["port_removed", "Port removed"],
    ["disk_step", "Disk usage"],
    ["finding_new", "New finding"],
    ["finding_fixed", "Finding fixed"],
    ["privileged_added", "Privileged added"],
    ["docker_socket_added", "Docker socket added"],
  ])("labels %s as %s", (kind, label) => {
    expect(kindLabel(kind)).toBe(label);
  });

  it("shows an unknown kind as it is", () => {
    expect(kindLabel("future_kind")).toBe("future_kind");
  });
});

describe("groupByStack", () => {
  const ch = (stack: string | undefined, container: string): Change => ({
    kind: "state_changed",
    stack,
    container,
    detail: "x",
    deployed: false,
  });

  it("sorts stacks by name with the no-Stack group last", () => {
    const groups = groupByStack([
      ch(undefined, "loose"),
      ch("blog", "b1"),
      ch("app", "a1"),
      ch("app", "a2"),
    ]);
    expect(groups.map(([s]) => s)).toEqual(["app", "blog", ""]);
    expect(groups[0]![1].map((c) => c.container)).toEqual(["a1", "a2"]);
  });

  it("returns no groups for no changes", () => {
    expect(groupByStack([])).toEqual([]);
  });

  it("labels the no-Stack group", () => {
    expect(stackLabel("")).toBe("(no Stack)");
    expect(stackLabel("app")).toBe("app");
  });
});
