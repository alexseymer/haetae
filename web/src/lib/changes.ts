import type { Change } from "../api/changesTypes";

const KIND_LABELS: Record<string, string> = {
  container_new: "New container",
  container_gone: "Container gone",
  image_changed: "Image replaced",
  image_ref_changed: "Image changed",
  state_changed: "State changed",
  port_published: "Port published",
  port_removed: "Port removed",
  disk_step: "Disk usage",
  finding_new: "New finding",
  finding_fixed: "Finding fixed",
  privileged_added: "Privileged added",
  docker_socket_added: "Docker socket added",
};

/** Plain-English label for a change kind; an unknown kind is shown as it is. */
export function kindLabel(kind: string): string {
  return Object.prototype.hasOwnProperty.call(KIND_LABELS, kind) ? KIND_LABELS[kind]! : kind;
}

/**
 * Groups changes by Stack. Groups are sorted by Stack name, with the changes
 * that have no Stack ("") last. Changes keep their order inside a group.
 */
export function groupByStack(changes: Change[]): Array<[string, Change[]]> {
  const byStack = new Map<string, Change[]>();
  for (const c of changes) {
    const stack = c.stack ?? "";
    const list = byStack.get(stack);
    if (list) list.push(c);
    else byStack.set(stack, [c]);
  }
  return [...byStack.entries()].sort(([a], [b]) => {
    if (a === b) return 0;
    if (a === "") return 1;
    if (b === "") return -1;
    return a < b ? -1 : 1;
  });
}

/** Heading for a Stack group. */
export function stackLabel(stack: string): string {
  return stack === "" ? "(no Stack)" : stack;
}
