import { describe, expect, it } from "vitest";
import { modeLine } from "./hostMode";

describe("modeLine", () => {
  it.each([
    ["observe", "Observing only: Haetae changes nothing on this host."],
    [
      "restart",
      "Haetae may restart containers on this host, within your Autonomy level. It does not deploy.",
    ],
    ["deploy", "Haetae may restart containers and deploy Stacks on this host."],
    ["", "Mode not reported (agent older than 0.10)."],
  ])("describes mode %j", (mode, line) => {
    expect(modeLine(mode)).toBe(line);
  });
});
