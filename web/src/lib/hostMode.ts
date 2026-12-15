// modeLine says in plain words what Haetae may do on a Host, given the mode
// the agent reports. The mode is local to the host (D-163).
export function modeLine(mode: string): string {
  switch (mode) {
    case "observe":
      return "Observing only: Haetae changes nothing on this host.";
    case "restart":
      return "Haetae may restart containers on this host, within your Autonomy level. It does not deploy.";
    case "deploy":
      return "Haetae may restart containers and deploy Stacks on this host.";
    default:
      return "Mode not reported (agent older than 0.10).";
  }
}
