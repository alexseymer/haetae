// changelogLink is the changelog URL for one image update.
// A GitHub repository source with a version points at that release.
// Any other https source is returned as given. Anything else is no link.
export function changelogLink(
  source: string | null | undefined,
  version: string | null | undefined,
): string | null {
  if (source == null || source.trim() === "") return null;
  let parsed: URL;
  try {
    parsed = new URL(source);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  // The server already drops these; the view does not rely on that alone.
  if (parsed.username !== "" || parsed.password !== "") return null;
  const ver = (version ?? "").trim();
  const base = githubRepoBase(parsed);
  if (base != null && ver !== "") {
    return `${base}/releases/tag/${encodeURIComponent(ver)}`;
  }
  return source;
}

// githubRepoBase matches https://github.com/<owner>/<repo> with an optional
// trailing slash or .git suffix. The result has neither.
function githubRepoBase(u: URL): string | null {
  if (u.hostname !== "github.com") return null;
  if (u.port !== "" || u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "") {
    return null;
  }
  let path = u.pathname;
  if (path.endsWith("/")) path = path.slice(0, -1);
  if (path.endsWith(".git")) path = path.slice(0, -4);
  const parts = path.split("/");
  if (parts.length !== 3 || parts[1] === "" || parts[2] === "") return null;
  return `https://github.com/${parts[1]}/${parts[2]}`;
}
