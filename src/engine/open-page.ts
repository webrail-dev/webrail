import { spawn } from "node:child_process";

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

export function buildBrowserOpenCommand(
  url: string,
  platform: NodeJS.Platform = process.platform,
): {
  command: string;
  args: string[];
  options: { detached: true; stdio: "ignore"; shell: false };
} {
  if (!url || /[\x00-\x1f\x7f]/.test(url)) {
    throw new Error("INVALID_BROWSER_URL: Refusing to open URL containing control characters.");
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("INVALID_BROWSER_URL: Refusing to open malformed URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("INVALID_BROWSER_URL: Refusing to open URL with embedded credentials.");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname);
  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      `INVALID_BROWSER_URL: Refusing to open unsupported URL scheme "${parsed.protocol}" or non-loopback HTTP host.`,
    );
  }
  const options = { detached: true as const, stdio: "ignore" as const, shell: false as const };
  if (platform === "darwin") {
    return { command: "open", args: [url], options };
  }
  if (platform === "win32") {
    return { command: "rundll32", args: ["url.dll,FileProtocolHandler", url], options };
  }
  return { command: "xdg-open", args: [url], options };
}

/** Opens a page in the browser the person always uses. */
export function openPage(url: string): void {
  const spec = buildBrowserOpenCommand(url);
  const child = spawn(spec.command, spec.args, spec.options);
  child.on("error", () => {});
  child.unref();
}
