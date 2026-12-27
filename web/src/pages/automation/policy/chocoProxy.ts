// The HTTP proxy a policy sets for Chocolatey (third_party.proxy). Checks mirror the server's (choco_proxy.go), which
// remains the authority.

/** Both values or neither. Both empty is a setting too: no proxy, also where another policy sets one. */
export type ChocoProxy = { address?: string | null; port?: number | null };

/** The agent version that uses it; older agents ignore it. */
export const CHOCO_PROXY_AGENT = "0.1.50";

const LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

function isIPv4(s: string): boolean {
  const parts = s.split(".");
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function isIPv6(s: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(s) || !s.includes(":")) return false;
  try {
    new URL(`http://[${s}]/`);
    return true;
  } catch {
    return false;
  }
}

/** A host name or an IP address and nothing else. 10.0.0.300 looks like a name, but was meant as an address. */
export function isProxyAddress(s: string): boolean {
  if (isIPv4(s) || isIPv6(s)) return true;
  const labels = s.split(".");
  return s.length <= 253 && labels.every((l) => LABEL.test(l)) && !/^\d+$/.test(labels[labels.length - 1]!);
}

/** What is wrong with a proxy, or null. */
export function chocoProxyProblem(v: ChocoProxy | null | undefined): string | null {
  const address = v?.address ?? "";
  const port = v?.port ?? 0;
  if (!address && !port) return null;
  if (!address) return "Enter the address too, or leave both empty.";
  if (!isProxyAddress(address)) return "The address is a host name or an IP address alone, without http://, a port, or a user name.";
  if (!port) return "Enter the port too, or leave both empty.";
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "The port is a whole number from 1 to 65535.";
  return null;
}

/** `proxy.example.com:8080`, or null without a proxy. */
export function chocoProxyLabel(v: ChocoProxy | null | undefined): string | null {
  if (!v?.address || !v.port) return null;
  return `${v.address.includes(":") ? `[${v.address}]` : v.address}:${v.port}`;
}
