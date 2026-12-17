import ipaddr from "ipaddr.js";

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".arpa",
  ".lan",
  ".corp",
  ".intranet",
  ".invalid",
  ".test",
];

const WILDCARD_REBIND_DOMAINS = ["nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me"];

function matchesDomain(normalizedHost: string, domain: string): boolean {
  return normalizedHost === domain || normalizedHost.endsWith(`.${domain}`);
}

export function hasWildcardRebindSuffix(host: string): boolean {
  const normalized = normalizeHostname(host);
  return WILDCARD_REBIND_DOMAINS.some((domain) => matchesDomain(normalized, domain));
}

/** Returns true if an IPv4 or IPv6 literal is non-unicast (loopback, private, link-local, CGNAT/Tailscale, metadata, multicast, unspecified, or reserved non-global IPv6). */
export function isPrivateOrReservedIp(ipLiteral: string): boolean {
  const clean = ipLiteral.trim().replace(/^\[|\]$/g, "");
  // ipaddr.js rewrites deprecated IPv4-compatible `::w.x.y.z` into `::ffff:w.x.y.z`.
  // Reject all `::/96` deprecated IPv4-compatible literals before parsing.
  if (/^::\d+\./.test(clean)) return true;
  if (!ipaddr.isValid(clean)) return true;
  try {
    const addr: ipaddr.IPv4 | ipaddr.IPv6 = ipaddr.parse(clean);
    if (addr.kind() === "ipv6") {
      const v6 = addr as ipaddr.IPv6;
      if (v6.zoneId) return true;
      if (v6.isIPv4MappedAddress()) {
        return v6.toIPv4Address().range() !== "unicast";
      }
      // Only IANA Global Unicast (2000::/3) minus special-purpose ranges is publicly routable IPv6.
      const firstSegment = v6.parts[0] ?? 0;
      if ((firstSegment & 0xe000) !== 0x2000) {
        return true;
      }
      return v6.range() !== "unicast";
    }
    return addr.range() !== "unicast";
  } catch {
    return true;
  }
}

export function normalizeHostname(host: string): string {
  return host
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "")
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
}

/** Checks whether a target hostname is blocked for SSRF (localhost, IP literal in private range, internal suffix, or bare single-label host). */
export function checkTargetHostnameSsrf(
  rawHost: string,
  opts?: { allowIpLiterals?: boolean },
): string | null {
  const host = normalizeHostname(rawHost);
  if (!host) return "Empty target hostname";
  if (host === "localhost" || host === "metadata.google.internal" || host === "instance-data") {
    return `Blocked internal hostname '${host}'`;
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return `Blocked non-public hostname '${host}'`;
    }
  }
  if (ipaddr.isValid(host)) {
    if (isPrivateOrReservedIp(host)) {
      return `Blocked private or reserved IP address '${host}'`;
    }
    if (opts?.allowIpLiterals === false) {
      return `Raw IP literal '${host}' is not permitted; use a public domain name`;
    }
    return null;
  }
  // Catch hex/octal/integer IPv4 obfuscation like 0x7f000001 or 2130706433
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host) || /^\d+(\.\d+){1,3}$/.test(host)) {
    return `Blocked numeric/IP literal '${host}'`;
  }
  if (!host.includes(".")) {
    return `Blocked single-label internal hostname '${host}'`;
  }
  return null;
}

export function isHostnameVerified(hostname: string, verifiedDomains: readonly string[]): boolean {
  const target = normalizeHostname(hostname);
  if (!target) return false;
  for (const rawDomain of verifiedDomains) {
    const d = normalizeHostname(rawDomain);
    if (!d) continue;
    if (matchesDomain(target, d)) {
      return true;
    }
  }
  return false;
}
