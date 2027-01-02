/**
 * SSRF-resistant target address jail for non-HTTP network tunnels (`@fusionsync/gatekeeper`).
 *
 * Enforces:
 *   1. Fail-closed CIDR defaults: when `allowedCidrs` is omitted or empty, defaults strictly
 *      to loopback (`127.0.0.1/32`, `::1/128`).
 *   2. Hard-blocked sensitive ranges: cloud metadata & link-local (`169.254.0.0/16`, `fe80::/10`),
 *      unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), and broadcast
 *      (`255.255.255.255/32`) are ALWAYS blocked unless `allowDangerousRanges: true` is explicitly set.
 *   3. IPv4-mapped IPv6 canonicalization: `::ffff:169.254.169.254` and `::ffff:a9fe:a9fe` are
 *      unmapped to IPv4 before checking both blocklists and allowlists.
 *   4. DNS Rebinding defense: hostnames are resolved once via `dns.lookup(..., { all: true })`
 *      (injectable for deterministic tests), EVERY resolved IP is validated against all rules,
 *      and the pinned validated IP is returned so the caller dials that exact IP without re-resolving.
 *   5. Port & port-range validation (`22`, `5900`, `8000-8090`).
 */

import dns from 'node:dns';
import net from 'node:net';

import type { PolicyTicketConditions } from './ticket.js';

export const DEFAULT_LOOPBACK_CIDRS: readonly string[] = Object.freeze([
  '127.0.0.1/32',
  '::1/128',
]);

export const DEFAULT_BLOCKED_CIDRS: readonly string[] = Object.freeze([
  '169.254.0.0/16',       // IPv4 link-local & cloud metadata (AWS/GCP/Azure IMDS)
  '100.100.100.200/32',   // Cloud metadata service (alternate provider IMDS)
  'fe80::/10',            // IPv6 link-local
  'fd00:ec2::254/128',    // AWS EC2 IPv6 IMDS
  '64:ff9b::/96',         // NAT64 well-known prefix (RFC 6052)
  '::169.254.169.254/128', // IPv4-compatible IPv6 metadata address
  '0.0.0.0/8',            // IPv4 "this network" / unspecified
  '::/128',               // IPv6 unspecified
  '224.0.0.0/4',          // IPv4 multicast
  'ff00::/8',             // IPv6 multicast
  '255.255.255.255/32',   // IPv4 limited broadcast
]);

export interface DnsLookupAddress {
  readonly address: string;
  readonly family?: number;
}

export type DnsResolver = (hostname: string) => Promise<readonly DnsLookupAddress[]>;

export interface ParsedIpAddress {
  readonly family: 4 | 6;
  readonly value: bigint;
  readonly canonical: string;
}

export interface ParsedCidr {
  readonly family: 4 | 6;
  readonly network: bigint;
  readonly prefixLength: number;
  readonly mask: bigint;
  readonly raw: string;
}

export interface PortRange {
  readonly start: number;
  readonly end: number;
}

export interface TargetAddressJailOptions {
  /**
   * Allowed IPv4/IPv6 CIDRs or bare IPs.
   * When omitted or empty, defaults strictly to loopback (`127.0.0.1/32`, `::1/128`).
   */
  readonly allowedCidrs?: readonly string[];
  /**
   * Allowed destination ports or inclusive ranges (e.g. `[22, '5900', '8000-8090']`).
   * When omitted (`undefined`), any valid port `1-65535` is permitted (within allowed CIDRs).
   * When explicitly provided as an empty array `[]`, all ports are denied (fail-closed).
   */
  readonly allowedPorts?: readonly (string | number)[];
  /**
   * Opt-in override allowing hard-blocked metadata/link-local/unspecified/multicast ranges.
   * Defaults to `false` (strictly blocked).
   */
  readonly allowDangerousRanges?: boolean;
  /** Optional custom DNS resolver (defaults to `dns.promises.lookup(host, { all: true, verbatim: true })`). */
  readonly resolver?: DnsResolver;
}

export type TargetAddressVerdict =
  | {
      readonly ok: true;
      readonly host: string;
      readonly port: number;
      readonly resolvedIp: string;
      readonly family: 4 | 6;
      readonly resolvedIps: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code:
        | 'jail/invalid-config'
        | 'jail/invalid-host'
        | 'jail/invalid-port'
        | 'jail/port-not-allowed'
        | 'jail/dns-failed'
        | 'jail/ip-blocked'
        | 'jail/ip-not-allowed';
      readonly reason: string;
    };

const IPV4_MAX = 0xffffffffn;
const IPV6_MAX = (1n << 128n) - 1n;
const IPV4_MAPPED_PREFIX = 0x0000_0000_0000_0000_0000_ffff_0000_0000n;
const IPV4_MAPPED_MASK = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000n;

function formatIpv4(val: bigint): string {
  const a = Number((val >> 24n) & 0xffn);
  const b = Number((val >> 16n) & 0xffn);
  const c = Number((val >> 8n) & 0xffn);
  const d = Number(val & 0xffn);
  return `${a}.${b}.${c}.${d}`;
}

function formatIpv6(val: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }
  // Find longest run of zeroes >= 2 for RFC 5952 compression
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

function parseStrictIpv4(input: string): bigint | null {
  const parts = input.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function parseStrictIpv6(input: string): bigint | null {
  // Reject zone identifiers in IP parsing
  if (input.includes('%')) return null;
  const lower = input.toLowerCase();

  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1 or ::127.0.0.1)
  let work = lower;
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const v4Part = work.slice(lastColon + 1);
    const v4Val = parseStrictIpv4(v4Part);
    if (v4Val === null) return null;
    const hi = Number((v4Val >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4Val & 0xffffn).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblParts = work.split('::');
  if (dblParts.length > 2) return null;

  let groups: string[];
  if (dblParts.length === 2) {
    const left = dblParts[0] ? dblParts[0].split(':') : [];
    const right = dblParts[1] ? dblParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  } else {
    groups = work.split(':');
    if (groups.length !== 8) return null;
  }

  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

/**
 * Parses an IPv4 or IPv6 address (with optional `[...]` brackets) and canonicalizes
 * IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` / `::ffff:xxxx:xxxx`) to IPv4 so IPv4
 * blocklists and allowlists always apply uniformly.
 */
export function normalizeIpAddress(raw: string): ParsedIpAddress | null {
  let trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\0')) return null;
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    trimmed = trimmed.slice(1, -1);
  }
  const v4 = parseStrictIpv4(trimmed);
  if (v4 !== null) {
    return { family: 4, value: v4, canonical: formatIpv4(v4) };
  }
  const v6 = parseStrictIpv6(trimmed);
  if (v6 !== null) {
    // Unmap IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4!
    if ((v6 & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX) {
      const mappedV4 = v6 & IPV4_MAX;
      return { family: 4, value: mappedV4, canonical: formatIpv4(mappedV4) };
    }
    return { family: 6, value: v6, canonical: formatIpv6(v6) };
  }
  return null;
}

function buildMask(bits: number, totalBits: number): bigint {
  if (bits === 0) return 0n;
  const max = totalBits === 32 ? IPV4_MAX : IPV6_MAX;
  return (max << BigInt(totalBits - bits)) & max;
}

/**
 * Parses an IPv4/IPv6 CIDR (e.g. `10.0.0.0/8`, `::1/128`) or bare IP (`127.0.0.1`, `::1`).
 * IPv4-mapped IPv6 CIDRs (`::ffff:127.0.0.1/128` or `::ffff:169.254.0.0/112`) are unmapped to IPv4.
 */
export function parseCidr(raw: string): ParsedCidr | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\0')) return null;

  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    const ip = normalizeIpAddress(trimmed);
    if (!ip) return null;
    const totalBits = ip.family === 4 ? 32 : 128;
    const mask = buildMask(totalBits, totalBits);
    return {
      family: ip.family,
      network: ip.value & mask,
      prefixLength: totalBits,
      mask,
      raw: trimmed,
    };
  }

  if (trimmed.indexOf('/', slashIdx + 1) !== -1) return null;
  const addrPart = trimmed.slice(0, slashIdx).trim();
  const prefixPart = trimmed.slice(slashIdx + 1).trim();
  if (!/^(0|[1-9][0-9]{0,2})$/.test(prefixPart)) return null;
  const prefixLen = Number(prefixPart);

  // Check raw IPv4 first
  const v4 = parseStrictIpv4(addrPart);
  if (v4 !== null) {
    if (prefixLen < 0 || prefixLen > 32) return null;
    const mask = buildMask(prefixLen, 32);
    return {
      family: 4,
      network: v4 & mask,
      prefixLength: prefixLen,
      mask,
      raw: trimmed,
    };
  }

  // Check IPv6 (including IPv4-mapped IPv6 prefixes >= /96)
  const stripped = addrPart.startsWith('[') && addrPart.endsWith(']') ? addrPart.slice(1, -1) : addrPart;
  const v6 = parseStrictIpv6(stripped);
  if (v6 !== null) {
    if (prefixLen < 0 || prefixLen > 128) return null;
    if (prefixLen >= 96 && (v6 & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX) {
      const v4Bits = prefixLen - 96;
      const v4Mask = buildMask(v4Bits, 32);
      const mapped = v6 & IPV4_MAX;
      return {
        family: 4,
        network: mapped & v4Mask,
        prefixLength: v4Bits,
        mask: v4Mask,
        raw: trimmed,
      };
    }
    const mask = buildMask(prefixLen, 128);
    return {
      family: 6,
      network: v6 & mask,
      prefixLength: prefixLen,
      mask,
      raw: trimmed,
    };
  }

  return null;
}

export function isIpInParsedCidrs(ip: ParsedIpAddress, cidrs: readonly ParsedCidr[]): boolean {
  for (const cidr of cidrs) {
    if (cidr.family === ip.family && (ip.value & cidr.mask) === cidr.network) {
      return true;
    }
  }
  return false;
}

export function isIpInCidrs(ipStr: string, cidrs: readonly string[]): boolean {
  const ip = normalizeIpAddress(ipStr);
  if (!ip) return false;
  for (const raw of cidrs) {
    const parsed = parseCidr(raw);
    if (!parsed) return false;
    if (parsed.family === ip.family && (ip.value & parsed.mask) === parsed.network) {
      return true;
    }
  }
  return false;
}

export function parsePortSpec(raw: string | number): PortRange | null {
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 1 || raw > 65535) return null;
    return { start: raw, end: raw };
  }
  const s = raw.trim();
  if (!s) return null;
  if (s.includes('-')) {
    const parts = s.split('-');
    if (parts.length !== 2) return null;
    const a = parts[0]!.trim();
    const b = parts[1]!.trim();
    if (!/^[0-9]{1,5}$/.test(a) || !/^[0-9]{1,5}$/.test(b)) return null;
    const start = Number(a);
    const end = Number(b);
    if (start < 1 || end > 65535 || start > end) return null;
    return { start, end };
  }
  if (!/^[0-9]{1,5}$/.test(s)) return null;
  const port = Number(s);
  if (port < 1 || port > 65535) return null;
  return { start: port, end: port };
}

export function parsePortRanges(specs: readonly (string | number)[]): PortRange[] | null {
  const out: PortRange[] = [];
  for (const spec of specs) {
    const parsed = parsePortSpec(spec);
    if (!parsed) return null;
    out.push(parsed);
  }
  return out;
}

export function isPortInRanges(port: number, ranges: readonly PortRange[]): boolean {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  return ranges.some((r) => port >= r.start && port <= r.end);
}

const DEFAULT_BLOCKED_PARSED: readonly ParsedCidr[] = DEFAULT_BLOCKED_CIDRS.map((c) => {
  const parsed = parseCidr(c);
  if (!parsed) throw new Error(`Invalid built-in blocked CIDR: ${c}`);
  return parsed;
});

async function defaultDnsResolver(hostname: string): Promise<readonly DnsLookupAddress[]> {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((entry) => ({ address: entry.address, family: entry.family }));
}

function isValidHostnameSyntax(host: string): boolean {
  if (!host || host.length > 253) return false;
  if (host.includes('\0') || /\s/.test(host)) return false;
  // Strip trailing dot for FQDN syntax check
  const h = host.endsWith('.') ? host.slice(0, -1) : host;
  if (!h) return false;
  const labels = h.split('.');
  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)) return false;
  }
  return true;
}

/**
 * Fail-closed SSRF & DNS-rebinding jail for tunnel target `(host, port)` validation.
 */
export class TargetAddressJail {
  private readonly configError: string | null;
  private readonly allowedCidrs: readonly ParsedCidr[];
  private readonly allowedPorts: readonly PortRange[] | null;
  private readonly allowDangerousRanges: boolean;
  private readonly resolver: DnsResolver;

  constructor(options: TargetAddressJailOptions = {}) {
    this.allowDangerousRanges = options.allowDangerousRanges === true;
    this.resolver = options.resolver ?? defaultDnsResolver;

    const rawCidrs =
      options.allowedCidrs && options.allowedCidrs.length > 0
        ? options.allowedCidrs
        : DEFAULT_LOOPBACK_CIDRS;

    const parsedCidrs: ParsedCidr[] = [];
    let configError: string | null = null;
    for (const raw of rawCidrs) {
      const parsed = parseCidr(raw);
      if (!parsed) {
        configError = `Invalid allowed CIDR/IP specification: "${raw}"`;
        break;
      }
      parsedCidrs.push(parsed);
    }
    this.allowedCidrs = parsedCidrs;

    if (!configError && options.allowedPorts !== undefined) {
      const parsedPorts = parsePortRanges(options.allowedPorts);
      if (!parsedPorts) {
        configError = 'Invalid allowed_ports specification';
        this.allowedPorts = [];
      } else {
        this.allowedPorts = parsedPorts;
      }
    } else {
      this.allowedPorts = null;
    }

    this.configError = configError;
  }

  /**
   * Builds a `TargetAddressJail` directly from verified policy ticket conditions.
   */
  static fromConditions(
    conditions?: PolicyTicketConditions,
    extraOptions?: Omit<TargetAddressJailOptions, 'allowedCidrs' | 'allowedPorts'>,
  ): TargetAddressJail {
    return new TargetAddressJail({
      ...extraOptions,
      allowedCidrs: conditions?.allowed_cidrs,
      allowedPorts: conditions?.allowed_ports,
    });
  }

  /**
   * Synchronously validates a literal IP address and port against the jail rules.
   */
  validateIp(ipStr: string, port: number): TargetAddressVerdict {
    if (this.configError) {
      return { ok: false, code: 'jail/invalid-config', reason: this.configError };
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, code: 'jail/invalid-port', reason: `Invalid target port: ${String(port)}` };
    }
    if (this.allowedPorts !== null && !isPortInRanges(port, this.allowedPorts)) {
      return { ok: false, code: 'jail/port-not-allowed', reason: `Target port ${port} is not allowed by policy` };
    }

    const parsed = normalizeIpAddress(ipStr);
    if (!parsed) {
      return { ok: false, code: 'jail/invalid-host', reason: `Invalid IP address: "${ipStr}"` };
    }

    const ipVerdict = this.checkParsedIp(parsed);
    if (ipVerdict) return ipVerdict;

    return {
      ok: true,
      host: ipStr,
      port,
      resolvedIp: parsed.canonical,
      family: parsed.family,
      resolvedIps: [parsed.canonical],
    };
  }

  /**
   * Validates `(host, port)` with DNS rebinding protection:
   * - If `host` is a literal IP, validates directly without DNS.
   * - If `host` is a hostname, resolves ALL records via `resolver(host)`, validates EVERY
   *   resolved IP against hard-blocked ranges and `allowedCidrs`, and returns the pinned
   *   validated IP so the caller connects directly to `resolvedIp` (never re-resolving).
   */
  async resolveAndValidate(host: string, port: number): Promise<TargetAddressVerdict> {
    if (this.configError) {
      return { ok: false, code: 'jail/invalid-config', reason: this.configError };
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, code: 'jail/invalid-port', reason: `Invalid target port: ${String(port)}` };
    }
    if (this.allowedPorts !== null && !isPortInRanges(port, this.allowedPorts)) {
      return { ok: false, code: 'jail/port-not-allowed', reason: `Target port ${port} is not allowed by policy` };
    }

    const trimmedHost = typeof host === 'string' ? host.trim() : '';
    if (!trimmedHost || trimmedHost.includes('\0') || trimmedHost.includes('%')) {
      return { ok: false, code: 'jail/invalid-host', reason: 'Target host is empty or contains illegal characters' };
    }

    // 1. Direct IP literal check (handles IPv4, IPv6, bracketed IPv6, IPv4-mapped IPv6)
    const unbracketed =
      trimmedHost.startsWith('[') && trimmedHost.endsWith(']')
        ? trimmedHost.slice(1, -1)
        : trimmedHost;
    const directIp = normalizeIpAddress(unbracketed);
    if (directIp) {
      const ipVerdict = this.checkParsedIp(directIp);
      if (ipVerdict) return ipVerdict;
      return {
        ok: true,
        host: trimmedHost,
        port,
        resolvedIp: directIp.canonical,
        family: directIp.family,
        resolvedIps: [directIp.canonical],
      };
    }

    // Reject malformed IP-like forms (e.g. brackets around non-IP, or node net.isIP mismatch)
    if (trimmedHost.startsWith('[') || trimmedHost.endsWith(']') || net.isIP(trimmedHost) !== 0) {
      return { ok: false, code: 'jail/invalid-host', reason: `Malformed IP literal: "${trimmedHost}"` };
    }

    // Reject non-hostname inputs (including numeric/octal/hex obfuscated IPv4 literals unless valid hostname)
    if (!isValidHostnameSyntax(trimmedHost)) {
      return { ok: false, code: 'jail/invalid-host', reason: `Invalid target hostname: "${trimmedHost}"` };
    }

    // 2. Resolve hostname once and validate EVERY returned IP address (DNS rebinding defense)
    let records: readonly DnsLookupAddress[];
    try {
      records = await this.resolver(trimmedHost);
    } catch (err) {
      return {
        ok: false,
        code: 'jail/dns-failed',
        reason: `DNS resolution failed for "${trimmedHost}": ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (!Array.isArray(records) || records.length === 0) {
      return {
        ok: false,
        code: 'jail/dns-failed',
        reason: `DNS resolution returned no addresses for "${trimmedHost}"`,
      };
    }

    const validated: ParsedIpAddress[] = [];
    for (const rec of records) {
      const parsed = normalizeIpAddress(rec.address);
      if (!parsed) {
        return {
          ok: false,
          code: 'jail/dns-failed',
          reason: `DNS resolver returned invalid IP "${String(rec.address)}" for "${trimmedHost}"`,
        };
      }
      const verdict = this.checkParsedIp(parsed);
      if (verdict) {
        return verdict;
      }
      validated.push(parsed);
    }

    const pinned = validated[0]!;
    return {
      ok: true,
      host: trimmedHost,
      port,
      resolvedIp: pinned.canonical,
      family: pinned.family,
      resolvedIps: validated.map((v) => v.canonical),
    };
  }

  private checkParsedIp(ip: ParsedIpAddress): TargetAddressVerdict | null {
    if (!this.allowDangerousRanges && isIpInParsedCidrs(ip, DEFAULT_BLOCKED_PARSED)) {
      return {
        ok: false,
        code: 'jail/ip-blocked',
        reason: `Target IP ${ip.canonical} is inside a hard-blocked link-local/metadata/special range`,
      };
    }
    if (!isIpInParsedCidrs(ip, this.allowedCidrs)) {
      return {
        ok: false,
        code: 'jail/ip-not-allowed',
        reason: `Target IP ${ip.canonical} is outside allowed CIDRs`,
      };
    }
    return null;
  }
}

export function createTargetAddressJail(options?: TargetAddressJailOptions): TargetAddressJail {
  return new TargetAddressJail(options);
}
