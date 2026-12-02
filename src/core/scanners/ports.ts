import { spawnSync } from "child_process";
import type { Finding, ScanContext, ScanResult } from "../types.js";
import { makeFinding } from "../types.js";
import { rule } from "../rules.js";

const SUSPICIOUS_PORTS = [21, 23, 25, 445, 1433, 3306, 5432, 6379, 27017]; // ftp, telnet, smtp, smb, mssql, mysql, pg, redis, mongo

export interface ParsedPort {
  port: number;
  host: string;
  exposed: boolean;
  process: string;
}

// Warning text for a suspicious port that is bound to a wildcard address.
// Loopback-bound databases are fine and produce no warning.
export function portWarning(port: number, exposed: boolean): string | undefined {
  if (SUSPICIOUS_PORTS.includes(port) && exposed) {
    return `Port ${port} is publicly exposed — restrict to localhost`;
  }
  return undefined;
}

function splitHostPort(token: string): { host: string; port: number } | null {
  const m = token.match(/^(.*):(\d+)$/);
  if (!m) return null;
  const host = (m[1] ?? "").replace(/^\[|\]$/g, "");
  const port = parseInt(m[2] ?? "0", 10);
  if (!host || !port) return null;
  return { host, port };
}

function isWildcardHost(host: string): boolean {
  return host === "0.0.0.0" || host === "*" || host === "::";
}

// Parse one socket-listing line from `ss`, Linux `netstat -tulnp`,
// or Windows `netstat -ano`. Returns null for headers / unparsable lines.
//
// D5: exposure is decided from the LOCAL address column only. The old code
// used line.includes("0.0.0.0"), which is true for every IPv4 `ss` line
// because the PEER column is always 0.0.0.0:* — so a DB bound to
// 127.0.0.1 was wrongly reported as publicly exposed.
export function parsePortLine(line: string): ParsedPort | null {
  const tokens = line.trim().split(/\s+/);
  if (tokens.length < 2) return null;
  const proto = (tokens[0] ?? "").toLowerCase();
  if (!["tcp", "tcp6", "udp", "udp6"].includes(proto)) return null;

  let localToken: string | undefined;
  let process = "unknown";

  const stateToken = tokens[3] ?? "";
  const isWindowsState =
    /^(LISTENING|ESTABLISHED|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECEIVED|LAST_ACK|FIN_WAIT_1|FIN_WAIT_2|CLOSING|CLOSED)$/.test(
      stateToken
    );

  if (isWindowsState) {
    // Windows netstat -ano (TCP): Proto LocalAddress ForeignAddress State PID
    localToken = tokens[1];
    process = tokens[4] ?? "unknown";
  } else if (tokens.length === 4 && /^\d+$/.test(tokens[3] ?? "") && proto.startsWith("udp")) {
    // Windows netstat -ano (UDP): Proto LocalAddress ForeignAddress PID
    localToken = tokens[1];
    process = tokens[3] ?? "unknown";
  } else if (/^\d+$/.test(tokens[1] ?? "")) {
    // Linux netstat -tulnp: Proto Recv-Q Send-Q LocalAddress ForeignAddress State PID/Program
    localToken = tokens[3];
    process = tokens[tokens.length - 1] ?? "unknown";
  } else {
    // ss: Netid State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port [Process]
    localToken = tokens[4];
    process = tokens[tokens.length - 1] ?? "unknown";
  }

  if (!localToken) return null;
  const hp = splitHostPort(localToken);
  if (!hp) return null;
  return { port: hp.port, host: hp.host, exposed: isWildcardHost(hp.host), process };
}

export function parsePortsOutput(output: string): ParsedPort[] {
  const byPort = new Map<number, ParsedPort>();
  for (const line of output.split("\n")) {
    const parsed = parsePortLine(line);
    if (!parsed) continue;
    const existing = byPort.get(parsed.port);
    // TCP/UDP or v4/v6 duplicates: keep the first, unless a later line
    // shows the same port exposed on a wildcard address.
    if (!existing || (!existing.exposed && parsed.exposed)) {
      byPort.set(parsed.port, parsed);
    }
  }
  return [...byPort.values()];
}

// Argument arrays only — no shell, no string-built commands.
function readSocketList(): string {
  if (process.platform === "win32") {
    const r = spawnSync("netstat", ["-ano"], { encoding: "utf-8", timeout: 10000 });
    return r.status === 0 ? r.stdout : "";
  }
  const ss = spawnSync("ss", ["-tulnp"], { encoding: "utf-8", timeout: 10000 });
  if (ss.status === 0 && ss.stdout) return ss.stdout;
  const ns = spawnSync("netstat", ["-tulnp"], { encoding: "utf-8", timeout: 10000 });
  return ns.status === 0 ? ns.stdout : "";
}

export async function runPorts(_ctx: ScanContext): Promise<ScanResult> {
  const started = Date.now();
  const ports = parsePortsOutput(readSocketList());
  const findings: Finding[] = [];
  for (const p of ports) {
    const warning = portWarning(p.port, p.exposed);
    if (!warning) continue;
    const def = rule("port-publicly-exposed");
    findings.push(
      makeFinding({
        ruleId: "port-publicly-exposed",
        scanner: "ports",
        severity: def.severity,
        message: warning,
        fix: def.fix,
        meta: { port: p.port, host: p.host, process: p.process },
      })
    );
  }
  return {
    scanner: "ports",
    findings,
    durationMs: Date.now() - started,
    // The terminal renderer needs the full port list (including [OK]
    // lines); only warnings are findings.
    data: { ports },
  };
}
