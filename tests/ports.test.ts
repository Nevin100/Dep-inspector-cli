import { describe, expect, it } from "vitest";
import { parsePortLine, parsePortsOutput, portWarning } from "../src/commands/scan-ports.js";

// D5 regression: exposure is decided from the LOCAL address column only.
// Every IPv4 `ss` line has peer 0.0.0.0:*, so the old
// line.includes("0.0.0.0") check flagged even loopback-bound databases.

const SS_LOOPBACK_PG =
  "tcp   LISTEN 0      4096       127.0.0.1:5432       0.0.0.0:*   users:((\"postgres\",pid=1,fd=5))";
const SS_WILDCARD_REDIS =
  "tcp   LISTEN 0      4096         0.0.0.0:6379       0.0.0.0:*   users:((\"redis\",pid=2,fd=6))";
const SS_IPV6_WILDCARD =
  "tcp   LISTEN 0      4096            [::]:8080          [::]:*   users:((\"node\",pid=3,fd=7))";
const SS_LOOPBACK_APP =
  "tcp   LISTEN 0      4096       127.0.0.1:3000       0.0.0.0:*   users:((\"node\",pid=4,fd=8))";

const NETSTAT_LINUX_LOOPBACK =
  "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN      1234/postgres";
const NETSTAT_LINUX_WILDCARD =
  "tcp        0      0 0.0.0.0:6379            0.0.0.0:*               LISTEN      1235/redis-server";

const NETSTAT_WIN_LOOPBACK = "  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       1234";
const NETSTAT_WIN_WILDCARD = "  TCP    0.0.0.0:6379           0.0.0.0:0              LISTENING       1235";
const NETSTAT_WIN_UDP = "  UDP    0.0.0.0:53             *:*                                    1236";

describe("parsePortLine (D5)", () => {
  it("ss: 127.0.0.1:5432 is NOT exposed", () => {
    const p = parsePortLine(SS_LOOPBACK_PG);
    expect(p).not.toBeNull();
    expect(p!.port).toBe(5432);
    expect(p!.host).toBe("127.0.0.1");
    expect(p!.exposed).toBe(false);
  });

  it("ss: 0.0.0.0:6379 IS exposed", () => {
    const p = parsePortLine(SS_WILDCARD_REDIS);
    expect(p).not.toBeNull();
    expect(p!.port).toBe(6379);
    expect(p!.exposed).toBe(true);
  });

  it("ss: [::]:8080 IS exposed", () => {
    const p = parsePortLine(SS_IPV6_WILDCARD);
    expect(p).not.toBeNull();
    expect(p!.port).toBe(8080);
    expect(p!.exposed).toBe(true);
  });

  it("ss: 127.0.0.1:3000 is NOT exposed", () => {
    expect(parsePortLine(SS_LOOPBACK_APP)!.exposed).toBe(false);
  });

  it("Linux netstat: loopback PG not exposed, wildcard redis exposed", () => {
    expect(parsePortLine(NETSTAT_LINUX_LOOPBACK)!.exposed).toBe(false);
    expect(parsePortLine(NETSTAT_LINUX_WILDCARD)!.exposed).toBe(true);
    expect(parsePortLine(NETSTAT_LINUX_WILDCARD)!.process).toBe("1235/redis-server");
  });

  it("Windows netstat -ano: loopback not exposed, wildcard exposed, UDP parsed", () => {
    expect(parsePortLine(NETSTAT_WIN_LOOPBACK)!.exposed).toBe(false);
    expect(parsePortLine(NETSTAT_WIN_WILDCARD)!.exposed).toBe(true);
    expect(parsePortLine(NETSTAT_WIN_WILDCARD)!.process).toBe("1235");
    const udp = parsePortLine(NETSTAT_WIN_UDP);
    expect(udp).not.toBeNull();
    expect(udp!.port).toBe(53);
    expect(udp!.exposed).toBe(true);
  });

  it("headers and junk lines return null", () => {
    expect(parsePortLine("Netid State Recv-Q Send-Q Local Address:Port")).toBeNull();
    expect(parsePortLine("Proto  Local Address          Foreign Address        State")).toBeNull();
    expect(parsePortLine("")).toBeNull();
  });
});

describe("portWarning", () => {
  it("suspicious + exposed => warning; loopback => none", () => {
    expect(portWarning(6379, true)).toMatch(/publicly exposed/);
    expect(portWarning(6379, false)).toBeUndefined();
    expect(portWarning(5432, true)).toMatch(/publicly exposed/);
    expect(portWarning(3000, true)).toBeUndefined();
  });
});

describe("parsePortsOutput", () => {
  it("dedupes by port and keeps the exposed record on conflict", () => {
    const out = [SS_LOOPBACK_PG, SS_WILDCARD_REDIS, SS_LOOPBACK_PG].join("\n");
    const ports = parsePortsOutput(out);
    expect(ports.map((p) => p.port).sort()).toEqual([5432, 6379]);
    expect(ports.find((p) => p.port === 5432)!.exposed).toBe(false);
    expect(ports.find((p) => p.port === 6379)!.exposed).toBe(true);
  });
});