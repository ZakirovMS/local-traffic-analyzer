import { describe, expect, it } from "vitest";

import { filterTrafficLogs } from "./trafficLogUtils";

import type { TrafficFilters, TrafficLog } from "./types";

const createLog = (overrides: Partial<TrafficLog> = {}): TrafficLog => ({
  first_packet_timestamp: "2025-01-01T10:00:00.000Z",
  last_packet_timestamp: "2025-01-01T10:00:05.000Z",
  resp_port: 443,
  proto: "TCP",
  conn_state: "SF",
  orig_pkts: 10,
  orig_ip_bytes: 1200,
  resp_ip_bytes: 2400,
  malicious_probability: 0.1,
  benign_probability: 0.9,
  ...overrides,
});

const defaultFilters: TrafficFilters = {
  protocol: "all",
  connectionState: "all",
  from: "",
  to: "",
};

describe("filterTrafficLogs", () => {
  const logs = [
    createLog({ proto: "TCP", conn_state: "SF" }),
    createLog({ proto: "UDP", conn_state: "S0" }),
    createLog({ proto: "TCP", conn_state: "S0" }),
  ];

  it("returns all logs when no filters are applied", () => {
    expect(filterTrafficLogs(logs, defaultFilters)).toEqual(logs);
  });

  it("filters logs by protocol", () => {
    const filters = {
      ...defaultFilters,
      protocol: "TCP" as const,
    };

    const result = filterTrafficLogs(logs, filters);

    expect(result).toHaveLength(2);
    expect(result.every((log) => log.proto === "TCP")).toBe(true);
  });

  it("filters logs by connection state", () => {
    const filters = {
      ...defaultFilters,
      connectionState: "S0",
    };

    const result = filterTrafficLogs(logs, filters);

    expect(result).toHaveLength(2);
    expect(result.every((log) => log.conn_state === "S0")).toBe(true);
  });

  it("combines protocol and connection state filters", () => {
    const filters = {
      ...defaultFilters,
      protocol: "TCP" as const,
      connectionState: "S0",
    };

    const result = filterTrafficLogs(logs, filters);

    expect(result).toHaveLength(1);
    expect(result[0].proto).toBe("TCP");
    expect(result[0].conn_state).toBe("S0");
  });

  it("filters logs by date range", () => {
    const dateLogs = [
      createLog({
        first_packet_timestamp: "2025-01-01T09:59:59.999Z",
      }),
      createLog({
        first_packet_timestamp: "2025-01-01T10:00:30.000Z",
      }),
      createLog({
        first_packet_timestamp: "2025-01-01T10:01:00.000Z",
      }),
    ];

    const filters = {
      ...defaultFilters,
      from: "2025-01-01T10:00:00.000Z",
      to: "2025-01-01T10:00:00.000Z",
    };

    const result = filterTrafficLogs(dateLogs, filters);

    expect(result).toHaveLength(1);
    expect(result[0].first_packet_timestamp).toBe("2025-01-01T10:00:30.000Z");
  });

  it("returns an empty array for an invalid date", () => {
    const filters = {
      ...defaultFilters,
      from: "invalid-date",
    };

    expect(filterTrafficLogs(logs, filters)).toEqual([]);
  });

  it("returns an empty array when the date range is reversed", () => {
    const filters = {
      ...defaultFilters,
      from: "2025-01-02T00:00:00.000Z",
      to: "2025-01-01T00:00:00.000Z",
    };

    expect(filterTrafficLogs(logs, filters)).toEqual([]);
  });
});
