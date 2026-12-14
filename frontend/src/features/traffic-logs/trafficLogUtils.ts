import type { TrafficFilters, TrafficLog } from "./types";

export function filterTrafficLogs(
  logs: TrafficLog[],
  filters: TrafficFilters,
): TrafficLog[] {
  const from = filters.from ? new Date(filters.from).getTime() : null;

  // Include the entire selected minute.
  const to = filters.to ? new Date(filters.to).getTime() + 59_999 : null;

  // Invalid or reversed date range.
  if (
    (from !== null && Number.isNaN(from)) ||
    (to !== null && Number.isNaN(to)) ||
    (from !== null && to !== null && from > to)
  ) {
    return [];
  }

  return logs.filter((log) => {
    const timestamp = Date.parse(log.first_packet_timestamp);

    const matchesProtocol =
      filters.protocol === "all" || log.proto === filters.protocol;

    const matchesState =
      filters.connectionState === "all" ||
      log.conn_state === filters.connectionState;

    const matchesFrom = from === null || timestamp >= from;

    const matchesTo = to === null || timestamp <= to;

    return matchesProtocol && matchesState && matchesFrom && matchesTo;
  });
}
