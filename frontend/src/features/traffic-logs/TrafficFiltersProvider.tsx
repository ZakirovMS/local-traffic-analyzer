import { useMemo, useState } from "react";

import type { ReactNode } from "react";

import { trafficLogs } from "./mockData";
import { filterTrafficLogs } from "./trafficLogUtils";
import { TrafficFiltersContext } from "./trafficFiltersContext";

import type { TrafficFilters } from "./types";

const DEFAULT_FILTERS: TrafficFilters = {
  protocol: "all",
  connectionState: "all",
  from: "",
  to: "",
};

interface TrafficFiltersProviderProps {
  children: ReactNode;
}

export function TrafficFiltersProvider({
  children,
}: TrafficFiltersProviderProps) {
  const [filters, setFilters] = useState<TrafficFilters>(DEFAULT_FILTERS);

  const filteredLogs = useMemo(
    () => filterTrafficLogs(trafficLogs, filters),
    [filters],
  );

  const connectionStates = useMemo(
    () => Array.from(new Set(trafficLogs.map((log) => log.conn_state))).sort(),
    [],
  );

  function setFilter<K extends keyof TrafficFilters>(
    key: K,
    value: TrafficFilters[K],
  ) {
    setFilters(
      (previous) =>
        ({
          ...previous,
          [key]: value,
        }) as TrafficFilters,
    );
  }

  function resetFilters() {
    setFilters(DEFAULT_FILTERS);
  }

  return (
    <TrafficFiltersContext.Provider
      value={{
        filters,
        filteredLogs,
        connectionStates,
        setFilter,
        resetFilters,
      }}
    >
      {children}
    </TrafficFiltersContext.Provider>
  );
}
