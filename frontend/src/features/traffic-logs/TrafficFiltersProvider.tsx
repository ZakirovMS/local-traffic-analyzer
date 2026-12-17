import { useEffect, useMemo, useState } from "react";

import type { ReactNode } from "react";

import { filterTrafficLogs } from "./trafficLogUtils";
import { TrafficFiltersContext } from "./trafficFiltersContext";

import type { TrafficFilters, TrafficLog } from "./types";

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
  const [logs, setLogs] = useState<TrafficLog[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [filters, setFilters] = useState<TrafficFilters>(DEFAULT_FILTERS);

  useEffect(() => {
    const controller = new AbortController();

    async function loadLogs() {
      try {
        const response = await fetch("/api/v1/logs", {
          signal: controller.signal,
          cache: "no-store",
        });

        if (!response.ok) {
          throw new Error(`Failed to load logs: HTTP ${response.status}`);
        }

        const data: unknown = await response.json();

        if (!Array.isArray(data)) {
          throw new Error("Invalid API response: expected an array");
        }

        setLogs(data as TrafficLog[]);
        setError(null);
      } catch (error) {
        if (controller.signal.aborted) return;

        setError(error instanceof Error ? error.message : "Unknown error");
      } finally {
        if (!controller.signal.aborted) {
          setIsLoading(false);
        }
      }
    }

    void loadLogs();

    const intervalId = setInterval(() => {
      void loadLogs();
    }, 1000);

    return () => {
      clearInterval(intervalId);
      controller.abort();
    };
  }, []);

  const filteredLogs = useMemo(
    () => filterTrafficLogs(logs, filters),
    [logs, filters],
  );

  const connectionStates = useMemo(
    () => Array.from(new Set(logs.map((log) => log.conn_state))).sort(),
    [logs],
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
        isLoading,
        error,
      }}
    >
      {children}
    </TrafficFiltersContext.Provider>
  );
}
