import { createContext } from "react";

import type { TrafficFilters, TrafficLog } from "./types";

export interface TrafficFiltersContextValue {
  filters: TrafficFilters;
  filteredLogs: TrafficLog[];
  connectionStates: string[];

  isLoading: boolean;
  error: string | null;

  setFilter: <K extends keyof TrafficFilters>(
    key: K,
    value: TrafficFilters[K],
  ) => void;

  resetFilters: () => void;
}

export const TrafficFiltersContext =
  createContext<TrafficFiltersContextValue | null>(null);
