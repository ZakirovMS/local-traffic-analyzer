import { useContext } from "react";

import { TrafficFiltersContext } from "./trafficFiltersContext";

export function useTrafficFilters() {
  const context = useContext(TrafficFiltersContext);

  if (!context) {
    throw new Error(
      "useTrafficFilters must be used inside TrafficFiltersProvider",
    );
  }

  return context;
}
