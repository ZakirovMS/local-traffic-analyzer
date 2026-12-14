import { FilterX } from 'lucide-react'
import { useTrafficFilters } from '../../features/traffic-logs/useTrafficFilters'

function GlobalFilters() {
  const {
    filters,
    connectionStates,
    filteredLogs,
    setFilter,
    resetFilters,
  } = useTrafficFilters()

  return (
    <section className="global-filters">
      <div className="global-filters-heading">
        <div>
          <strong>Global filters</strong>
          <span>
            Applied across all dashboard pages
          </span>
        </div>

        <span className="global-results">
          {filteredLogs.length} groups
        </span>
      </div>

      <div className="global-filters-controls">
        <label>
          <span>Protocol</span>
          <select
            value={filters.protocol}
            onChange={(event) =>
              setFilter(
                'protocol',
                event.target.value as 'all' | 'TCP' | 'UDP',
              )
            }
          >
            <option value="all">All protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
        </label>

        <label>
          <span>Connection state</span>
          <select
            value={filters.connectionState}
            onChange={(event) =>
              setFilter('connectionState', event.target.value)
            }
          >
            <option value="all">All states</option>

            {connectionStates.map((state) => (
              <option key={state} value={state}>
                {state}
              </option>
            ))}
          </select>
        </label>

        <label>
          <span>First packet from</span>
          <input
            type="datetime-local"
            value={filters.from}
            max={filters.to || undefined}
            onChange={(event) =>
              setFilter('from', event.target.value)
            }
          />
        </label>

        <label>
          <span>First packet to</span>
          <input
            type="datetime-local"
            value={filters.to}
            min={filters.from || undefined}
            onChange={(event) =>
              setFilter('to', event.target.value)
            }
          />
        </label>

        <button
          type="button"
          className="reset-filters"
          onClick={resetFilters}
        >
          <FilterX size={16} />
          Reset
        </button>
      </div>
    </section>
  )
}

export default GlobalFilters
