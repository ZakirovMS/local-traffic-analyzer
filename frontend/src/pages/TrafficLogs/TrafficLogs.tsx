import { useMemo, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  FilterX,
  Search,
} from 'lucide-react'

import { trafficLogs } from '../../features/traffic-logs/mockData'
import type {
  SortDirection,
  SortKey,
  TrafficLog,
} from '../../features/traffic-logs/types'

const columns: { key: SortKey; label: string }[] = [
  { key: 'first_packet_timestamp', label: 'First packet timestamp' },
  { key: 'last_packet_timestamp', label: 'Last packet timestamp' },
  { key: 'resp_port', label: 'Response port' },
  { key: 'proto', label: 'Protocol' },
  { key: 'conn_state', label: 'Connection state' },
  { key: 'orig_pkts', label: 'Original packets' },
  { key: 'orig_ip_bytes', label: 'Original IP bytes' },
  { key: 'resp_ip_bytes', label: 'Response IP bytes' },
  { key: 'malicious_probability', label: 'Malicious probability' },
  { key: 'benign_probability', label: 'Benign probability' },
]

const numberFormatter = new Intl.NumberFormat('en-US')

function formatTimestamp(value: string) {
  return value.replace('T', ' ').replace('Z', ' UTC')
}

function formatCell(log: TrafficLog, key: SortKey): string {
  const value = log[key]

  switch (key) {
    case 'first_packet_timestamp':
    case 'last_packet_timestamp':
      return formatTimestamp(value as string)

    case 'orig_pkts':
    case 'orig_ip_bytes':
    case 'resp_ip_bytes':
    case 'resp_port':
      return numberFormatter.format(value as number)

    case 'malicious_probability':
    case 'benign_probability':
      return `${((value as number) * 100).toFixed(1)}%`

    default:
      return String(value)
  }
}

function TrafficLogs() {
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState('all')
  const [connectionState, setConnectionState] = useState('all')
  const [minProbability, setMinProbability] = useState('')
  const [maxProbability, setMaxProbability] = useState('')

  const [sortKey, setSortKey] = useState<SortKey>(
    'first_packet_timestamp',
  )
  const [sortDirection, setSortDirection] =
    useState<SortDirection>('desc')

  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(8)

  const connectionStates = useMemo(
    () =>
      Array.from(new Set(trafficLogs.map((log) => log.conn_state))).sort(),
    [],
  )

  const filteredLogs = useMemo(() => {
    const query = search.trim().toLowerCase()

    return trafficLogs.filter((log) => {
      const matchesSearch =
        query === '' ||
        Object.values(log).some((value) =>
          String(value).toLowerCase().includes(query),
        )

      const matchesProtocol =
        protocol === 'all' || log.proto === protocol

      const matchesConnectionState =
        connectionState === 'all' ||
        log.conn_state === connectionState

      const matchesMinProbability =
        minProbability === '' ||
        log.malicious_probability >= Number(minProbability) / 100

      const matchesMaxProbability =
        maxProbability === '' ||
        log.malicious_probability <= Number(maxProbability) / 100

      return (
        matchesSearch &&
        matchesProtocol &&
        matchesConnectionState &&
        matchesMinProbability &&
        matchesMaxProbability
      )
    })
  }, [
    search,
    protocol,
    connectionState,
    minProbability,
    maxProbability,
  ])

  const sortedLogs = useMemo(() => {
    return [...filteredLogs].sort((a, b) => {
      const firstValue = a[sortKey]
      const secondValue = b[sortKey]

      let comparison: number

      if (
        typeof firstValue === 'number' &&
        typeof secondValue === 'number'
      ) {
        comparison = firstValue - secondValue
      } else {
        comparison = String(firstValue).localeCompare(
          String(secondValue),
          undefined,
          { numeric: true },
        )
      }

      return sortDirection === 'asc' ? comparison : -comparison
    })
  }, [filteredLogs, sortKey, sortDirection])

  const totalPages = Math.max(
    1,
    Math.ceil(sortedLogs.length / pageSize),
  )

  const displayedPage = Math.min(currentPage, totalPages)

  const paginatedLogs = sortedLogs.slice(
    (displayedPage - 1) * pageSize,
    displayedPage * pageSize,
  )

  const firstItem =
    sortedLogs.length === 0
      ? 0
      : (displayedPage - 1) * pageSize + 1

  const lastItem = Math.min(
    displayedPage * pageSize,
    sortedLogs.length,
  )

  function handleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDirection((previous) =>
        previous === 'asc' ? 'desc' : 'asc',
      )
    } else {
      setSortKey(key)
      setSortDirection(
        key === 'first_packet_timestamp' ||
          key === 'last_packet_timestamp'
          ? 'desc'
          : 'asc',
      )
    }
  }

  function resetFilters() {
    setSearch('')
    setProtocol('all')
    setConnectionState('all')
    setMinProbability('')
    setMaxProbability('')
    setCurrentPage(1)
  }

  return (
    <div className="traffic-logs-page">
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">NETWORK MONITORING</span>
          <h1>Traffic Logs</h1>
          <p>
            Browse and filter captured network traffic feature groups.
          </p>
        </div>

        <div className="logs-total">
          <span className="status-dot" />
          {filteredLogs.length} groups found
        </div>
      </div>

      <section className="logs-filters">
        <div className="logs-search">
          <Search size={18} />
          <input
            type="search"
            placeholder="Search logs..."
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
              setCurrentPage(1)
            }}
          />
        </div>

        <div className="filters-grid">
          <label className="filter-field">
            <span>Protocol</span>
            <select
              value={protocol}
              onChange={(event) => {
                setProtocol(event.target.value)
                setCurrentPage(1)
              }}
            >
              <option value="all">All protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
            </select>
          </label>

          <label className="filter-field">
            <span>Connection state</span>
            <select
              value={connectionState}
              onChange={(event) => {
                setConnectionState(event.target.value)
                setCurrentPage(1)
              }}
            >
              <option value="all">All states</option>

              {connectionStates.map((state) => (
                <option key={state} value={state}>
                  {state}
                </option>
              ))}
            </select>
          </label>

          <label className="filter-field">
            <span>Min. malicious probability (%)</span>
            <input
              type="number"
              min="0"
              max="100"
              step="1"
              placeholder="0"
              value={minProbability}
              onChange={(event) => {
                setMinProbability(event.target.value)
                setCurrentPage(1)
              }}
            />
          </label>

          <label className="filter-field">
            <span>Max. malicious probability (%)</span>
            <input
              type="number"
              min="0"
              max="100"
              step="1"
              placeholder="100"
              value={maxProbability}
              onChange={(event) => {
                setMaxProbability(event.target.value)
                setCurrentPage(1)
              }}
            />
          </label>

          <button
            className="reset-filters"
            type="button"
            onClick={resetFilters}
          >
            <FilterX size={16} />
            Reset filters
          </button>
        </div>
      </section>

      <section className="logs-table-panel">
        <div className="logs-table-header">
          <div>
            <h3>Traffic records</h3>
            <p>
              Showing {firstItem}–{lastItem} of {sortedLogs.length} groups
            </p>
          </div>

          <label className="page-size-control">
            <span>Rows per page</span>
            <select
              value={pageSize}
              onChange={(event) => {
                setPageSize(Number(event.target.value))
                setCurrentPage(1)
              }}
            >
              <option value={8}>8</option>
              <option value={12}>12</option>
              <option value={20}>20</option>
            </select>
          </label>
        </div>

        <div className="logs-table-scroll">
          <table className="logs-table">
            <thead>
              <tr>
                {columns.map((column) => (
                  <th
                    key={column.key}
                    aria-sort={
                      sortKey === column.key
                        ? sortDirection === 'asc'
                          ? 'ascending'
                          : 'descending'
                        : 'none'
                    }
                  >
                    <button
                      type="button"
                      className="sort-button"
                      onClick={() => handleSort(column.key)}
                    >
                      {column.label}

                      {sortKey === column.key ? (
                        sortDirection === 'asc' ? (
                          <ArrowUp size={14} />
                        ) : (
                          <ArrowDown size={14} />
                        )
                      ) : (
                        <ArrowUpDown size={14} />
                      )}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>

            <tbody>
              {paginatedLogs.map((log, index) => (
                <tr
                  key={`${log.first_packet_timestamp}-${log.last_packet_timestamp}-${log.resp_port}-${index}`}
                >
                  {columns.map((column) => {
                    const value = log[column.key]

                    if (column.key === 'proto') {
                      return (
                        <td key={column.key}>
                          <span
                            className={`protocol-badge ${log.proto.toLowerCase()}`}
                          >
                            {log.proto}
                          </span>
                        </td>
                      )
                    }

                    if (column.key === 'conn_state') {
                      return (
                        <td key={column.key}>
                          <span className="state-badge">
                            {log.conn_state}
                          </span>
                        </td>
                      )
                    }

                    if (
                      column.key === 'malicious_probability' ||
                      column.key === 'benign_probability'
                    ) {
                      const isMalicious =
                        column.key === 'malicious_probability'

                      return (
                        <td key={column.key}>
                          <span
                            className={`probability-value ${
                              isMalicious
                                ? log.malicious_probability >= 0.5
                                  ? 'high-risk'
                                  : 'low-risk'
                                : 'benign-value'
                            }`}
                          >
                            {formatCell(log, column.key)}
                          </span>
                        </td>
                      )
                    }

                    return (
                      <td
                        key={column.key}
                        className={
                          column.key.includes('timestamp')
                            ? 'timestamp-cell'
                            : ''
                        }
                        title={String(value)}
                      >
                        {formatCell(log, column.key)}
                      </td>
                    )
                  })}
                </tr>
              ))}

              {paginatedLogs.length === 0 && (
                <tr>
                  <td colSpan={columns.length}>
                    <div className="empty-logs">
                      <Search size={28} />
                      <strong>No records found</strong>
                      <span>
                        Try changing your search query or filters.
                      </span>
                      <button
                        type="button"
                        onClick={resetFilters}
                      >
                        Clear filters
                      </button>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="logs-pagination">
          <span>
            Page {displayedPage} of {totalPages}
          </span>

          <div className="pagination-buttons">
            <button
              type="button"
              aria-label="Previous page"
              disabled={displayedPage <= 1}
              onClick={() =>
                setCurrentPage((page) => Math.max(1, page - 1))
              }
            >
              <ChevronLeft size={17} />
            </button>

            <button
              type="button"
              aria-label="Next page"
              disabled={displayedPage >= totalPages}
              onClick={() =>
                setCurrentPage((page) =>
                  Math.min(totalPages, page + 1),
                )
              }
            >
              <ChevronRight size={17} />
            </button>
          </div>
        </div>
      </section>

      <div className="demo-notice">
        <span className="status-dot" />
        <span>
          Displaying fictional mock data. Probability filters use values
          from 0 to 100%.
        </span>
      </div>
    </div>
  )
}

export default TrafficLogs
