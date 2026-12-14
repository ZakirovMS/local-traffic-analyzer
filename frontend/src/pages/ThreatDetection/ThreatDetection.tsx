import { useEffect, useMemo, useState } from "react";

import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Database,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";

import { useTrafficFilters } from "../../features/traffic-logs/useTrafficFilters";

import type { TrafficLog } from "../../features/traffic-logs/types";

// Risk levels are frontend classifications, not ML model classes.
type Severity = "critical" | "high" | "elevated" | "low";
type SeverityFilter = "all" | Severity;
type SortDirection = "asc" | "desc";

const PAGE_SIZE = 8;
const DEFAULT_THRESHOLD = 50;

function getSeverity(probability: number): Severity {
  if (probability >= 0.8) return "critical";
  if (probability >= 0.6) return "high";
  if (probability >= 0.4) return "elevated";

  return "low";
}

function formatNumber(value: number) {
  return new Intl.NumberFormat("en-US").format(value);
}

function formatTimestamp(value: string) {
  return value.replace("T", " ").replace("Z", " UTC");
}

function formatProbability(value: number) {
  return `${(value * 100).toFixed(1)}%`;
}

function formatBytes(value: number) {
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(2)} MB`;
  }

  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(2)} KB`;
  }

  return `${value} B`;
}

function getDuration(log: TrafficLog) {
  return (
    (Date.parse(log.last_packet_timestamp) -
      Date.parse(log.first_packet_timestamp)) /
    1000
  );
}

function ThreatDetection() {
  // Shared filters used across all dashboard pages.
  const { filteredLogs: sharedLogs, resetFilters: resetGlobalFilters } =
    useTrafficFilters();

  // Local page state.
  const [threshold, setThreshold] = useState(DEFAULT_THRESHOLD);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [sortDirection, setSortDirection] = useState<SortDirection>("desc");

  const [currentPage, setCurrentPage] = useState(1);
  const [selectedLog, setSelectedLog] = useState<TrafficLog | null>(null);

  // Close the details dialog with Escape.
  useEffect(() => {
    if (!selectedLog) return;

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setSelectedLog(null);
      }
    }

    window.addEventListener("keydown", handleKeyDown);

    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [selectedLog]);

  // Apply the detection threshold to globally filtered records.
  const detectedLogs = useMemo(
    () =>
      sharedLogs.filter((log) => log.malicious_probability >= threshold / 100),
    [sharedLogs, threshold],
  );

  // Summary metrics.
  const criticalCount = detectedLogs.filter(
    (log) => getSeverity(log.malicious_probability) === "critical",
  ).length;

  const highCount = detectedLogs.filter(
    (log) => getSeverity(log.malicious_probability) === "high",
  ).length;

  const averageProbability =
    detectedLogs.length > 0
      ? detectedLogs.reduce((sum, log) => sum + log.malicious_probability, 0) /
        detectedLogs.length
      : 0;

  // Local search and severity filter.
  const filteredLogs = useMemo(() => {
    const query = search.trim().toLowerCase();

    return detectedLogs.filter((log) => {
      const matchesSearch =
        query === "" ||
        Object.values(log).some((value) =>
          String(value).toLowerCase().includes(query),
        );

      const matchesSeverity =
        severity === "all" ||
        getSeverity(log.malicious_probability) === severity;

      return matchesSearch && matchesSeverity;
    });
  }, [detectedLogs, search, severity]);

  // Sort by malicious probability.
  const sortedLogs = useMemo(
    () =>
      [...filteredLogs].sort((a, b) =>
        sortDirection === "desc"
          ? b.malicious_probability - a.malicious_probability
          : a.malicious_probability - b.malicious_probability,
      ),
    [filteredLogs, sortDirection],
  );

  // Pagination.
  const totalPages = Math.max(1, Math.ceil(sortedLogs.length / PAGE_SIZE));

  const displayedPage = Math.min(currentPage, totalPages);

  const paginatedLogs = sortedLogs.slice(
    (displayedPage - 1) * PAGE_SIZE,
    displayedPage * PAGE_SIZE,
  );

  const firstItem =
    sortedLogs.length === 0 ? 0 : (displayedPage - 1) * PAGE_SIZE + 1;

  const lastItem = Math.min(displayedPage * PAGE_SIZE, sortedLogs.length);

  // Statistic cards.
  const stats = [
    {
      title: "Detected groups",
      value: formatNumber(detectedLogs.length),
      description: `Malicious probability ≥ ${threshold}%`,
      icon: Database,
      color: "blue",
    },
    {
      title: "Critical risk",
      value: formatNumber(criticalCount),
      description: "Malicious probability ≥ 80%",
      icon: ShieldAlert,
      color: "red",
    },
    {
      title: "High risk",
      value: formatNumber(highCount),
      description: "Malicious probability 60–80%",
      icon: AlertTriangle,
      color: "purple",
    },
    {
      title: "Average probability",
      value: formatProbability(averageProbability),
      description: "Across detected groups",
      icon: Activity,
      color: "green",
    },
  ];

  // Reset local and global filters.
  function resetAllFilters() {
    setSearch("");
    setSeverity("all");
    setThreshold(DEFAULT_THRESHOLD);
    setCurrentPage(1);

    resetGlobalFilters();
  }

  function handleThresholdChange(value: number) {
    setThreshold(value);
    setCurrentPage(1);
  }

  function handleSearch(value: string) {
    setSearch(value);
    setCurrentPage(1);
  }

  function handleSeverityChange(value: SeverityFilter) {
    setSeverity(value);
    setCurrentPage(1);
  }

  function toggleSortDirection() {
    setSortDirection((previous) => (previous === "desc" ? "asc" : "desc"));
  }

  return (
    <div className="threat-page">
      {/* Page heading */}

      <div className="page-heading">
        <div>
          <span className="page-eyebrow">SECURITY MONITORING</span>
          <h1>Threat Detection</h1>
          <p>
            Identify and investigate groups with high malicious probability.
          </p>
        </div>

        <div className="threat-status">
          <span className="status-dot" />
          Mock dataset
        </div>
      </div>

      {/* Summary cards */}

      <section className="stats-grid">
        {stats.map((stat) => {
          const Icon = stat.icon;

          return (
            <article className="stat-card" key={stat.title}>
              <div className="stat-card-top">
                <span className="stat-title">{stat.title}</span>

                <div className={`stat-icon ${stat.color}`}>
                  <Icon size={19} />
                </div>
              </div>

              <div className="stat-value">{stat.value}</div>

              <div className="stat-description">{stat.description}</div>
            </article>
          );
        })}
      </section>

      {/* Detection threshold */}

      <section className="threshold-panel">
        <div className="threshold-header">
          <div>
            <h3>Detection threshold</h3>
            <p>
              Only groups with malicious probability at or above this value will
              be displayed.
            </p>
          </div>

          <div className="threshold-value">{threshold}%</div>
        </div>

        <div className="threshold-slider">
          <input
            id="threat-threshold"
            type="range"
            min="0"
            max="100"
            step="5"
            value={threshold}
            aria-label="Detection threshold"
            onChange={(event) =>
              handleThresholdChange(Number(event.target.value))
            }
            style={{
              background: `linear-gradient(to right, #818cf8 ${threshold}%, #30394a ${threshold}%)`,
            }}
          />

          <div className="threshold-labels">
            <span>0%</span>
            <span>50%</span>
            <span>100%</span>
          </div>
        </div>
      </section>

      {/* Local filters */}

      <section className="threat-filters">
        <div className="threat-search">
          <Search size={18} />

          <input
            type="search"
            placeholder="Search detected groups..."
            value={search}
            onChange={(event) => handleSearch(event.target.value)}
          />
        </div>

        <label className="threat-filter-field">
          <span>Risk level</span>

          <select
            value={severity}
            onChange={(event) =>
              handleSeverityChange(event.target.value as SeverityFilter)
            }
          >
            <option value="all">All levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="elevated">Elevated</option>
            <option value="low">Low</option>
          </select>
        </label>

        <button
          className="reset-filters"
          type="button"
          onClick={resetAllFilters}
        >
          <ShieldCheck size={16} />
          Reset
        </button>
      </section>

      {/* Threat records table */}

      <section className="threat-table-panel">
        <div className="threat-table-header">
          <div>
            <h3>Detected groups</h3>
            <p>
              Showing {firstItem}–{lastItem} of {sortedLogs.length} groups
            </p>
          </div>

          <button
            className="threat-sort-button"
            type="button"
            onClick={toggleSortDirection}
          >
            Malicious probability
            {sortDirection === "desc" ? (
              <ArrowDown size={15} />
            ) : (
              <ArrowUp size={15} />
            )}
          </button>
        </div>

        <div className="threat-table-scroll">
          <table className="threat-table">
            <thead>
              <tr>
                <th>First packet timestamp</th>
                <th>Response port</th>
                <th>Protocol</th>
                <th>Connection state</th>
                <th>Original packets</th>
                <th>Original bytes</th>
                <th>Response bytes</th>
                <th>
                  <span className="table-sort-label">
                    Malicious probability
                    <ArrowUpDown size={13} />
                  </span>
                </th>
                <th>Risk level</th>
                <th>Details</th>
              </tr>
            </thead>

            <tbody>
              {paginatedLogs.map((log) => {
                const risk = getSeverity(log.malicious_probability);

                return (
                  <tr
                    key={`${log.first_packet_timestamp}-${log.last_packet_timestamp}-${log.resp_port}`}
                  >
                    <td className="threat-timestamp">
                      {formatTimestamp(log.first_packet_timestamp)}
                    </td>

                    <td>{formatNumber(log.resp_port)}</td>

                    <td>
                      <span
                        className={`protocol-badge ${log.proto.toLowerCase()}`}
                      >
                        {log.proto}
                      </span>
                    </td>

                    <td>
                      <span className="state-badge">{log.conn_state}</span>
                    </td>

                    <td>{formatNumber(log.orig_pkts)}</td>
                    <td>{formatNumber(log.orig_ip_bytes)}</td>
                    <td>{formatNumber(log.resp_ip_bytes)}</td>

                    <td>
                      <div className="threat-probability">
                        <span className={`risk-text ${risk}`}>
                          {formatProbability(log.malicious_probability)}
                        </span>

                        <div className="probability-track">
                          <div
                            className={`probability-fill ${risk}`}
                            style={{
                              width: `${log.malicious_probability * 100}%`,
                            }}
                          />
                        </div>
                      </div>
                    </td>

                    <td>
                      <span className={`severity-badge ${risk}`}>{risk}</span>
                    </td>

                    <td>
                      <button
                        type="button"
                        className="view-threat-button"
                        onClick={() => setSelectedLog(log)}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                );
              })}

              {paginatedLogs.length === 0 && (
                <tr>
                  <td colSpan={10}>
                    <div className="threat-empty">
                      <ShieldCheck size={30} />

                      <strong>No detected groups found</strong>

                      <span>
                        Try lowering the threshold or changing the filters.
                      </span>

                      <button type="button" onClick={resetAllFilters}>
                        Reset filters
                      </button>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}

        <div className="threat-pagination">
          <span>
            Page {displayedPage} of {totalPages}
          </span>

          <div className="pagination-buttons">
            <button
              type="button"
              aria-label="Previous page"
              disabled={displayedPage <= 1}
              onClick={() => setCurrentPage((page) => Math.max(1, page - 1))}
            >
              <ChevronLeft size={17} />
            </button>

            <button
              type="button"
              aria-label="Next page"
              disabled={displayedPage >= totalPages}
              onClick={() =>
                setCurrentPage((page) => Math.min(totalPages, page + 1))
              }
            >
              <ChevronRight size={17} />
            </button>
          </div>
        </div>
      </section>

      {/* Demo notice */}

      <div className="demo-notice">
        <span className="status-dot" />
        <span>
          Mock data only. Risk levels are frontend labels based on malicious
          probability, not additional ML classes.
        </span>
      </div>

      {/* Details dialog */}

      {selectedLog && (
        <div
          className="threat-modal-backdrop"
          onClick={() => setSelectedLog(null)}
          role="presentation"
        >
          <section
            className="threat-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="threat-modal-title"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="threat-modal-header">
              <div>
                <span className="page-eyebrow">GROUP INVESTIGATION</span>

                <h2 id="threat-modal-title">Traffic group details</h2>

                <p>Full record with classification probabilities.</p>
              </div>

              <button
                type="button"
                className="threat-modal-close"
                aria-label="Close details"
                onClick={() => setSelectedLog(null)}
              >
                <X size={20} />
              </button>
            </div>

            <div className="threat-modal-risk">
              <div>
                <span className="modal-label">Risk level</span>

                <span
                  className={`severity-badge ${getSeverity(
                    selectedLog.malicious_probability,
                  )}`}
                >
                  {getSeverity(selectedLog.malicious_probability)}
                </span>
              </div>

              <div>
                <span className="modal-label">Malicious probability</span>

                <strong className="modal-risk-value">
                  {formatProbability(selectedLog.malicious_probability)}
                </strong>
              </div>

              <div>
                <span className="modal-label">Benign probability</span>

                <strong className="modal-benign-value">
                  {formatProbability(selectedLog.benign_probability)}
                </strong>
              </div>
            </div>

            <div className="threat-detail-grid">
              <div className="threat-detail-item">
                <span>First packet timestamp</span>
                <strong>
                  {formatTimestamp(selectedLog.first_packet_timestamp)}
                </strong>
              </div>

              <div className="threat-detail-item">
                <span>Last packet timestamp</span>
                <strong>
                  {formatTimestamp(selectedLog.last_packet_timestamp)}
                </strong>
              </div>

              <div className="threat-detail-item">
                <span>Response port</span>
                <strong>{selectedLog.resp_port}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Protocol</span>
                <strong>{selectedLog.proto}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Connection state</span>
                <strong>{selectedLog.conn_state}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Original packets</span>
                <strong>{formatNumber(selectedLog.orig_pkts)}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Original IP bytes</span>
                <strong>{formatNumber(selectedLog.orig_ip_bytes)}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Response IP bytes</span>
                <strong>{formatNumber(selectedLog.resp_ip_bytes)}</strong>
              </div>

              <div className="threat-detail-item">
                <span>Total bytes (calculated)</span>
                <strong>
                  {formatBytes(
                    selectedLog.orig_ip_bytes + selectedLog.resp_ip_bytes,
                  )}
                </strong>
              </div>

              <div className="threat-detail-item">
                <span>Group duration (calculated)</span>
                <strong>{getDuration(selectedLog).toFixed(3)} sec</strong>
              </div>
            </div>

            <div className="threat-modal-footer">
              <Clock3 size={15} />
              <span>
                Duration is calculated from the first and last packet
                timestamps.
              </span>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

export default ThreatDetection;
