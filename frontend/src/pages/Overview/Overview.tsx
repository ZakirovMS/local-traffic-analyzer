import { Activity, Database, ShieldAlert, ShieldCheck } from "lucide-react";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { useTrafficFilters } from "../../features/traffic-logs/useTrafficFilters";

const COLORS = ["#818cf8", "#2dd4bf"];

function formatDateTime(timestamp: number) {
  return new Date(timestamp).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function formatBytes(bytes: number) {
  if (bytes >= 1_000_000_000) {
    return `${(bytes / 1_000_000_000).toFixed(2)} GB`;
  }

  if (bytes >= 1_000_000) {
    return `${(bytes / 1_000_000).toFixed(2)} MB`;
  }

  if (bytes >= 1_000) {
    return `${(bytes / 1_000).toFixed(2)} KB`;
  }

  return `${bytes} B`;
}

function Overview() {
  const { filteredLogs, filters } = useTrafficFilters();

  // Summary statistics.
  const totalGroups = filteredLogs.length;

  const maliciousGroups = filteredLogs.filter(
    (log) => log.malicious_probability >= 0.5,
  ).length;

  const belowThresholdGroups = totalGroups - maliciousGroups;

  const averageProbability =
    totalGroups > 0
      ? filteredLogs.reduce((sum, log) => sum + log.malicious_probability, 0) /
        totalGroups
      : 0;

  // Protocol distribution.
  const protocols = ["TCP", "UDP"]
    .map((name) => ({
      name,
      value: filteredLogs.filter((log) => log.proto === name).length,
    }))
    .filter((item) => item.value > 0);

  // Prepare timestamps for the traffic chart.
  const timestamps = filteredLogs
    .map((log) => Date.parse(log.first_packet_timestamp))
    .filter(Number.isFinite);

  let chartStart = 0;
  let chartEnd = 1;

  let trafficTrend: { timestamp: number; groups: number }[] = [];

  if (timestamps.length > 0) {
    const dataStart = Math.min(...timestamps);
    const dataEnd = Math.max(...timestamps);

    const filterStart = filters.from
      ? new Date(filters.from).getTime()
      : dataStart;

    const filterEnd = filters.to ? new Date(filters.to).getTime() : dataEnd;

    chartStart = Number.isFinite(filterStart) ? filterStart : dataStart;
    chartEnd = Number.isFinite(filterEnd) ? filterEnd : dataEnd;

    // Avoid a zero-length time domain.
    if (chartEnd <= chartStart) {
      chartEnd = chartStart + 1000;
    }

    const range = chartEnd - chartStart;

    const minute = 60 * 1000;
    const hour = 60 * minute;
    const day = 24 * hour;

    // Select the bucket size based on the selected time range.
    const bucketSize =
      range <= 30 * minute
        ? minute
        : range <= 6 * hour
          ? 5 * minute
          : range <= day
            ? 15 * minute
            : range <= 7 * day
              ? hour
              : day;

    const bucketCount = Math.max(1, Math.ceil(range / bucketSize));
    const buckets = new Array<number>(bucketCount).fill(0);

    filteredLogs.forEach((log) => {
      const timestamp = Date.parse(log.first_packet_timestamp);

      if (!Number.isFinite(timestamp)) {
        return;
      }

      const bucketIndex = Math.min(
        bucketCount - 1,
        Math.max(0, Math.floor((timestamp - chartStart) / bucketSize)),
      );

      buckets[bucketIndex]++;
    });

    trafficTrend = buckets.map((groups, index) => ({
      timestamp: Math.min(chartEnd, chartStart + index * bucketSize),
      groups,
    }));
  }

  // Traffic volume by connection side.
  const initiatorBytes = filteredLogs.reduce(
    (sum, log) => sum + log.orig_ip_bytes,
    0,
  );

  const responderBytes = filteredLogs.reduce(
    (sum, log) => sum + log.resp_ip_bytes,
    0,
  );

  const totalBytes = initiatorBytes + responderBytes;

  const byteVolumes = [
    { name: "Initiator", bytes: initiatorBytes },
    { name: "Responder", bytes: responderBytes },
  ];

  // Summary cards.
  const stats = [
    {
      title: "Total groups",
      value: totalGroups.toLocaleString("en-US"),
      description: "Groups matching global filters",
      icon: Database,
      color: "blue",
    },
    {
      title: "Malicious groups",
      value: maliciousGroups.toLocaleString("en-US"),
      description: "Malicious probability ≥ 50%",
      icon: ShieldAlert,
      color: "red",
    },
    {
      title: "Below threshold",
      value: belowThresholdGroups.toLocaleString("en-US"),
      description: "Malicious probability below 50%",
      icon: ShieldCheck,
      color: "green",
    },
    {
      title: "Average malicious probability",
      value: `${(averageProbability * 100).toFixed(1)}%`,
      description: "Across filtered groups",
      icon: Activity,
      color: "purple",
    },
  ];

  return (
    <div className="overview-page">
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">NETWORK MONITORING</span>
          <h1>Overview</h1>
          <p>Monitor network traffic groups and classification results.</p>
        </div>
      </div>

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

      <section className="dashboard-grid">
        <article className="panel trend-panel">
          <div className="panel-header">
            <div>
              <h3>Network traffic activity</h3>
              <p>Number of traffic groups over time</p>
            </div>
          </div>

          <div className="chart-container">
            {trafficTrend.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficTrend}>
                  <defs>
                    <linearGradient
                      id="trafficGradient"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop offset="0%" stopColor="#818cf8" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#818cf8" stopOpacity={0} />
                    </linearGradient>
                  </defs>

                  <CartesianGrid
                    stroke="#252d3b"
                    strokeDasharray="4 4"
                    vertical={false}
                  />

                  <XAxis
                    dataKey="timestamp"
                    type="number"
                    scale="time"
                    domain={[chartStart, chartEnd]}
                    ticks={[chartStart, chartEnd]}
                    allowDataOverflow
                    tickFormatter={(value) => formatDateTime(Number(value))}
                    stroke="#758096"
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 10 }}
                  />

                  <YAxis
                    allowDecimals={false}
                    stroke="#758096"
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11 }}
                  />

                  <Tooltip
                    cursor={false}
                    labelFormatter={(value) => formatDateTime(Number(value))}
                    contentStyle={{
                      background: "#171e2b",
                      border: "1px solid #30394a",
                      borderRadius: "8px",
                    }}
                  />

                  <Area
                    type="monotone"
                    dataKey="groups"
                    name="Groups"
                    stroke="#818cf8"
                    strokeWidth={2}
                    fill="url(#trafficGradient)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="chart-empty">No data for selected filters</div>
            )}
          </div>
        </article>

        <article className="panel protocol-panel">
          <div className="panel-header">
            <div>
              <h3>Protocol distribution</h3>
              <p>TCP and UDP groups</p>
            </div>
          </div>

          <div className="protocol-chart">
            {protocols.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={protocols}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={65}
                    outerRadius={90}
                    paddingAngle={5}
                    stroke="none"
                  >
                    {protocols.map((item, index) => (
                      <Cell key={item.name} fill={COLORS[index]} />
                    ))}
                  </Pie>

                  <Tooltip
                    cursor={false}
                    contentStyle={{
                      background: "#171e2b",
                      border: "1px solid #30394a",
                      borderRadius: "8px",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="chart-empty">No data for selected filters</div>
            )}
          </div>

          <div className="protocol-legend">
            {protocols.map((item, index) => (
              <div className="legend-item" key={item.name}>
                <span
                  className="legend-dot"
                  style={{ background: COLORS[index] }}
                />
                <span>{item.name}</span>
                <strong>{item.value}</strong>
              </div>
            ))}
          </div>
        </article>

        <article className="panel volume-panel">
          <div className="panel-header">
            <div>
              <h3>Traffic volume by connection side</h3>
              <p>Total IP traffic: {formatBytes(totalBytes)}</p>
            </div>
          </div>

          <div className="volume-chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={byteVolumes} layout="vertical">
                <CartesianGrid
                  stroke="#252d3b"
                  strokeDasharray="4 4"
                  horizontal={false}
                />

                <XAxis
                  type="number"
                  tickFormatter={(value) => formatBytes(Number(value))}
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                />

                <YAxis
                  type="category"
                  dataKey="name"
                  width={85}
                  stroke="#a1aabc"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <Tooltip
                  cursor={false}
                  formatter={(value) => [
                    formatBytes(Number(value)),
                    "IP traffic",
                  ]}
                  contentStyle={{
                    background: "#171e2b",
                    border: "1px solid #30394a",
                    borderRadius: "8px",
                    color: "#aeb9ca",
                  }}
                  itemStyle={{ color: "#aeb9ca" }}
                  labelStyle={{ color: "#aeb9ca" }}
                />

                <Bar
                  dataKey="bytes"
                  name="IP traffic"
                  radius={[0, 5, 5, 0]}
                  barSize={24}
                >
                  {byteVolumes.map((item, index) => (
                    <Cell key={item.name} fill={COLORS[index]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="protocol-legend">
            {byteVolumes.map((item, index) => {
              const percentage =
                totalBytes > 0 ? (item.bytes / totalBytes) * 100 : 0;

              return (
                <div className="legend-item" key={item.name}>
                  <span
                    className="legend-dot"
                    style={{ background: COLORS[index] }}
                  />
                  <span>{item.name}</span>
                  <strong>
                    {formatBytes(item.bytes)} ({percentage.toFixed(1)}%)
                  </strong>
                </div>
              );
            })}
          </div>
        </article>
      </section>
    </div>
  );
}

export default Overview;
