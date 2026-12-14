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

function Overview() {
  const { filteredLogs } = useTrafficFilters();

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

  const protocols = ["TCP", "UDP"]
    .map((name) => ({
      name,
      value: filteredLogs.filter((log) => log.proto === name).length,
    }))
    .filter((item) => item.value > 0);

  const trendMap = new Map<string, number>();

  filteredLogs.forEach((log) => {
    const hour = `${log.first_packet_timestamp.slice(0, 10)} ${log.first_packet_timestamp.slice(11, 13)}:00`;

    trendMap.set(hour, (trendMap.get(hour) ?? 0) + 1);
  });

  const trafficTrend = Array.from(trendMap, ([time, groups]) => ({
    time,
    groups,
  })).sort((a, b) => a.time.localeCompare(b.time));

  const originalBytes = filteredLogs.reduce(
    (sum, log) => sum + log.orig_ip_bytes,
    0,
  );

  const responseBytes = filteredLogs.reduce(
    (sum, log) => sum + log.resp_ip_bytes,
    0,
  );

  const byteVolumes = [
    { name: "Original endpoint", bytes: originalBytes },
    { name: "Responder", bytes: responseBytes },
  ];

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
              <h3>Groups over time</h3>
              <p>Groups by first packet timestamp</p>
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
                    dataKey="time"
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
              <h3>Data volume</h3>
              <p>Sum of bytes by endpoint role</p>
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
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={130}
                  stroke="#a1aabc"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <Tooltip
                  contentStyle={{
                    background: "#171e2b",
                    border: "1px solid #30394a",
                    borderRadius: "8px",
                  }}
                />

                <Bar
                  dataKey="bytes"
                  name="Bytes"
                  fill="#818cf8"
                  radius={[0, 5, 5, 0]}
                  barSize={24}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>
      </section>

      <div className="demo-notice">
        <span className="status-dot" />
        <span>
          Mock data only. All displayed metrics use the global filters above.
        </span>
      </div>
    </div>
  );
}

export default Overview;
