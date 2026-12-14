import {
  Activity,
  Clock3,
  Database,
  ShieldAlert,
} from 'lucide-react'

import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import { trafficLogs } from '../../features/traffic-logs/mockData'

const COLORS = ['#818cf8', '#2dd4bf', '#fbbf24', '#fb8585', '#c084fc']

const formatNumber = (value: number) =>
  new Intl.NumberFormat('en-US').format(value)

function formatBytes(bytes: number) {
  if (bytes >= 1_000_000) {
    return `${(bytes / 1_000_000).toFixed(2)} MB`
  }

  if (bytes >= 1_000) {
    return `${(bytes / 1_000).toFixed(2)} KB`
  }

  return `${bytes} B`
}

function formatDuration(seconds: number) {
  if (seconds >= 60) {
    return `${(seconds / 60).toFixed(1)} min`
  }

  return `${seconds.toFixed(2)} sec`
}

function Analytics() {
  const totalGroups = trafficLogs.length

  const maliciousGroups = trafficLogs.filter(
    (log) => log.malicious_probability >= 0.5,
  ).length

  const averageMaliciousProbability =
    totalGroups > 0
      ? trafficLogs.reduce(
          (sum, log) => sum + log.malicious_probability,
          0,
        ) / totalGroups
      : 0

  const originalBytes = trafficLogs.reduce(
    (sum, log) => sum + log.orig_ip_bytes,
    0,
  )

  const responseBytes = trafficLogs.reduce(
    (sum, log) => sum + log.resp_ip_bytes,
    0,
  )

  const totalBytes = originalBytes + responseBytes

  const averageDuration =
    totalGroups > 0
      ? trafficLogs.reduce((sum, log) => {
          const duration =
            Date.parse(log.last_packet_timestamp) -
            Date.parse(log.first_packet_timestamp)

          return sum + Math.max(0, duration / 1000)
        }, 0) / totalGroups
      : 0

  // Protocol distribution
  const protocolData = ['TCP', 'UDP'].map((protocol) => ({
    name: protocol,
    count: trafficLogs.filter((log) => log.proto === protocol).length,
  }))

  // Connection state distribution
  const stateData = Array.from(
    new Set(trafficLogs.map((log) => log.conn_state)),
  )
    .map((state) => ({
      name: state,
      count: trafficLogs.filter((log) => log.conn_state === state).length,
    }))
    .sort((a, b) => b.count - a.count)

  // Top response ports
  const portData = Array.from(
    new Set(trafficLogs.map((log) => log.resp_port)),
  )
    .map((port) => ({
      name: String(port),
      count: trafficLogs.filter((log) => log.resp_port === port).length,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5)

  // Malicious probability distribution
  const probabilityData = [
    { name: '0–20%', count: 0 },
    { name: '20–40%', count: 0 },
    { name: '40–60%', count: 0 },
    { name: '60–80%', count: 0 },
    { name: '80–100%', count: 0 },
  ]

  trafficLogs.forEach((log) => {
    const probability = Math.max(
      0,
      Math.min(1, log.malicious_probability),
    )

    const bucket = Math.min(4, Math.floor(probability * 5))

    probabilityData[bucket].count += 1
  })

  // Bytes by endpoint role
  const bytesData = [
    { name: 'Original endpoint', bytes: originalBytes },
    { name: 'Responder', bytes: responseBytes },
  ]

  const stats = [
    {
      title: 'Total groups',
      value: formatNumber(totalGroups),
      description: 'Analyzed feature groups',
      icon: Database,
      color: 'blue',
    },
    {
      title: 'Malicious groups',
      value: formatNumber(maliciousGroups),
      description: 'Malicious probability ≥ 50%',
      icon: ShieldAlert,
      color: 'red',
    },
    {
      title: 'Average malicious probability',
      value: `${(averageMaliciousProbability * 100).toFixed(1)}%`,
      description: 'Average across all groups',
      icon: Activity,
      color: 'purple',
    },
    {
      title: 'Average group duration',
      value: formatDuration(averageDuration),
      description: 'Last packet minus first packet',
      icon: Clock3,
      color: 'green',
    },
  ]

  return (
    <div className="analytics-page">
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">DATA INSIGHTS</span>
          <h1>Analytics</h1>
          <p>
            Explore traffic characteristics and classification statistics.
          </p>
        </div>

        <div className="period-selector">
          <Activity size={16} />
          <span>Mock dataset</span>
        </div>
      </div>

      <section className="stats-grid">
        {stats.map((stat) => {
          const Icon = stat.icon

          return (
            <article className="stat-card" key={stat.title}>
              <div className="stat-card-top">
                <span className="stat-title">{stat.title}</span>

                <div className={`stat-icon ${stat.color}`}>
                  <Icon size={19} />
                </div>
              </div>

              <div className="stat-value">{stat.value}</div>

              <div className="stat-description">
                {stat.description}
              </div>
            </article>
          )
        })}
      </section>

      <section className="analytics-grid">
        {/* Protocol distribution */}
        <article className="panel analytics-panel">
          <div className="panel-header">
            <div>
              <h3>Protocol distribution</h3>
              <p>Number of groups by protocol</p>
            </div>
          </div>

          <div className="analytics-pie">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={protocolData}
                  dataKey="count"
                  nameKey="name"
                  innerRadius={65}
                  outerRadius={95}
                  paddingAngle={5}
                  stroke="none"
                >
                  {protocolData.map((item, index) => (
                    <Cell
                      key={item.name}
                      fill={COLORS[index]}
                    />
                  ))}
                </Pie>

                <Tooltip
                  contentStyle={{
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                />

                <Legend
                  verticalAlign="bottom"
                  formatter={(value) => (
                    <span style={{ color: '#aeb9ca', fontSize: 11 }}>
                      {value}
                    </span>
                  )}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </article>

        {/* Connection states */}
        <article className="panel analytics-panel">
          <div className="panel-header">
            <div>
              <h3>Connection states</h3>
              <p>Distribution of connection states</p>
            </div>
          </div>

          <div className="analytics-bar">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={stateData}
                margin={{ top: 10, right: 15, left: -20, bottom: 5 }}
              >
                <CartesianGrid
                  stroke="#252d3b"
                  strokeDasharray="4 4"
                  vertical={false}
                />

                <XAxis
                  dataKey="name"
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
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
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                />

                <Bar
                  dataKey="count"
                  name="Groups"
                  fill="#818cf8"
                  radius={[5, 5, 0, 0]}
                  barSize={32}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>

        {/* Response ports */}
        <article className="panel analytics-panel">
          <div className="panel-header">
            <div>
              <h3>Top response ports</h3>
              <p>Most frequent response ports</p>
            </div>
          </div>

          <div className="analytics-bar">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={portData}
                layout="vertical"
                margin={{ top: 5, right: 15, left: 10, bottom: 5 }}
              >
                <CartesianGrid
                  stroke="#252d3b"
                  strokeDasharray="4 4"
                  horizontal={false}
                />

                <XAxis
                  type="number"
                  allowDecimals={false}
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <YAxis
                  type="category"
                  dataKey="name"
                  stroke="#a1aabc"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <Tooltip
                  contentStyle={{
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                />

                <Bar
                  dataKey="count"
                  name="Groups"
                  fill="#2dd4bf"
                  radius={[0, 5, 5, 0]}
                  barSize={22}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>

        {/* Probability distribution */}
        <article className="panel analytics-panel">
          <div className="panel-header">
            <div>
              <h3>Malicious probability distribution</h3>
              <p>Number of groups in each probability range</p>
            </div>
          </div>

          <div className="analytics-bar">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={probabilityData}
                margin={{ top: 10, right: 10, left: -20, bottom: 5 }}
              >
                <CartesianGrid
                  stroke="#252d3b"
                  strokeDasharray="4 4"
                  vertical={false}
                />

                <XAxis
                  dataKey="name"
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
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                />

                <Bar
                  dataKey="count"
                  name="Groups"
                  radius={[5, 5, 0, 0]}
                >
                  {probabilityData.map((item, index) => (
                    <Cell
                      key={item.name}
                      fill={COLORS[index]}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>

        {/* Byte distribution */}
        <article className="panel analytics-panel analytics-wide">
          <div className="panel-header">
            <div>
              <h3>Bytes by endpoint role</h3>
              <p>
                Sum of orig_ip_bytes and resp_ip_bytes across all groups
              </p>
            </div>
          </div>

          <div className="analytics-bytes">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={bytesData}
                margin={{ top: 15, right: 25, left: 5, bottom: 5 }}
              >
                <CartesianGrid
                  stroke="#252d3b"
                  strokeDasharray="4 4"
                  vertical={false}
                />

                <XAxis
                  dataKey="name"
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <YAxis
                  stroke="#758096"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                />

                <Tooltip
                  contentStyle={{
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                  formatter={(value) => [
                    formatBytes(Number(value)),
                    'Bytes',
                  ]}
                />

                <Bar
                  dataKey="bytes"
                  name="Bytes"
                  radius={[5, 5, 0, 0]}
                  barSize={65}
                >
                  {bytesData.map((item, index) => (
                    <Cell
                      key={item.name}
                      fill={COLORS[index]}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </article>
      </section>

      <div className="analytics-summary">
        <div>
          <span className="summary-label">TOTAL BYTES</span>
          <strong>{formatBytes(totalBytes)}</strong>
        </div>

        <div>
          <span className="summary-label">ORIGINAL BYTES</span>
          <strong>{formatBytes(originalBytes)}</strong>
        </div>

        <div>
          <span className="summary-label">RESPONSE BYTES</span>
          <strong>{formatBytes(responseBytes)}</strong>
        </div>
      </div>

      <div className="demo-notice">
        <span className="status-dot" />
        <span>
          All metrics are calculated from fictional mock records.
          Malicious classification uses a 0.5 threshold.
        </span>
      </div>
    </div>
  )
}

export default Analytics
