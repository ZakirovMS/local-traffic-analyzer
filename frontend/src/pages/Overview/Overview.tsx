import {
  Activity,
  ArrowUpRight,
  Database,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'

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
} from 'recharts'

import { overviewMock } from '../../features/overview/mockData'

const protocolColors = ['#818cf8', '#2dd4bf']

function Overview() {
  const stats = [
    {
      title: 'Total groups',
      value: overviewMock.totalGroups.toLocaleString('ru-RU'),
      description: 'Recorded feature groups',
      icon: Database,
      color: 'blue',
    },
    {
      title: 'Malicious (p ≥ 0.5)',
      value: overviewMock.maliciousGroups.toLocaleString('ru-RU'),
      description: 'Above classification threshold',
      icon: ShieldAlert,
      color: 'red',
    },
    {
      title: 'Below threshold',
      value: overviewMock.belowThresholdGroups.toLocaleString('ru-RU'),
      description: 'Malicious probability below 0.5',
      icon: ShieldCheck,
      color: 'green',
    },
    {
      title: 'Average malicious probability',
      value: `${(overviewMock.averageMaliciousProbability * 100).toFixed(1)}%`,
      description: 'Across all groups',
      icon: Activity,
      color: 'purple',
    },
  ]

  return (
    <div className="overview-page">
      <div className="page-heading">
        <div>
          <span className="page-eyebrow">NETWORK MONITORING</span>
          <h1>Overview</h1>
          <p>Monitor network traffic groups and classification results.</p>
        </div>

        <div className="period-selector">
          <Activity size={16} />
          <span>Demo data</span>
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

      <section className="dashboard-grid">
        <article className="panel trend-panel">
          <div className="panel-header">
            <div>
              <h3>Groups over time</h3>
              <p>Number of recorded groups by time</p>
            </div>

            <span className="panel-badge">
              <ArrowUpRight size={14} />
              Demo
            </span>
          </div>

          <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={overviewMock.trafficTrend}
                margin={{ top: 10, right: 10, left: -15, bottom: 0 }}
              >
                <defs>
                  <linearGradient
                    id="trafficGradient"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="0%"
                      stopColor="#818cf8"
                      stopOpacity={0.3}
                    />
                    <stop
                      offset="100%"
                      stopColor="#818cf8"
                      stopOpacity={0}
                    />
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
                    color: '#f1f5f9',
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
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={overviewMock.protocols}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={65}
                  outerRadius={90}
                  paddingAngle={5}
                  stroke="none"
                >
                  {overviewMock.protocols.map((protocol, index) => (
                    <Cell
                      key={protocol.name}
                      fill={protocolColors[index]}
                    />
                  ))}
                </Pie>

                <Tooltip
                  contentStyle={{
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                  formatter={(value) => [`${value}%`, 'Share']}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="protocol-legend">
            {overviewMock.protocols.map((protocol, index) => (
              <div className="legend-item" key={protocol.name}>
                <span
                  className="legend-dot"
                  style={{ background: protocolColors[index] }}
                />
                <span>{protocol.name}</span>
                <strong>{protocol.value}%</strong>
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
              <BarChart
                data={overviewMock.byteVolumes}
                layout="vertical"
                margin={{ top: 5, right: 20, left: 15, bottom: 5 }}
              >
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
                  tick={{ fontSize: 11 }}
                />

                <YAxis
                  type="category"
                  dataKey="name"
                  stroke="#a1aabc"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 11 }}
                  width={130}
                />

                <Tooltip
                  contentStyle={{
                    background: '#171e2b',
                    border: '1px solid #30394a',
                    borderRadius: '8px',
                  }}
                  formatter={(value) => [`${value} MB`, 'Data volume']}
                />

                <Bar
                  dataKey="mb"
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
          All displayed values are mock data and are not retrieved from ClickHouse.
        </span>
      </div>
    </div>
  )
}

export default Overview
