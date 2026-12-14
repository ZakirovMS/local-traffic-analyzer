import { NavLink } from 'react-router-dom'
import {
  Activity,
  LayoutDashboard,
  List,
  ChartNoAxesCombined,
  ShieldAlert,
} from 'lucide-react'

const navigation = [
  { title: 'Overview', path: '/', icon: LayoutDashboard },
  { title: 'Traffic Logs', path: '/logs', icon: List },
  { title: 'Analytics', path: '/analytics', icon: ChartNoAxesCombined },
  { title: 'Threat Detection', path: '/threats', icon: ShieldAlert },
]

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <div className="logo-icon">
          <Activity size={22} />
        </div>

        <div className="logo-text">
          <span className="logo-title">LTA Analyzer</span>
          <span className="logo-subtitle">Network security</span>
        </div>
      </div>

      <div className="sidebar-section">
        <span className="sidebar-section-title">MENU</span>

        <nav className="sidebar-nav">
          {navigation.map(({ title, path, icon: Icon }) => (
            <NavLink
              key={path}
              to={path}
              end={path === '/'}
              className={({ isActive }) =>
                `nav-link ${isActive ? 'active' : ''}`
              }
            >
              <Icon size={19} />
              <span>{title}</span>
            </NavLink>
          ))}
        </nav>
      </div>

      <div className="sidebar-footer">
        <div className="sidebar-status">
          <span className="status-dot" />
          <span>Demo mode</span>
        </div>
        <span className="sidebar-version">LTA Analyzer · v0.1.0</span>
      </div>
    </aside>
  )
}

export default Sidebar
