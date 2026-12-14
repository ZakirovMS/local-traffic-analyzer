import { Bell, Search, CircleUserRound } from 'lucide-react'
import { useLocation } from 'react-router-dom'

const pageTitles: Record<string, string> = {
  '/': 'Overview',
  '/logs': 'Traffic Logs',
  '/analytics': 'Analytics',
  '/threats': 'Threat Detection',
}

function Header() {
  const location = useLocation()
  const title = pageTitles[location.pathname] ?? 'LTA Analyzer'

  return (
    <header className="header">
      <div className="header-title">
        <span className="header-breadcrumb">Workspace</span>
        <h2>{title}</h2>
      </div>

      <div className="header-actions">
        <div className="header-search">
          <Search size={17} />
          <span>Network traffic analytics</span>
        </div>

        <button className="icon-button" aria-label="Notifications">
          <Bell size={19} />
        </button>

        <div className="header-user">
          <CircleUserRound size={25} />
          <span>Administrator</span>
        </div>
      </div>
    </header>
  )
}

export default Header
