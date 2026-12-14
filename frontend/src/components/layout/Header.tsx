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
        <h2>{title}</h2>
      </div>
    </header>
  )
}

export default Header
