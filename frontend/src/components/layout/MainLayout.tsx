import { Outlet } from 'react-router-dom'
import Sidebar from './Sidebar'
import Header from './Header'
import GlobalFilters from './GlobalFilters'

function MainLayout() {
  return (
    <div className="app-shell">
      <Sidebar />

      <div className="app-main">
        <Header />

        <main className="page-content">
          <GlobalFilters />
          <Outlet />
        </main>
      </div>
    </div>
  )
}

export default MainLayout
