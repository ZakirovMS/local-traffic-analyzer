import { Navigate, Route, Routes } from 'react-router-dom'
import MainLayout from './components/layout/MainLayout'
import Overview from './pages/Overview/Overview'
import TrafficLogs from './pages/TrafficLogs/TrafficLogs'
import Analytics from './pages/Analytics/Analytics'
import ThreatDetection from './pages/ThreatDetection/ThreatDetection'

function App() {
  return (
    <Routes>
      <Route element={<MainLayout />}>
        <Route index element={<Overview />} />
        <Route path="logs" element={<TrafficLogs />} />
        <Route path="analytics" element={<Analytics />} />
        <Route path="threats" element={<ThreatDetection />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default App
