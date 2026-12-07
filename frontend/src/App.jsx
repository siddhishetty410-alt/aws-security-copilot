import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { AppProvider } from './context/AppContext'
import OverviewPage from './pages/OverviewPage'
import ResourcesPage from './pages/ResourcesPage'
import FindingsPage from './pages/FindingsPage'
import AttackPathPage from './pages/AttackPathPage'
import AssistantPage from './pages/AssistantPage'
import RemediationPage from './pages/RemediationPage'
import ScanHistoryPage from './pages/ScanHistoryPage'
import SettingsPage from './pages/SettingsPage'

export default function App() {
  return (
    <BrowserRouter>
      <AppProvider>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/resources" element={<ResourcesPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/attack-paths" element={<AttackPathPage />} />
          <Route path="/assistant" element={<AssistantPage />} />
          <Route path="/remediation" element={<RemediationPage />} />
          <Route path="/history" element={<ScanHistoryPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Routes>
      </AppProvider>
    </BrowserRouter>
  )
}
