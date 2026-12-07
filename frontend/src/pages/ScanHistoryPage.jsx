import { useState, useEffect } from 'react'
import { History, Clock, CheckCircle, XCircle, Loader2 } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import EmptyState from '../components/common/EmptyState'
import { getScans } from '../services/api'

function StatusBadge({ status }) {
  const map = {
    completed: 'text-green-400 bg-green-500/10 border-green-500/20',
    running:   'text-cyber-blue bg-cyber-blue/10 border-cyber-blue/20',
    failed:    'text-red-400 bg-red-500/10 border-red-500/20',
  }
  return (
    <span className={`text-xs px-2 py-0.5 rounded-full border font-medium ${map[status] || map.completed}`}>
      {status}
    </span>
  )
}

export default function ScanHistoryPage() {
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    getScans()
      .then(({ data }) => setScans(data.scans || []))
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [])

  return (
    <MainLayout title="Scan History">
      {loading ? (
        <div className="flex items-center justify-center h-64">
          <Loader2 className="h-8 w-8 text-cyber-blue animate-spin" />
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          icon={History}
          title="No scans yet"
          description="Run your first scan from the Overview page."
        />
      ) : (
        <div className="space-y-3">
          {scans.map(scan => (
            <div key={scan.scan_id} className="card">
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-2">
                    <StatusBadge status={scan.status} />
                    <span className="text-sm font-semibold text-white">
                      Scan {scan.scan_id?.slice(-12)}
                    </span>
                    <span className={`text-xs px-2 py-0.5 rounded-full border ${
                      scan.mode === 'demo'
                        ? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20'
                        : 'text-green-400 bg-green-500/10 border-green-500/20'
                    }`}>
                      {scan.mode?.toUpperCase()}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-gray-500 mb-2">
                    <Clock className="h-3.5 w-3.5" />
                    {scan.started_at ? new Date(scan.started_at).toLocaleString() : '—'}
                    {scan.account_id && <span className="ml-2">Account: {scan.account_id}</span>}
                  </div>
                  <div className="flex items-center gap-4 text-xs">
                    <span className="text-gray-400">{scan.resource_count} resources</span>
                    <span className="text-gray-400">{scan.finding_count} findings</span>
                    <span className="text-red-400">{scan.critical_count} Critical</span>
                    <span className="text-orange-400">{scan.high_count} High</span>
                    <span className="text-yellow-400">{scan.medium_count} Medium</span>
                    <span className="text-green-400">{scan.low_count} Low</span>
                  </div>
                </div>
                {scan.error_message && (
                  <div className="text-xs text-red-400 max-w-xs">
                    Error: {scan.error_message}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </MainLayout>
  )
}
