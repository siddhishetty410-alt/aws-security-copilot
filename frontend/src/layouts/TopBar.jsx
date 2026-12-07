import { Play, Loader2 } from 'lucide-react'
import { useApp } from '../context/AppContext'

export default function TopBar({ title }) {
  const { isScanning, runScan, scan, mode } = useApp()

  return (
    <header className="h-14 bg-navy-800 border-b border-navy-600 flex items-center justify-between px-6 sticky top-0 z-40">
      <h1 className="text-base font-semibold text-white">{title}</h1>

      <div className="flex items-center gap-4">
        {scan && (
          <span className="text-xs text-gray-500">
            Scan {scan.scan_id?.slice(-8)} · {scan.resource_count} resources
          </span>
        )}
        <button
          onClick={() => runScan(mode)}
          disabled={isScanning}
          className="btn-primary"
        >
          {isScanning ? (
            <><Loader2 className="h-4 w-4 animate-spin" /> Scanning...</>
          ) : (
            <><Play className="h-4 w-4" /> {scan ? 'Rescan' : 'Start Scan'}</>
          )}
        </button>
      </div>
    </header>
  )
}
