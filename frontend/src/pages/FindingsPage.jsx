import { useState, useEffect } from 'react'
import { ShieldAlert, ChevronDown, ChevronUp, Search, Filter } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import SeverityBadge from '../components/common/SeverityBadge'
import EmptyState from '../components/common/EmptyState'
import { useApp } from '../context/AppContext'
import { generateRemediation } from '../services/api'
import { useNavigate } from 'react-router-dom'

const SERVICES = ['ALL', 'IAM', 'EC2', 'S3']
const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

function FindingRow({ finding, onRemediate }) {
  const [expanded, setExpanded] = useState(false)

  return (
    <div className="card mb-3 cursor-pointer hover:border-navy-400 transition-colors">
      <div
        className="flex items-start justify-between gap-4"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-start gap-3 flex-1 min-w-0">
          <SeverityBadge severity={finding.severity} />
          <div className="flex-1 min-w-0">
            <div className="text-sm font-semibold text-white truncate">{finding.title}</div>
            <div className="text-xs text-gray-400 mt-0.5">
              {finding.service} · {finding.resource_name}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 flex-shrink-0">
          <span className="text-xs text-gray-500">
            {finding.detected_at ? new Date(finding.detected_at).toLocaleDateString() : ''}
          </span>
          {expanded ? (
            <ChevronUp className="h-4 w-4 text-gray-500" />
          ) : (
            <ChevronDown className="h-4 w-4 text-gray-500" />
          )}
        </div>
      </div>

      {expanded && (
        <div className="mt-4 pt-4 border-t border-navy-500 space-y-3">
          <div>
            <div className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Description</div>
            <p className="text-sm text-gray-300">{finding.description}</p>
          </div>
          {finding.risk_explanation && (
            <div>
              <div className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Risk</div>
              <p className="text-sm text-gray-300">{finding.risk_explanation}</p>
            </div>
          )}
          {finding.remediation && (
            <div>
              <div className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Recommended Fix</div>
              <p className="text-sm text-gray-300">{finding.remediation}</p>
            </div>
          )}
          <div className="flex gap-2 pt-2">
            <button
              onClick={(e) => { e.stopPropagation(); onRemediate(finding) }}
              className="btn-primary text-xs"
            >
              Generate Remediation
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export default function FindingsPage() {
  const { findings, scan } = useApp()
  const navigate = useNavigate()
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [serviceFilter, setServiceFilter] = useState('ALL')
  const [search, setSearch] = useState('')

  const filtered = findings.filter(f => {
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false
    if (serviceFilter !== 'ALL' && f.service !== serviceFilter) return false
    if (search && !f.title.toLowerCase().includes(search.toLowerCase()) &&
        !f.resource_name.toLowerCase().includes(search.toLowerCase())) return false
    return true
  })

  const handleRemediate = async (finding) => {
    navigate('/remediation', { state: { finding } })
  }

  if (!scan) {
    return (
      <MainLayout title="Security Findings">
        <EmptyState
          icon={ShieldAlert}
          title="No scan data available"
          description="Run a scan from the Overview page to see security findings."
        />
      </MainLayout>
    )
  }

  return (
    <MainLayout title="Security Findings">
      {/* Stats */}
      <div className="grid grid-cols-4 gap-4 mb-6">
        {[
          { label: 'Critical', count: findings.filter(f => f.severity === 'CRITICAL').length, color: 'text-red-400' },
          { label: 'High', count: findings.filter(f => f.severity === 'HIGH').length, color: 'text-orange-400' },
          { label: 'Medium', count: findings.filter(f => f.severity === 'MEDIUM').length, color: 'text-yellow-400' },
          { label: 'Low', count: findings.filter(f => f.severity === 'LOW').length, color: 'text-green-400' },
        ].map(({ label, count, color }) => (
          <button
            key={label}
            onClick={() => setSeverityFilter(severityFilter === label.toUpperCase() ? 'ALL' : label.toUpperCase())}
            className={`card text-center hover:border-navy-400 transition-colors ${
              severityFilter === label.toUpperCase() ? 'border-cyber-blue' : ''
            }`}
          >
            <div className={`text-2xl font-bold ${color}`}>{count}</div>
            <div className="text-xs text-gray-400">{label}</div>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="card mb-6 flex flex-wrap gap-4 items-center">
        <div className="flex items-center gap-2 flex-1 min-w-48">
          <Search className="h-4 w-4 text-gray-500" />
          <input
            type="text"
            placeholder="Search findings..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="bg-transparent text-sm text-gray-200 outline-none flex-1 placeholder-gray-600"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-gray-500" />
          {SERVICES.map(s => (
            <button
              key={s}
              onClick={() => setServiceFilter(s)}
              className={`text-xs px-3 py-1 rounded-full border transition-colors ${
                serviceFilter === s
                  ? 'border-cyber-blue text-cyber-blue bg-cyber-blue/10'
                  : 'border-navy-500 text-gray-400 hover:border-gray-500'
              }`}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {/* Findings list */}
      <div className="mb-4 text-sm text-gray-400">
        Showing {filtered.length} of {findings.length} findings
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No findings match your filters"
          description="Try adjusting your severity or service filters."
        />
      ) : (
        filtered.map(f => (
          <FindingRow key={f.finding_id} finding={f} onRemediate={handleRemediate} />
        ))
      )}
    </MainLayout>
  )
}
