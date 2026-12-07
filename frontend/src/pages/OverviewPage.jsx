import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  BarChart, Bar, PieChart, Pie, Cell, Tooltip, ResponsiveContainer, XAxis, YAxis
} from 'recharts'
import {
  Users, Shield, Server, Database, AlertTriangle,
  TrendingUp, Clock, CheckCircle2, Play
} from 'lucide-react'
import { useApp } from '../context/AppContext'
import MainLayout from '../layouts/MainLayout'
import LoadingSpinner from '../components/common/LoadingSpinner'

const SEVERITY_COLORS = {
  CRITICAL: '#ff4757',
  HIGH: '#ff7675',
  MEDIUM: '#ffd32a',
  LOW: '#00ff88',
}

function MetricCard({ icon: Icon, label, value, sub, color = 'text-cyber-blue' }) {
  return (
    <div className="card">
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs text-gray-500 font-medium uppercase tracking-wide">{label}</span>
        <div className="p-2 bg-navy-600 rounded-lg">
          <Icon className={`h-4 w-4 ${color}`} />
        </div>
      </div>
      <div className={`text-3xl font-bold ${color}`}>{value ?? '—'}</div>
      {sub && <div className="text-xs text-gray-500 mt-1">{sub}</div>}
    </div>
  )
}

export default function OverviewPage() {
  const { scan, findings, account, isScanning, runScan, mode } = useApp()
  const navigate = useNavigate()

  const counts = {
    critical: findings.filter(f => f.severity === 'CRITICAL').length,
    high: findings.filter(f => f.severity === 'HIGH').length,
    medium: findings.filter(f => f.severity === 'MEDIUM').length,
    low: findings.filter(f => f.severity === 'LOW').length,
  }

  const severityData = [
    { name: 'Critical', value: counts.critical, fill: SEVERITY_COLORS.CRITICAL },
    { name: 'High', value: counts.high, fill: SEVERITY_COLORS.HIGH },
    { name: 'Medium', value: counts.medium, fill: SEVERITY_COLORS.MEDIUM },
    { name: 'Low', value: counts.low, fill: SEVERITY_COLORS.LOW },
  ].filter(d => d.value > 0)

  const serviceData = ['IAM', 'EC2', 'S3'].map(svc => ({
    name: svc,
    findings: findings.filter(f => f.service === svc).length,
  }))

  if (!scan && !isScanning) {
    return (
      <MainLayout title="Overview">
        <div className="flex flex-col items-center justify-center h-[70vh] gap-6">
          <div className="p-5 bg-cyber-blue/10 rounded-full border border-cyber-blue/20">
            <Shield className="h-16 w-16 text-cyber-blue" />
          </div>
          <div className="text-center">
            <h2 className="text-2xl font-bold text-white mb-2">AWS Security Copilot</h2>
            <p className="text-gray-400 max-w-md">
              AI-powered cloud security analysis. Run a demo scan to explore the platform, 
              or connect your AWS account for live analysis.
            </p>
          </div>
          <div className="flex gap-4">
            <button onClick={() => runScan('demo')} className="btn-primary text-base px-6 py-3">
              <Play className="h-5 w-5" /> Run Demo Scan
            </button>
          </div>
          <p className="text-xs text-gray-600">
            Demo mode uses sample AWS infrastructure data — no credentials required.
          </p>
        </div>
      </MainLayout>
    )
  }

  if (isScanning) {
    return (
      <MainLayout title="Overview">
        <div className="flex items-center justify-center h-[70vh]">
          <LoadingSpinner size="lg" text="Scanning AWS infrastructure..." />
        </div>
      </MainLayout>
    )
  }

  return (
    <MainLayout title="Overview">
      {/* Account Info Banner */}
      {account && (
        <div className="card mb-6 flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="p-2 bg-cyber-blue/10 rounded-lg">
              <CheckCircle2 className="h-5 w-5 text-cyber-blue" />
            </div>
            <div>
              <div className="text-sm font-semibold text-white">
                Account: {account.account_id || 'Demo Account'}
              </div>
              <div className="text-xs text-gray-400">
                {account.arn || account.account_arn || 'Demo Identity'} · Region: {account.region}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs text-gray-500">
            <Clock className="h-4 w-4" />
            {scan?.completed_at ? new Date(scan.completed_at).toLocaleString() : 'Just now'}
          </div>
        </div>
      )}

      {/* Resource counts */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
        <MetricCard icon={Users} label="IAM Users" value={scan?.resource_count ? '—' : 4} color="text-cyber-blue" />
        <MetricCard icon={Shield} label="IAM Roles" value={3} color="text-cyber-purple" />
        <MetricCard icon={Server} label="EC2 Instances" value={4} color="text-cyber-cyan" />
        <MetricCard icon={Database} label="S3 Buckets" value={5} color="text-cyber-green" />
      </div>

      {/* Severity cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
        <MetricCard icon={AlertTriangle} label="Critical" value={counts.critical} color="text-red-400" />
        <MetricCard icon={AlertTriangle} label="High" value={counts.high} color="text-orange-400" />
        <MetricCard icon={AlertTriangle} label="Medium" value={counts.medium} color="text-yellow-400" />
        <MetricCard icon={AlertTriangle} label="Low" value={counts.low} color="text-green-400" />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
        {/* Severity pie chart */}
        <div className="card">
          <h3 className="text-sm font-semibold text-gray-300 mb-4">Findings by Severity</h3>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={severityData}
                cx="50%"
                cy="50%"
                outerRadius={80}
                dataKey="value"
                label={({ name, value }) => `${name}: ${value}`}
                labelLine={false}
              >
                {severityData.map((entry, i) => (
                  <Cell key={i} fill={entry.fill} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ background: '#1a2235', border: '1px solid #243049', color: '#fff' }}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Service bar chart */}
        <div className="card">
          <h3 className="text-sm font-semibold text-gray-300 mb-4">Findings by Service</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={serviceData} margin={{ top: 5, right: 10, left: -20, bottom: 5 }}>
              <XAxis dataKey="name" tick={{ fill: '#9ca3af', fontSize: 12 }} />
              <YAxis tick={{ fill: '#9ca3af', fontSize: 12 }} />
              <Tooltip
                contentStyle={{ background: '#1a2235', border: '1px solid #243049', color: '#fff' }}
              />
              <Bar dataKey="findings" fill="#00d4ff" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Quick actions */}
      <div className="card">
        <h3 className="text-sm font-semibold text-gray-300 mb-4">Quick Actions</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            { label: 'View Findings', path: '/findings', color: 'text-red-400' },
            { label: 'Attack Paths', path: '/attack-paths', color: 'text-orange-400' },
            { label: 'AI Assistant', path: '/assistant', color: 'text-cyber-blue' },
            { label: 'Remediation', path: '/remediation', color: 'text-green-400' },
          ].map(({ label, path, color }) => (
            <button
              key={path}
              onClick={() => navigate(path)}
              className="p-3 bg-navy-600 hover:bg-navy-500 rounded-lg text-sm font-medium transition-colors border border-navy-500 hover:border-navy-400"
            >
              <span className={color}>{label}</span>
            </button>
          ))}
        </div>
      </div>
    </MainLayout>
  )
}
