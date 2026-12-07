import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard, Server, ShieldAlert, GitBranch,
  Bot, Wrench, History, Settings, Shield, Wifi, WifiOff
} from 'lucide-react'
import { useApp } from '../context/AppContext'
import clsx from 'clsx'

const navItems = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/resources', label: 'AWS Resources', icon: Server },
  { to: '/findings', label: 'Security Findings', icon: ShieldAlert },
  { to: '/attack-paths', label: 'Attack Paths', icon: GitBranch },
  { to: '/assistant', label: 'AI Assistant', icon: Bot },
  { to: '/remediation', label: 'Remediation', icon: Wrench },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export default function Sidebar() {
  const { scan, mode, appStatus } = useApp()

  return (
    <aside className="w-64 h-screen bg-navy-800 border-r border-navy-600 flex flex-col fixed left-0 top-0 z-50">
      {/* Logo */}
      <div className="px-4 py-5 border-b border-navy-600">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-cyber-blue/10 rounded-lg border border-cyber-blue/20">
            <Shield className="h-5 w-5 text-cyber-blue" />
          </div>
          <div>
            <div className="text-sm font-bold text-white">AWS Security</div>
            <div className="text-xs text-cyber-blue font-semibold">COPILOT</div>
          </div>
        </div>
      </div>

      {/* Mode indicator */}
      <div className="px-4 py-3 border-b border-navy-600">
        <div className={clsx(
          'flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold',
          mode === 'demo'
            ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20'
            : 'bg-green-500/10 text-green-400 border border-green-500/20'
        )}>
          {mode === 'demo' ? (
            <WifiOff className="h-3.5 w-3.5" />
          ) : (
            <Wifi className="h-3.5 w-3.5" />
          )}
          {mode === 'demo' ? 'DEMO MODE' : 'LIVE AWS MODE'}
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {navItems.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              clsx('sidebar-link', isActive && 'active')
            }
          >
            <Icon className="h-4 w-4 flex-shrink-0" />
            {label}
          </NavLink>
        ))}
      </nav>

      {/* Scan status footer */}
      {scan && (
        <div className="px-4 py-3 border-t border-navy-600 text-xs text-gray-500">
          <div className="text-gray-400 font-medium mb-1">Last Scan</div>
          <div>
            {scan.finding_count} findings &bull;{' '}
            <span className="text-red-400">{scan.critical_count}C</span>{' '}
            <span className="text-orange-400">{scan.high_count}H</span>{' '}
            <span className="text-yellow-400">{scan.medium_count}M</span>{' '}
            <span className="text-green-400">{scan.low_count}L</span>
          </div>
        </div>
      )}
    </aside>
  )
}
