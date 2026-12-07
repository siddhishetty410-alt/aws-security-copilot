import { useState, useEffect } from 'react'
import { Settings, Wifi, WifiOff, CheckCircle, XCircle, Info, Shield } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import { getStatus, getHealth } from '../services/api'
import { useApp } from '../context/AppContext'

function SettingRow({ label, value, status, description }) {
  return (
    <div className="flex items-start justify-between py-4 border-b border-navy-600">
      <div className="flex-1">
        <div className="text-sm font-medium text-white">{label}</div>
        {description && <div className="text-xs text-gray-500 mt-0.5">{description}</div>}
      </div>
      <div className="flex flex-col items-end gap-1 ml-4">
        {status !== undefined && (
          <div className="flex items-center gap-1">
            {status ? (
              <CheckCircle className="h-4 w-4 text-green-400" />
            ) : (
              <XCircle className="h-4 w-4 text-gray-500" />
            )}
          </div>
        )}
        {value !== undefined && (
          <span className="text-sm text-gray-300 font-mono">{String(value)}</span>
        )}
      </div>
    </div>
  )
}

export default function SettingsPage() {
  const { mode, appStatus } = useApp()
  const [status, setStatus] = useState(null)
  const [health, setHealth] = useState(null)

  useEffect(() => {
    Promise.all([getStatus(), getHealth()]).then(([s, h]) => {
      setStatus(s.data)
      setHealth(h.data)
    }).catch(console.error)
  }, [])

  return (
    <MainLayout title="Settings">
      <div className="max-w-2xl space-y-6">
        {/* Application status */}
        <div className="card">
          <div className="flex items-center gap-2 mb-4">
            <Shield className="h-4 w-4 text-cyber-blue" />
            <span className="text-sm font-semibold text-white">Application Status</span>
          </div>
          <SettingRow
            label="Backend Server"
            description="FastAPI server health"
            status={!!health}
            value={health?.status || 'Unknown'}
          />
          <SettingRow
            label="Application Mode"
            description="Controls whether real AWS data or demo data is used"
            value={status?.mode?.toUpperCase() || mode.toUpperCase()}
          />
          <SettingRow
            label="AWS Region"
            description="Default region for resource discovery"
            value={status?.region || 'us-east-1'}
          />
          <SettingRow
            label="Application Version"
            value={status?.version || '1.0.0'}
          />
        </div>

        {/* Amazon Bedrock */}
        <div className="card">
          <div className="flex items-center gap-2 mb-4">
            <Info className="h-4 w-4 text-cyber-purple" />
            <span className="text-sm font-semibold text-white">Amazon Bedrock (AI Assistant)</span>
          </div>
          <SettingRow
            label="Bedrock Configured"
            description="Set BEDROCK_ENABLED=true in .env to enable"
            status={status?.bedrock_enabled}
            value={status?.bedrock_enabled ? 'Enabled' : 'Disabled'}
          />
          <SettingRow
            label="Bedrock Available"
            description="Whether the AI assistant can connect to Bedrock"
            status={status?.bedrock_available}
            value={status?.bedrock_available ? 'Connected' : 'Not connected'}
          />
          <div className="mt-3 p-3 bg-navy-900 border border-navy-500 rounded-lg text-xs text-gray-400">
            When Bedrock is not configured, the AI assistant uses pre-written expert responses
            clearly labelled as demo responses. Configure the following in your .env file to enable live AI:
            <code className="block mt-2 text-green-400">
              BEDROCK_ENABLED=true<br />
              BEDROCK_REGION=us-east-1<br />
              BEDROCK_MODEL_ID=anthropic.claude-3-sonnet-20240229-v1:0
            </code>
          </div>
        </div>

        {/* AWS Connection */}
        <div className="card">
          <div className="flex items-center gap-2 mb-4">
            <Wifi className="h-4 w-4 text-cyber-cyan" />
            <span className="text-sm font-semibold text-white">AWS Connection</span>
          </div>
          <SettingRow
            label="Current Mode"
            description="Switch by setting APP_MODE in .env"
            value={mode === 'demo' ? 'DEMO (no AWS credentials needed)' : 'LIVE (uses AWS credentials)'}
          />
          <div className="mt-3 p-3 bg-navy-900 border border-navy-500 rounded-lg text-xs text-gray-400">
            <strong className="text-white">To enable Live AWS Mode:</strong>
            <ol className="mt-2 space-y-1 list-decimal list-inside">
              <li>Set APP_MODE=live in backend/.env</li>
              <li>Configure AWS credentials via environment variables or ~/.aws/credentials</li>
              <li>Ensure your IAM identity has the read-only permissions listed in docs/aws_setup.md</li>
              <li>Restart the backend server</li>
            </ol>
            <p className="mt-2 text-yellow-400">
              ⚠️ AWS Security Copilot only uses read-only permissions. It never modifies AWS resources.
            </p>
          </div>
        </div>

        {/* Security notes */}
        <div className="card border-yellow-500/20">
          <div className="flex items-center gap-2 mb-3">
            <Info className="h-4 w-4 text-yellow-400" />
            <span className="text-sm font-semibold text-yellow-400">Security Notes</span>
          </div>
          <ul className="text-xs text-gray-400 space-y-2">
            <li>• AWS credentials are never stored in the database or transmitted to the frontend.</li>
            <li>• Generated Terraform and CLI code is for review only — it is never executed automatically.</li>
            <li>• Demo data and live AWS data are strictly separated and never mixed.</li>
            <li>• The .env file is excluded from version control via .gitignore.</li>
          </ul>
        </div>
      </div>
    </MainLayout>
  )
}
