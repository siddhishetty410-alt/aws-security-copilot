import { useState, useEffect } from 'react'
import { useLocation } from 'react-router-dom'
import { Wrench, Copy, Check, AlertTriangle, Terminal, Code2, Info } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import EmptyState from '../components/common/EmptyState'
import SeverityBadge from '../components/common/SeverityBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import { useApp } from '../context/AppContext'
import { generateRemediation } from '../services/api'

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    await navigator.clipboard.writeText(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }
  return (
    <button onClick={copy} className="p-1.5 hover:bg-navy-600 rounded text-gray-400 hover:text-white transition-colors">
      {copied ? <Check className="h-4 w-4 text-green-400" /> : <Copy className="h-4 w-4" />}
    </button>
  )
}

function CodePanel({ title, icon: Icon, code, lang = 'bash' }) {
  if (!code) return null
  return (
    <div className="card">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-cyber-blue" />
          <span className="text-sm font-semibold text-white">{title}</span>
        </div>
        <CopyButton text={code} />
      </div>
      <div className="bg-navy-900 border border-navy-500 rounded-lg p-4 overflow-auto max-h-96">
        <pre className="text-xs text-green-400 font-mono leading-relaxed whitespace-pre-wrap">{code}</pre>
      </div>
    </div>
  )
}

export default function RemediationPage() {
  const { findings, scan } = useApp()
  const location = useLocation()
  const [selectedFinding, setSelectedFinding] = useState(location.state?.finding || null)
  const [remediation, setRemediation] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (location.state?.finding) {
      setSelectedFinding(location.state.finding)
    }
  }, [location.state])

  const generate = async (finding) => {
    setLoading(true)
    setError(null)
    setRemediation(null)
    try {
      const { data } = await generateRemediation(finding.finding_id, finding.scan_id)
      setRemediation(data)
    } catch (err) {
      setError(err.message || 'Failed to generate remediation')
    } finally {
      setLoading(false)
    }
  }

  if (!scan) {
    return (
      <MainLayout title="Remediation Center">
        <EmptyState icon={Wrench} title="No scan data" description="Run a scan to generate remediation code." />
      </MainLayout>
    )
  }

  return (
    <MainLayout title="Remediation Center">
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Finding selector */}
        <div className="xl:col-span-1">
          <div className="card mb-4">
            <div className="flex items-center gap-2 mb-3">
              <AlertTriangle className="h-4 w-4 text-orange-400" />
              <span className="text-sm font-semibold text-white">Select a Finding</span>
            </div>
            <p className="text-xs text-gray-500">
              Click a finding to generate Terraform and CLI remediation code.
            </p>
          </div>

          <div className="space-y-2 max-h-[70vh] overflow-y-auto">
            {findings.slice(0, 30).map(f => (
              <button
                key={f.finding_id}
                onClick={() => { setSelectedFinding(f); setRemediation(null); setError(null) }}
                className={`w-full text-left p-3 rounded-lg border transition-all ${
                  selectedFinding?.finding_id === f.finding_id
                    ? 'border-cyber-blue bg-cyber-blue/5'
                    : 'border-navy-600 hover:border-navy-500 bg-navy-700'
                }`}
              >
                <div className="flex items-start justify-between gap-2 mb-1">
                  <span className="text-xs font-semibold text-white leading-tight">{f.title}</span>
                  <SeverityBadge severity={f.severity} />
                </div>
                <div className="text-xs text-gray-500">{f.service} · {f.resource_name}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Remediation panel */}
        <div className="xl:col-span-2 space-y-4">
          {!selectedFinding && (
            <EmptyState
              icon={Wrench}
              title="Select a finding"
              description="Choose a security finding from the left to generate remediation code."
            />
          )}

          {selectedFinding && !remediation && !loading && (
            <div className="card">
              <div className="flex items-start justify-between mb-4">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <SeverityBadge severity={selectedFinding.severity} />
                    <span className="text-sm font-semibold text-white">{selectedFinding.title}</span>
                  </div>
                  <div className="text-xs text-gray-400">{selectedFinding.service} · {selectedFinding.resource_name}</div>
                </div>
              </div>
              <p className="text-sm text-gray-300 mb-4">{selectedFinding.description}</p>
              {error && (
                <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-red-400">
                  {error}
                </div>
              )}
              <div className="p-3 bg-yellow-500/5 border border-yellow-500/20 rounded-lg mb-4">
                <p className="text-xs text-yellow-400 flex items-center gap-2">
                  <Info className="h-3.5 w-3.5" />
                  Generated code is for review only. Never execute automatically without understanding the impact.
                </p>
              </div>
              <button onClick={() => generate(selectedFinding)} className="btn-primary">
                <Wrench className="h-4 w-4" /> Generate Remediation Code
              </button>
            </div>
          )}

          {loading && (
            <div className="card flex items-center justify-center py-12">
              <LoadingSpinner text="Generating remediation code..." />
            </div>
          )}

          {remediation && (
            <div className="space-y-4">
              {/* Finding summary */}
              <div className="card">
                <div className="flex items-center gap-2 mb-2">
                  <Info className="h-4 w-4 text-cyber-blue" />
                  <span className="text-sm font-semibold text-white">Remediation Summary</span>
                </div>
                <div className="prose prose-invert prose-sm max-w-none text-gray-300">
                  <p>{remediation.explanation}</p>
                  {remediation.expected_improvement && (
                    <div className="mt-2 p-3 bg-green-500/5 border border-green-500/20 rounded-lg">
                      <p className="text-xs text-green-400">{remediation.expected_improvement}</p>
                    </div>
                  )}
                </div>
              </div>

              {/* Terraform code */}
              <CodePanel
                title="Terraform Configuration"
                icon={Code2}
                code={remediation.terraform_code}
                lang="hcl"
              />

              {/* CLI commands */}
              <CodePanel
                title="AWS CLI Commands"
                icon={Terminal}
                code={remediation.cli_commands}
                lang="bash"
              />

              {/* Verification steps */}
              {remediation.verification_steps && (
                <div className="card">
                  <div className="flex items-center gap-2 mb-2">
                    <Check className="h-4 w-4 text-green-400" />
                    <span className="text-sm font-semibold text-white">Verification Steps</span>
                  </div>
                  <p className="text-sm text-gray-300 whitespace-pre-wrap">{remediation.verification_steps}</p>
                </div>
              )}

              <button
                onClick={() => { setRemediation(null) }}
                className="btn-primary w-full justify-center"
              >
                <Wrench className="h-4 w-4" /> Regenerate
              </button>
            </div>
          )}
        </div>
      </div>
    </MainLayout>
  )
}
