import { useState, useEffect } from 'react'
import { Users, Shield, Server, Database, Lock, Globe, CheckCircle, XCircle } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import EmptyState from '../components/common/EmptyState'
import { useApp } from '../context/AppContext'
import { getIAMResources, getEC2Resources, getS3Resources } from '../services/api'

const TABS = [
  { id: 'iam', label: 'IAM', icon: Shield },
  { id: 'ec2', label: 'EC2', icon: Server },
  { id: 's3', label: 'S3', icon: Database },
]

function StatusIcon({ ok }) {
  return ok
    ? <CheckCircle className="h-4 w-4 text-green-400" />
    : <XCircle className="h-4 w-4 text-red-400" />
}

function IAMTab({ data }) {
  if (!data) return <EmptyState icon={Shield} title="No IAM data" description="Run a scan to see IAM resources." />

  return (
    <div className="space-y-6">
      {/* Users */}
      <div>
        <h3 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <Users className="h-4 w-4 text-cyber-blue" /> Users ({data.users?.length || 0})
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-xs text-gray-500 uppercase border-b border-navy-600">
                <th className="text-left pb-2 pr-4">Username</th>
                <th className="text-left pb-2 pr-4">Groups</th>
                <th className="text-left pb-2 pr-4">Attached Policies</th>
                <th className="text-left pb-2">Active Keys</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-600">
              {(data.users || []).map(u => (
                <tr key={u.resource_id} className="hover:bg-navy-700">
                  <td className="py-2 pr-4 text-white font-medium">{u.resource_name}</td>
                  <td className="py-2 pr-4 text-gray-400">{(u.groups || []).join(', ') || '—'}</td>
                  <td className="py-2 pr-4">
                    {(u.attached_policies || []).map(p => (
                      <span key={p.PolicyName} className={`text-xs mr-1 px-2 py-0.5 rounded-full border ${
                        p.PolicyName === 'AdministratorAccess'
                          ? 'text-red-400 bg-red-500/10 border-red-500/30'
                          : 'text-gray-400 bg-navy-600 border-navy-500'
                      }`}>
                        {p.PolicyName}
                      </span>
                    ))}
                  </td>
                  <td className="py-2 text-gray-400">
                    {(u.access_keys || []).filter(k => k.status === 'Active').length}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Roles */}
      <div>
        <h3 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <Shield className="h-4 w-4 text-cyber-purple" /> Roles ({data.roles?.length || 0})
        </h3>
        <div className="space-y-2">
          {(data.roles || []).map(r => (
            <div key={r.resource_id} className="card">
              <div className="flex items-start justify-between">
                <div>
                  <div className="text-sm font-medium text-white">{r.resource_name}</div>
                  <div className="text-xs text-gray-500 mt-0.5">{r.resource_arn}</div>
                </div>
                <div className="flex flex-wrap gap-1 ml-4">
                  {(r.attached_policies || []).map(p => (
                    <span key={p.PolicyName} className={`text-xs px-2 py-0.5 rounded-full border ${
                      p.PolicyName === 'AdministratorAccess'
                        ? 'text-red-400 bg-red-500/10 border-red-500/30'
                        : 'text-gray-400 bg-navy-600 border-navy-500'
                    }`}>
                      {p.PolicyName}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function EC2Tab({ data }) {
  if (!data) return <EmptyState icon={Server} title="No EC2 data" description="Run a scan to see EC2 resources." />

  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <Server className="h-4 w-4 text-cyber-cyan" /> Instances ({data.instances?.length || 0})
        </h3>
        <div className="space-y-3">
          {(data.instances || []).map(inst => (
            <div key={inst.resource_id} className="card">
              <div className="flex items-start justify-between">
                <div>
                  <div className="text-sm font-semibold text-white flex items-center gap-2">
                    {inst.resource_name}
                    <span className={`text-xs px-2 py-0.5 rounded-full ${
                      inst.state === 'running' ? 'text-green-400 bg-green-500/10' : 'text-gray-400 bg-navy-600'
                    }`}>
                      {inst.state}
                    </span>
                  </div>
                  <div className="text-xs text-gray-500 mt-1">{inst.resource_id} · {inst.instance_type}</div>
                </div>
                <div className="flex items-center gap-2">
                  {inst.public_ip ? (
                    <span className="flex items-center gap-1 text-xs text-orange-400">
                      <Globe className="h-3.5 w-3.5" /> {inst.public_ip}
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 text-xs text-green-400">
                      <Lock className="h-3.5 w-3.5" /> Private
                    </span>
                  )}
                </div>
              </div>
              <div className="mt-2 text-xs text-gray-500">
                SGs: {(inst.security_group_names || []).join(', ')}
                {inst.iam_profile_arn && <span className="ml-2">IAM: {inst.iam_profile_arn.split('/').pop()}</span>}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div>
        <h3 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          Security Groups ({data.security_groups?.length || 0})
        </h3>
        <div className="space-y-3">
          {(data.security_groups || []).map(sg => {
            const hasOpenRule = sg.inbound_rules?.some(r =>
              r.IpRanges?.some(c => c.CidrIp === '0.0.0.0/0')
            )
            return (
              <div key={sg.resource_id} className={`card ${hasOpenRule ? 'border-orange-500/30' : ''}`}>
                <div className="flex items-start justify-between">
                  <div>
                    <div className="text-sm font-medium text-white flex items-center gap-2">
                      {sg.resource_name}
                      {hasOpenRule && <span className="text-xs text-orange-400 bg-orange-500/10 px-2 py-0.5 rounded-full">Open Rules</span>}
                    </div>
                    <div className="text-xs text-gray-500 mt-0.5">{sg.resource_id}</div>
                  </div>
                  <div className="text-xs text-gray-500">
                    {sg.inbound_rules?.length || 0} inbound rules
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

function S3Tab({ data }) {
  if (!data) return <EmptyState icon={Database} title="No S3 data" description="Run a scan to see S3 resources." />

  return (
    <div>
      <h3 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
        <Database className="h-4 w-4 text-cyber-green" /> Buckets ({data.buckets?.length || 0})
      </h3>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-xs text-gray-500 uppercase border-b border-navy-600">
              <th className="text-left pb-2 pr-4">Bucket Name</th>
              <th className="text-left pb-2 pr-4">Region</th>
              <th className="text-center pb-2 pr-4">Public</th>
              <th className="text-center pb-2 pr-4">Encryption</th>
              <th className="text-center pb-2 pr-4">Versioning</th>
              <th className="text-center pb-2">Logging</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-navy-600">
            {(data.buckets || []).map(b => (
              <tr key={b.resource_id} className={`hover:bg-navy-700 ${b.is_public ? 'bg-red-500/5' : ''}`}>
                <td className="py-2 pr-4 text-white font-medium">{b.resource_name}</td>
                <td className="py-2 pr-4 text-gray-400">{b.region}</td>
                <td className="py-2 pr-4 text-center">
                  <StatusIcon ok={!b.is_public} />
                </td>
                <td className="py-2 pr-4 text-center">
                  <StatusIcon ok={!!b.encryption} />
                </td>
                <td className="py-2 pr-4 text-center">
                  <StatusIcon ok={b.versioning_status === 'Enabled'} />
                </td>
                <td className="py-2 text-center">
                  <StatusIcon ok={!!b.logging_enabled} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export default function ResourcesPage() {
  const { scan } = useApp()
  const [activeTab, setActiveTab] = useState('iam')
  const [iamData, setIamData] = useState(null)
  const [ec2Data, setEc2Data] = useState(null)
  const [s3Data, setS3Data] = useState(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!scan) return
    setLoading(true)
    Promise.all([
      getIAMResources(scan.scan_id),
      getEC2Resources(scan.scan_id),
      getS3Resources(scan.scan_id),
    ]).then(([iam, ec2, s3]) => {
      setIamData(iam.data)
      setEc2Data(ec2.data)
      setS3Data(s3.data)
    }).finally(() => setLoading(false))
  }, [scan])

  if (!scan) {
    return (
      <MainLayout title="AWS Resources">
        <EmptyState icon={Server} title="No scan data" description="Run a scan to see AWS resources." />
      </MainLayout>
    )
  }

  return (
    <MainLayout title="AWS Resources">
      {/* Tabs */}
      <div className="flex gap-1 mb-6 bg-navy-800 p-1 rounded-lg w-fit">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setActiveTab(id)}
            className={`flex items-center gap-2 px-4 py-2 rounded-md text-sm font-medium transition-all ${
              activeTab === id
                ? 'bg-navy-600 text-white shadow'
                : 'text-gray-400 hover:text-white'
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'iam' && <IAMTab data={iamData} />}
      {activeTab === 'ec2' && <EC2Tab data={ec2Data} />}
      {activeTab === 's3' && <S3Tab data={s3Data} />}
    </MainLayout>
  )
}
