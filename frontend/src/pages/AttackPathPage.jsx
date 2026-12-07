import { useState, useEffect, useCallback } from 'react'
import ReactFlow, {
  Background, Controls, MiniMap,
  useNodesState, useEdgesState,
} from 'reactflow'
import 'reactflow/dist/style.css'
import { GitBranch, AlertTriangle, Info } from 'lucide-react'
import MainLayout from '../layouts/MainLayout'
import EmptyState from '../components/common/EmptyState'
import SeverityBadge from '../components/common/SeverityBadge'
import { useApp } from '../context/AppContext'
import { getAttackPaths } from '../services/api'

// Node type color map
const NODE_COLORS = {
  iam_user:       '#6366f1',
  iam_role:       '#8b5cf6',
  iam_group:      '#a78bfa',
  iam_policy:     '#c4b5fd',
  ec2_instance:   '#00d4ff',
  s3_bucket:      '#00ff88',
  security_group: '#ffd32a',
  aws_account:    '#ff7675',
}

const RISK_BORDER = {
  CRITICAL: '#ff4757',
  HIGH:     '#ff7675',
  MEDIUM:   '#ffd32a',
  LOW:      '#00ff88',
  NONE:     '#243049',
}

function buildFlowNodes(graphNodes) {
  const cols = 5
  return graphNodes.map((n, i) => ({
    id: n.id,
    position: { x: (i % cols) * 180 + 40, y: Math.floor(i / cols) * 120 + 40 },
    data: {
      label: (
        <div className="text-center">
          <div className="text-xs font-bold" style={{ color: NODE_COLORS[n.type] || '#fff' }}>
            {n.type?.replace('_', ' ').toUpperCase()}
          </div>
          <div className="text-xs text-white truncate max-w-[120px]">{n.label}</div>
        </div>
      ),
      ...n,
    },
    style: {
      background: '#111827',
      border: `2px solid ${RISK_BORDER[n.risk_level] || RISK_BORDER.NONE}`,
      borderRadius: 8,
      padding: '8px 12px',
      color: '#fff',
      fontSize: 11,
      minWidth: 130,
    },
  }))
}

function buildFlowEdges(graphEdges) {
  return graphEdges.map(e => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label,
    animated: e.is_risky,
    style: { stroke: e.is_risky ? '#ff4757' : '#374151', strokeWidth: e.is_risky ? 2 : 1 },
    labelStyle: { fill: '#9ca3af', fontSize: 10 },
    type: 'default',
  }))
}

export default function AttackPathPage() {
  const { scan, graphData } = useApp()
  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [edges, setEdges, onEdgesChange] = useEdgesState([])
  const [attackPaths, setAttackPaths] = useState([])
  const [selectedPath, setSelectedPath] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)

  useEffect(() => {
    if (graphData) {
      setNodes(buildFlowNodes(graphData.nodes || []))
      setEdges(buildFlowEdges(graphData.edges || []))
      setAttackPaths(graphData.attack_paths || [])
    }
  }, [graphData])

  useEffect(() => {
    if (!scan) return
    getAttackPaths(scan.scan_id).then(({ data }) => {
      setAttackPaths(data.attack_paths || [])
    }).catch(console.error)
  }, [scan])

  const onNodeClick = useCallback((event, node) => {
    setSelectedNode(node.data)
    setSelectedPath(null)
  }, [])

  if (!scan) {
    return (
      <MainLayout title="Attack Path Analysis">
        <EmptyState
          icon={GitBranch}
          title="No graph data available"
          description="Run a scan to build the attack path graph."
        />
      </MainLayout>
    )
  }

  return (
    <MainLayout title="Attack Path Analysis">
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6 h-[calc(100vh-140px)]">
        {/* Graph panel */}
        <div className="xl:col-span-3 card p-0 overflow-hidden" style={{ minHeight: 500 }}>
          <div className="p-3 border-b border-navy-600 flex items-center justify-between">
            <span className="text-sm font-semibold text-gray-300">
              Resource Relationship Graph · {nodes.length} nodes · {edges.length} edges
            </span>
            <div className="flex items-center gap-3 text-xs text-gray-500">
              <span className="flex items-center gap-1">
                <span className="w-3 h-0.5 bg-red-400 inline-block" /> Risky path
              </span>
              <span className="flex items-center gap-1">
                <span className="w-3 h-0.5 bg-gray-600 inline-block" /> Relationship
              </span>
            </div>
          </div>
          <div style={{ height: 'calc(100% - 48px)' }}>
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              fitView
              fitViewOptions={{ padding: 0.2 }}
            >
              <Background color="#1a2235" gap={20} />
              <Controls />
              <MiniMap
                style={{ background: '#0d1226' }}
                nodeColor={n => NODE_COLORS[n.data?.type] || '#374151'}
              />
            </ReactFlow>
          </div>
        </div>

        {/* Side panel */}
        <div className="xl:col-span-1 flex flex-col gap-4 overflow-y-auto">
          {/* Selected node details */}
          {selectedNode && (
            <div className="card">
              <div className="flex items-center gap-2 mb-3">
                <Info className="h-4 w-4 text-cyber-blue" />
                <span className="text-sm font-semibold text-white">Node Details</span>
              </div>
              <div className="space-y-2 text-xs">
                <div><span className="text-gray-400">Type: </span><span className="text-white">{selectedNode.type}</span></div>
                <div><span className="text-gray-400">Name: </span><span className="text-white">{selectedNode.label}</span></div>
                {selectedNode.risk_level && selectedNode.risk_level !== 'NONE' && (
                  <div><span className="text-gray-400">Risk: </span><SeverityBadge severity={selectedNode.risk_level} /></div>
                )}
                <div><span className="text-gray-400">Service: </span><span className="text-white">{selectedNode.service}</span></div>
                {selectedNode.properties?.region && (
                  <div><span className="text-gray-400">Region: </span><span className="text-white">{selectedNode.properties.region}</span></div>
                )}
              </div>
            </div>
          )}

          {/* Attack paths */}
          <div className="card flex-1">
            <div className="flex items-center gap-2 mb-3">
              <AlertTriangle className="h-4 w-4 text-orange-400" />
              <span className="text-sm font-semibold text-white">
                Attack Paths ({attackPaths.length})
              </span>
            </div>
            {attackPaths.length === 0 ? (
              <p className="text-xs text-gray-500">No high-risk paths identified in this scan.</p>
            ) : (
              <div className="space-y-3">
                {attackPaths.map(path => (
                  <div
                    key={path.path_id}
                    className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                      selectedPath?.path_id === path.path_id
                        ? 'border-cyber-blue bg-cyber-blue/5'
                        : 'border-navy-500 hover:border-navy-400'
                    }`}
                    onClick={() => { setSelectedPath(path); setSelectedNode(null) }}
                  >
                    <div className="flex items-start justify-between gap-2 mb-1">
                      <span className="text-xs font-semibold text-white leading-tight">
                        {path.title}
                      </span>
                      <SeverityBadge severity={path.risk_level} />
                    </div>
                    <p className="text-xs text-gray-500 leading-tight line-clamp-2">
                      {path.description?.split('\n')[0]}
                    </p>
                    {selectedPath?.path_id === path.path_id && (
                      <div className="mt-3 pt-3 border-t border-navy-600">
                        <div className="text-xs font-semibold text-gray-400 mb-1">Path</div>
                        <div className="flex flex-wrap gap-1">
                          {path.path_nodes.map((n, i) => (
                            <span key={i} className="text-xs text-gray-300">
                              {i > 0 && <span className="text-gray-600 mx-1">→</span>}
                              {n.split(':').pop()?.slice(0, 20)}
                            </span>
                          ))}
                        </div>
                        {path.mitigation && (
                          <div className="mt-2">
                            <div className="text-xs font-semibold text-gray-400 mb-1">Mitigation</div>
                            <p className="text-xs text-gray-400 line-clamp-3">{path.mitigation}</p>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </MainLayout>
  )
}
