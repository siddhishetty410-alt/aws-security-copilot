import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
  timeout: 60000,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const message = error.response?.data?.detail || error.message || 'An error occurred'
    console.error('API Error:', message)
    return Promise.reject({ message, status: error.response?.status })
  }
)

// ── Scan endpoints ──────────────────────────────────────────────
export const triggerScan = (mode = 'demo') => api.post('/scan', { mode })
export const getScans = () => api.get('/scan')
export const getLatestScan = () => api.get('/scan/latest')
export const getScan = (scanId) => api.get(`/scan/${scanId}`)

// ── AWS resource endpoints ──────────────────────────────────────
export const getAccountInfo = () => api.get('/aws/account')
export const getAllResources = (scanId) => api.get('/aws/resources', { params: { scan_id: scanId } })
export const getIAMResources = (scanId) => api.get('/aws/iam', { params: { scan_id: scanId } })
export const getEC2Resources = (scanId) => api.get('/aws/ec2', { params: { scan_id: scanId } })
export const getS3Resources = (scanId) => api.get('/aws/s3', { params: { scan_id: scanId } })

// ── Findings endpoints ──────────────────────────────────────────
export const getFindings = (params = {}) => api.get('/findings', { params })
export const getFinding = (findingId) => api.get(`/findings/${findingId}`)

// ── Graph / attack path endpoints ───────────────────────────────
export const getGraph = (scanId) => api.get('/graph', { params: { scan_id: scanId } })
export const getAttackPaths = (scanId) => api.get('/attack-paths', { params: { scan_id: scanId } })
export const getAttackPath = (pathId) => api.get(`/attack-paths/${pathId}`)

// ── AI Assistant endpoints ──────────────────────────────────────
export const sendMessage = (message, sessionId, scanId) =>
  api.post('/assistant/chat', { message, session_id: sessionId, scan_id: scanId })
export const getHistory = (sessionId) => api.get(`/assistant/history/${sessionId}`)

// ── Remediation endpoints ───────────────────────────────────────
export const generateRemediation = (findingId, scanId) =>
  api.post('/remediation/generate', { finding_id: findingId, scan_id: scanId })
export const getRemediation = (findingId) => api.get(`/remediation/${findingId}`)

// ── Status endpoint ─────────────────────────────────────────────
export const getStatus = () => api.get('/status')
export const getHealth = () => api.get('/health')

export default api
