import React, { createContext, useContext, useState, useCallback } from 'react'
import { triggerScan, getAccountInfo, getFindings, getGraph, getStatus } from '../services/api'

const AppContext = createContext(null)

export function AppProvider({ children }) {
  const [scan, setScan] = useState(null)          // current scan summary
  const [findings, setFindings] = useState([])
  const [graphData, setGraphData] = useState(null)
  const [account, setAccount] = useState(null)
  const [appStatus, setAppStatus] = useState(null)
  const [isScanning, setIsScanning] = useState(false)
  const [scanError, setScanError] = useState(null)
  const [mode, setMode] = useState('demo')         // 'demo' | 'live'

  const loadStatus = useCallback(async () => {
    try {
      const { data } = await getStatus()
      setAppStatus(data)
      setMode(data.mode || 'demo')
    } catch (err) {
      console.warn('Could not load status:', err)
    }
  }, [])

  const loadAccount = useCallback(async () => {
    try {
      const { data } = await getAccountInfo()
      setAccount(data)
    } catch (err) {
      console.warn('Could not load account info:', err)
    }
  }, [])

  const runScan = useCallback(async (scanMode = 'demo') => {
    setIsScanning(true)
    setScanError(null)
    try {
      const { data: scanResult } = await triggerScan(scanMode)
      setScan(scanResult)
      setMode(scanMode)

      // Load findings and graph after scan
      const [findingsResp, graphResp, accountResp] = await Promise.all([
        getFindings({ scan_id: scanResult.scan_id }),
        getGraph(scanResult.scan_id),
        getAccountInfo(),
      ])
      setFindings(findingsResp.data.findings || [])
      setGraphData(graphResp.data)
      setAccount(accountResp.data)
    } catch (err) {
      setScanError(err.message || 'Scan failed')
      console.error('Scan error:', err)
    } finally {
      setIsScanning(false)
    }
  }, [])

  const value = {
    scan, findings, graphData, account, appStatus,
    isScanning, scanError, mode,
    runScan, loadStatus, loadAccount,
    setFindings, setGraphData,
  }

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>
}

export function useApp() {
  const ctx = useContext(AppContext)
  if (!ctx) throw new Error('useApp must be used within AppProvider')
  return ctx
}
