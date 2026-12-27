import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { ConnectionStatus } from '../features/connection/ConnectionStatus'
import '../styles/index.css'

const root = document.getElementById('root')
if (!root) throw new Error('Falta el elemento #root')
createRoot(root).render(<StrictMode><ConnectionStatus /></StrictMode>)
