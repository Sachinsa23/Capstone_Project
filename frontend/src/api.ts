export type DeviceType = 'router' | 'switch' | 'server'
export type DeviceStatus = 'online' | 'offline'

export type Device = {
  device_id: string
  name: string
  device_type: DeviceType
  ip_address: string
  status: DeviceStatus
}

export type DeviceCreate = {
  name: string
  device_type: DeviceType
  ip_address: string
}

export type DeviceTypeAnalytics = {
  device_type: DeviceType
  total_count: number
  online_count: number
  offline_count: number
}

export type DeviceAlertCount = {
  device_id: string
  device_name: string
  alert_count: number
}

export type LatestDeviceAlert = {
  alert_id: number
  device_id: string
  device_name: string | null
  message: string
  timestamp: string
}

export type DeviceAnalytics = {
  total_devices: number
  online_count: number
  offline_count: number
  device_type_breakdown: DeviceTypeAnalytics[]
  total_alerts: number
  alert_counts_by_device: DeviceAlertCount[]
  repeated_alert_devices: DeviceAlertCount[]
  latest_alerts: LatestDeviceAlert[]
}

function checkSession(response: Response): Response {
  if (response.status === 401) window.dispatchEvent(new Event('netpulse-session-expired'))
  return response
}

export async function getSession(): Promise<string | null> {
  const response = await fetch('/auth/session')
  if (response.status === 401) return null
  if (!response.ok) throw new Error('Unable to check your session.')
  const result: { username: string } = await response.json()
  return result.username
}

export async function login(username: string, password: string): Promise<string> {
  const response = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NetPulse-Request': '1' },
    body: JSON.stringify({ username, password }),
  })
  if (response.status === 401) throw new Error('Invalid username or password.')
  if (!response.ok) throw new Error('Unable to sign in. Please try again.')
  const result: { username: string } = await response.json()
  return result.username
}

export async function logout(): Promise<void> {
  const response = await fetch('/auth/logout', {
    method: 'POST', headers: { 'X-NetPulse-Request': '1' },
  })
  if (!response.ok && response.status !== 401) throw new Error('Unable to sign out. Please try again.')
}

export async function listDevices(params: URLSearchParams, signal: AbortSignal): Promise<Device[]> {
  const query = params.toString()
  const response = checkSession(await fetch(`/devices${query ? `?${query}` : ''}`, { signal }))
  if (!response.ok) throw new Error('Unable to load devices')
  return response.json() as Promise<Device[]>
}

export async function registerDevice(device: DeviceCreate): Promise<Device> {
  const response = checkSession(await fetch('/devices', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NetPulse-Request': '1' },
    body: JSON.stringify(device),
  }))
  if (!response.ok) {
    const body: { detail?: string | { msg?: string }[] } = await response.json().catch(() => ({}))
    const detail = typeof body.detail === 'string'
      ? body.detail
      : body.detail?.map((error) => error.msg).filter(Boolean).join('. ')
    throw new Error(detail || `Registration failed (${response.status}).`)
  }
  return response.json() as Promise<Device>
}

export async function getDeviceAnalytics(signal: AbortSignal): Promise<DeviceAnalytics> {
  const response = checkSession(await fetch('/analytics/devices', { signal }))
  if (!response.ok) throw new Error('Unable to load device analytics')
  return response.json() as Promise<DeviceAnalytics>
}