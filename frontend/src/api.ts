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

export type UserProfile = {
  username: string
  role: 'admin' | 'viewer'
  is_active: boolean
  created_at: string
}

export class ApiError extends Error {
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function login(username: string, password: string): Promise<string> {
  const response = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (response.status === 401) throw new Error('Invalid username or password.')
  if (!response.ok) throw new Error('Unable to sign in. Please try again.')
  const result: { access_token: string } = await response.json()
  return result.access_token
}

async function request(path: string, token: string, options: RequestInit = {}): Promise<Response> {
  if (!path.startsWith('/') || path.startsWith('//')) throw new Error('Invalid API path')
  const headers = new Headers(options.headers)
  headers.set('Authorization', `Bearer ${token}`)
  const response = await fetch(path, { ...options, headers })
  if (response.status === 401) {
    window.dispatchEvent(new CustomEvent('netpulse-session-expired', { detail: token }))
    throw new ApiError(401, 'Your session has expired. Please sign in again.')
  }
  if (response.status === 403) throw new ApiError(403, 'You do not have permission for this action.')
  return response
}

export async function getProfile(token: string): Promise<UserProfile> {
  const response = await request('/auth/me', token)
  if (!response.ok) throw new ApiError(response.status, 'Unable to load your profile.')
  return response.json() as Promise<UserProfile>
}

export async function listDevices(token: string, params: URLSearchParams, signal: AbortSignal): Promise<Device[]> {
  const query = params.toString()
  const response = await request(`/devices${query ? `?${query}` : ''}`, token, { signal })
  if (!response.ok) throw new Error('Unable to load devices')
  return response.json() as Promise<Device[]>
}

export async function registerDevice(token: string, device: DeviceCreate): Promise<Device> {
  const response = await request('/devices', token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(device),
  })
  if (!response.ok) {
    const body: { detail?: string | { msg?: string }[] } = await response.json().catch(() => ({}))
    const detail = typeof body.detail === 'string'
      ? body.detail
      : body.detail?.map((error) => error.msg).filter(Boolean).join('. ')
    throw new Error(detail || `Registration failed (${response.status}).`)
  }
  return response.json() as Promise<Device>
}

export async function updateDeviceStatus(token: string, deviceId: string, status: DeviceStatus): Promise<Device> {
  const response = await request(`/devices/${encodeURIComponent(deviceId)}/status`, token, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  })
  if (!response.ok) throw new ApiError(response.status, `Unable to update device (${response.status}).`)
  return response.json() as Promise<Device>
}

export async function getDeviceAnalytics(token: string, signal: AbortSignal): Promise<DeviceAnalytics> {
  const response = await request('/analytics/devices', token, { signal })
  if (!response.ok) throw new Error('Unable to load device analytics')
  return response.json() as Promise<DeviceAnalytics>
}