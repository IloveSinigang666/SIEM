const TOKEN_KEY = 'aegis_token'
const USER_KEY = 'aegis_user'

export interface SessionUser {
  email: string
  name?: string
  role: string
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}
export function setToken(t: string) {
  localStorage.setItem(TOKEN_KEY, t)
}
export function getUser(): SessionUser | null {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY) ?? 'null') as SessionUser
  } catch {
    return null
  }
}
export function setUser(u: SessionUser) {
  localStorage.setItem(USER_KEY, JSON.stringify(u))
}
export function clearSession() {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(USER_KEY)
}

export function canMutate(): boolean {
  const role = getUser()?.role
  return role === 'admin' || role === 'analyst'
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((opts.headers as Record<string, string>) ?? {}),
  }
  const tok = getToken()
  if (tok) headers.Authorization = `Bearer ${tok}`

  const res = await fetch(path, { ...opts, headers })
  if (res.status === 401) {
    clearSession()
    window.location.href = '/login'
    throw new ApiError(401, 'session expired')
  }
  if (!res.ok) {
    let msg = res.statusText
    try {
      const body = (await res.json()) as { error?: string }
      if (body.error) msg = body.error
    } catch {
      /* not json */
    }
    throw new ApiError(res.status, msg)
  }
  return (await res.json()) as T
}

// wsUrl builds the live-stream URL; browsers cannot set headers on WS
// handshakes, so the JWT rides in the query string.
export function wsUrl(): string {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  return `${proto}://${location.host}/api/v1/ws?token=${getToken() ?? ''}`
}
