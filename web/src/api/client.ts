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
// Open console mode: there is no login page, so the client assumes the
// local-admin identity the server grants unauthenticated console requests.
export function getUser(): SessionUser {
  try {
    const stored = JSON.parse(localStorage.getItem(USER_KEY) ?? 'null') as SessionUser | null
    if (stored) return stored
  } catch {
    /* fall through to the default identity */
  }
  return { email: 'local-admin', role: 'admin' }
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
    throw new ApiError(401, 'authentication required (server is not in open console mode)')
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
