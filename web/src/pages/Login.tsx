import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, setToken, setUser } from '../api/client'
import { Icon } from '../components/Icon'

export function Login() {
  const nav = useNavigate()
  const [email, setEmail] = useState('admin@aegis.local')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const res = await api<{ token: string; user: { email: string; name: string; role: string } }>(
        '/api/v1/auth/login',
        { method: 'POST', body: JSON.stringify({ email, password }) },
      )
      setToken(res.token)
      setUser(res.user)
      nav('/')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'login failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auth">
      {/* Left: Login form */}
      <div className="auth-form-wrap">
        <div className="auth-card">
          <div style={{ display: 'flex', justifyContent: 'center', marginBottom: 28 }}>
            <div className="auth-tabs">
              <button className="active">
                <Icon name="lock" className="ic ic-sm" />
                Login
              </button>
              <button onClick={() => setError('Sign up coming soon')}>
                <Icon name="user" className="ic ic-sm" />
                Sign Up
              </button>
            </div>
          </div>

          <h2>Welcome!</h2>
          <p className="hint">Please enter your details to log in.</p>

          {error && <div className="auth-error">{error}</div>}

          <form onSubmit={submit}>
            <div className="field">
              <label className="field-label" htmlFor="email">Email address</label>
              <input
                className="input" id="email" type="email"
                placeholder="Enter your email address"
                value={email} onChange={(e) => setEmail(e.target.value)} required
              />
            </div>
            <div className="field">
              <div className="field-row">
                <label className="field-label" htmlFor="password">Password</label>
                <a href="#" onClick={(e) => e.preventDefault()}>Forgot password?</a>
              </div>
              <input
                className="input" id="password" type="password"
                placeholder="Enter your password"
                value={password} onChange={(e) => setPassword(e.target.value)} required
              />
            </div>

            <button className="btn-dark" style={{ marginTop: 8 }} disabled={busy}>
              {busy ? 'Signing in…' : 'Log In'}
            </button>
          </form>

          <div className="auth-divider"><span>OR</span></div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <button className="btn-outline" onClick={() => setError('SSO coming soon')}>
              <Icon name="globe" className="oi" />
              Continue with SSO
            </button>
            <button className="btn-outline" onClick={() => setError('API key login coming soon')}>
              <Icon name="key" className="oi" />
              Continue with API Key
            </button>
          </div>

          <p className="auth-foot">
            Don't have an account yet? <a href="#" onClick={(e) => { e.preventDefault(); setError('Contact your administrator') }}>Sign up</a>
          </p>
        </div>
      </div>

      {/* Right: Photo with frosted glass card */}
      <div className="auth-photo">
        <img src="/background.png" alt="Office" />
        <div className="auth-logo">
          <span className="logo-mark-sm">
            <Icon name="shield" />
          </span>
          AEGIS SIEM
        </div>
        <div className="auth-quote">
          <p>
            "Aegis gives us real-time visibility across every endpoint. Failed logins,
            suspicious processes, lateral movement — we see it the moment it happens."
          </p>
          <div className="who">
            <small>SOC Administrator</small>
          </div>
        </div>
      </div>
    </div>
  )
}