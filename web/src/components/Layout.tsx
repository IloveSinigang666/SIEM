import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Icon } from './Icon'
import { useTheme } from '../hooks/useTheme'
import { clearSession, getUser } from '../api/client'

const titles: Record<string, [string, string]> = {
  '/': ['Dashboard', 'Monitoring'],
  '/events': ['Event Explorer', 'Monitoring'],
  '/alerts': ['Alerts', 'Monitoring · Triage'],
  '/incidents': ['Incidents', 'Monitoring'],
  '/rules': ['Detection Rules', 'Detection'],
  '/attack': ['ATT&CK Matrix', 'Detection · MITRE'],
  '/admin': ['Admin Console', 'Administration'],
}

export function Layout() {
  const nav = useNavigate()
  const { theme, toggleTheme } = useTheme()
  const user = getUser()
  const location = useLocation()
  const [title, crumb] = titles[location.pathname] ?? ['Aegis', '']

  const logout = () => {
    clearSession()
    nav('/login')
  }

  return (
    <div className="shell">
      <header className="topbar">
        <NavLink className="logo" to="/" style={{ border: 0, padding: 0 }}>
          <span className="logo-mark">
            <Icon name="shield" />
          </span>
          <span className="logo-text">
            AEGIS<small>SIEM · Security Ops</small>
          </span>
        </NavLink>
        <div className="topbar-search">
          <Icon name="search" />
          <input
            placeholder="Search events, hosts, users…  (opens Event Explorer)"
            onKeyDown={(e) => {
              if (e.key === 'Enter') nav(`/events?q=${encodeURIComponent((e.target as HTMLInputElement).value)}`)
            }}
          />
          <kbd>/</kbd>
        </div>
        <div className="topbar-actions">
          <button
            className="icon-btn"
            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            onClick={(e) => toggleTheme(e.clientX, e.clientY)}
          >
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
          </button>
          <span className="avatar">{(user?.email ?? '?').slice(0, 2).toUpperCase()}</span>
        </div>
      </header>

      {/* The glass sheet: sidebar + page content, background visible around it */}
      <div className="app">
        <aside className="sidebar">
          <nav className="nav">
            <div className="nav-label">Monitoring</div>
            <NavLink className="nav-item" to="/" end>
              <Icon name="grid" />
              Dashboard
            </NavLink>
            <NavLink className="nav-item" to="/events">
              <Icon name="activity" />
              Event Explorer
            </NavLink>
            <NavLink className="nav-item" to="/alerts">
              <Icon name="bell" />
              Alerts
            </NavLink>
            <NavLink className="nav-item" to="/incidents">
              <Icon name="layers" />
              Incidents
            </NavLink>
            <div className="nav-label">Detection</div>
            <NavLink className="nav-item" to="/rules">
              <Icon name="file" />
              Rules
            </NavLink>
            <NavLink className="nav-item" to="/attack">
              <Icon name="target" />
              ATT&amp;CK Matrix
            </NavLink>
            <div className="nav-label">Administration</div>
            <NavLink className="nav-item" to="/admin">
              <Icon name="users" />
              Admin
            </NavLink>
          </nav>
          <div className="sidebar-footer">
            <div className="sidebar-user">
              <span className="avatar">{(user?.email ?? '?').slice(0, 2).toUpperCase()}</span>
              <div>
                <strong>{user?.name || user?.email || 'unknown'}</strong>
                <small>{user?.role ?? 'viewer'}</small>
              </div>
              <button className="icon-btn" title="Sign out" onClick={logout}>
                <Icon name="logout" />
              </button>
            </div>
            <div className="sidebar-version">
              <span className="sev-dot" style={{ background: 'var(--success)' }} />
              Aegis v0.1.0
            </div>
          </div>
        </aside>

        <div className="main">
          {/* key by pathname so the banner + page re-animate on every section change */}
          <div className="page-banner" key={`banner-${location.pathname}`}>
            <div>
              <h1>{title}</h1>
              <span className="crumb">{crumb}</span>
            </div>
          </div>
          <div className="page-fade" key={location.pathname}>
            <Outlet />
          </div>
        </div>
      </div>
    </div>
  )
}
