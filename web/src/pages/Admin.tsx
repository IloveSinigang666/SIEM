import { useCallback, useEffect, useState } from 'react'
import { api, getUser } from '../api/client'
import type { Agent, APIKey, AuditEntry } from '../api/types'
import { Icon } from '../components/Icon'
import { fmtDateTime } from '../components/Bits'

export function Admin() {
  const isAdmin = getUser()?.role === 'admin'
  const [agents, setAgents] = useState<Agent[]>([])
  const [keys, setKeys] = useState<APIKey[]>([])
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [keyModal, setKeyModal] = useState<{ secret: string; name: string } | null>(null)
  const [newKeyName, setNewKeyName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['ingest:write'])
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const [a, k] = await Promise.all([
      api<{ agents: Agent[] }>('/api/v1/agents'),
      isAdmin ? api<{ keys: APIKey[] }>('/api/v1/admin/api-keys') : Promise.resolve({ keys: [] }),
    ])
    setAgents(a.agents)
    setKeys(k.keys)
    if (isAdmin) {
      try {
        const au = await api<{ entries: AuditEntry[] }>('/api/v1/admin/audit?limit=12')
        setAudit(au.entries)
      } catch {
        /* viewer */
      }
    }
  }, [isAdmin])

  useEffect(() => {
    load()
  }, [load])

  const createKey = async () => {
    setBusy(true)
    try {
      const res = await api<{ secret: string; key: APIKey }>('/api/v1/admin/api-keys', {
        method: 'POST',
        body: JSON.stringify({ name: newKeyName || 'unnamed key', scopes }),
      })
      setKeyModal({ secret: res.secret, name: res.key.name })
      setNewKeyName('')
      await load()
    } finally {
      setBusy(false)
    }
  }

  const agentStatus = (lastSeen: string) => {
    const age = Date.now() - new Date(lastSeen).getTime()
    return age < 5 * 60 * 1000 ? (
      <span className="badge b-success">
        <span className="bd" />
        Online
      </span>
    ) : (
      <span className="badge b-med">
        <span className="bd" />
        Late check-in
      </span>
    )
  }

  return (
    <main className="content">
      {/* Agents */}
      <div className="page-head">
        <div>
          <h2>Collection agents</h2>
          <p>Endpoints shipping logs to the ingest API. Registered automatically on first contact.</p>
        </div>
      </div>
      <div className="card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Agent / Host</th>
                <th style={{ width: 190 }}>Platform</th>
                <th style={{ width: 100 }}>Version</th>
                <th style={{ width: 140 }}>Status</th>
                <th style={{ width: 160 }}>Last check-in</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => (
                <tr key={a.id}>
                  <td className="td-main">
                    <strong className="mono">{a.id}</strong>
                    <small>{a.hostname}</small>
                  </td>
                  <td>
                    <span className="badge b-neutral">{a.platform || 'unknown'}</span>
                  </td>
                  <td className="mono">{a.version || '0.1.0'}</td>
                  <td>{agentStatus(a.last_seen)}</td>
                  <td className="mono">{fmtDateTime(a.last_seen)}</td>
                </tr>
              ))}
              {agents.length === 0 && (
                <tr>
                  <td colSpan={5}>
                    <div className="empty">No agents registered yet. The sample generator registers synthetic agents.</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* API keys */}
      {isAdmin && (
        <>
          <div className="page-head">
            <div>
              <h2>API keys</h2>
              <p>Scoped keys for agents and integrations. Only a prefix is stored; secrets are shown once.</p>
            </div>
            <div className="actions">
              <button className="btn btn-primary" onClick={createKey} disabled={busy || scopes.length === 0}>
                <Icon name="key" />
                Generate key
              </button>
              <input
                className="input"
                style={{ width: 200 }}
                placeholder="key name…"
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
              />
              <select
                className="select"
                style={{ width: 190 }}
                value={scopes[0] ?? 'ingest:write'}
                onChange={(e) => setScopes([e.target.value])}
              >
                <option value="ingest:write">ingest:write</option>
                <option value="events:read">events:read</option>
              </select>
            </div>
          </div>
          <div className="card">
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th style={{ width: 200 }}>Prefix</th>
                    <th style={{ width: 220 }}>Scopes</th>
                    <th style={{ width: 160 }}>Created</th>
                    <th style={{ width: 160 }}>Last used</th>
                  </tr>
                </thead>
                <tbody>
                  {keys.map((k) => (
                    <tr key={k.id}>
                      <td className="td-main">
                        <strong>{k.name}</strong>
                        {k.revoked_at && <small style={{ color: 'var(--crit)' }}> revoked</small>}
                      </td>
                      <td className="mono">{k.prefix}…</td>
                      <td>
                        {k.scopes.map((s) => (
                          <span className="tag plain" key={s} style={{ marginRight: 4 }}>
                            {s}
                          </span>
                        ))}
                      </td>
                      <td className="mono">{fmtDateTime(k.created_at)}</td>
                      <td className="mono">{k.last_used_at ? fmtDateTime(k.last_used_at) : 'never'}</td>
                    </tr>
                  ))}
                  {keys.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty">No API keys yet.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Audit */}
          <div className="page-head">
            <div>
              <h2>Audit log</h2>
              <p>Every privileged action, immutable. Latest 12 entries.</p>
            </div>
          </div>
          <div className="card">
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 130 }}>Time</th>
                    <th style={{ width: 160 }}>Actor</th>
                    <th style={{ width: 200 }}>Action</th>
                    <th>Target</th>
                    <th style={{ width: 130 }}>Source IP</th>
                    <th style={{ width: 90 }}>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((e) => (
                    <tr key={e.id}>
                      <td className="mono">{fmtDateTime(e.ts)}</td>
                      <td>{e.actor}</td>
                      <td className="mono">{e.action}</td>
                      <td>{e.target}</td>
                      <td className="mono">{e.source_ip}</td>
                      <td>
                        <span className={`badge ${e.result === 'ok' ? 'b-success' : 'b-crit'}`}>{e.result}</span>
                      </td>
                    </tr>
                  ))}
                  {audit.length === 0 && (
                    <tr>
                      <td colSpan={6}>
                        <div className="empty">No audit entries yet.</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {keyModal && (
        <div className="overlay" onClick={() => setKeyModal(null)}>
          <div className="dialog" style={{ width: 560 }} onClick={(e) => e.stopPropagation()}>
            <div className="dialog-header">
              <Icon name="key" className="ic ic-lg" />
              <h3>API key created</h3>
            </div>
            <div className="dialog-body">
              <p style={{ fontSize: 13.5, color: 'var(--text-2)' }}>
                <b>{keyModal.name}</b> is ready. Copy the secret now, it will <b>never be shown again</b> (only its
                SHA-256 hash is stored).
              </p>
              <div className="secret-box">{keyModal.secret}</div>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Use it as <span className="mono">Authorization: Bearer &lt;secret&gt;</span> on{' '}
                <span className="mono">POST /api/v1/ingest/events</span>.
              </p>
            </div>
            <div className="dialog-footer">
              <button className="btn btn-primary" onClick={() => setKeyModal(null)}>
                <Icon name="check" className="ic ic-sm" />
                I saved it
              </button>
            </div>
          </div>
        </div>
      )}

      <p className="page-foot">Agents, keys and audit are administration surfaces · RBAC enforced server-side</p>
    </main>
  )
}
