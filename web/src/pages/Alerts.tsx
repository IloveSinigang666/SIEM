import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, canMutate } from '../api/client'
import type { Alert, Event } from '../api/types'
import { Icon } from '../components/Icon'
import { useLiveAlerts } from '../ws/live'
import { Meter, SeverityBadge, StatusBadge, Stripe, fmtDateTime, fmtTime, alertEntityText } from '../components/Bits'

const statusTabs = [
  { key: '', label: 'All' },
  { key: 'new', label: 'New' },
  { key: 'acknowledged', label: 'Acknowledged' },
  { key: 'resolved', label: 'Resolved' },
]

export function Alerts() {
  const nav = useNavigate()
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [total, setTotal] = useState(0)
  const [status, setStatus] = useState('')
  const [selected, setSelected] = useState<Alert | null>(null)
  const [evidence, setEvidence] = useState<Event[]>([])
  const [loading, setLoading] = useState(true)
  const [clearConfirm, setClearConfirm] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = status ? `?status=${status}&limit=100` : '?limit=100'
      const res = await api<{ total: number; alerts: Alert[] }>(`/api/v1/alerts${qs}`)
      setAlerts(res.alerts)
      setTotal(res.total)
    } finally {
      setLoading(false)
    }
  }, [status])

  useEffect(() => {
    load()
  }, [load])

  const connected = useLiveAlerts((m) => {
    if (!m.alert) return
    if (m.type === 'alert.new') {
      setAlerts((prev) => [m.alert!, ...prev])
      setTotal((t) => t + 1)
    } else if (m.type === 'alert.updated') {
      setAlerts((prev) => prev.map((a) => (a.id === m.alert!.id ? m.alert! : a)))
      setSelected((sel) => (sel && sel.id === m.alert!.id ? m.alert! : sel))
    }
  })

  const select = async (a: Alert) => {
    setSelected(a)
    setEvidence([])
    try {
      const res = await api<{ events: Event[] }>(`/api/v1/alerts/${a.id}/events`)
      setEvidence(res.events)
    } catch {
      /* drawer shows empty evidence */
    }
  }

  const ack = async (a: Alert) => {
    const upd = await api<Alert>(`/api/v1/alerts/${a.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'acknowledged' }),
    })
    setAlerts((prev) => prev.map((x) => (x.id === upd.id ? upd : x)))
    setSelected((sel) => (sel && sel.id === upd.id ? upd : sel))
  }

  const resolve = async (a: Alert) => {
    const upd = await api<Alert>(`/api/v1/alerts/${a.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'resolved' }),
    })
    setAlerts((prev) => prev.map((x) => (x.id === upd.id ? upd : x)))
    setSelected((sel) => (sel && sel.id === upd.id ? upd : sel))
  }

  const escalate = async (a: Alert) => {
    const inc = await api<{ id: string; ref: string }>('/api/v1/incidents', {
      method: 'POST',
      body: JSON.stringify({ alert_id: a.id }),
    })
    nav(`/incidents/${inc.id}`)
  }

  const clearAllAlerts = async () => {
    try {
      await api('/api/v1/alerts', { method: 'DELETE' })
      setClearConfirm(false)
      setAlerts([])
      setTotal(0)
    } catch {
      // error handled by client
    }
  }

  return (
    <main className="content">
      <div className="split-60-40">
        <div className="card">
          <div className="card-header" style={{ flexWrap: 'wrap', gap: 10 }}>
            <div className="segmented">
              {statusTabs.map((t) => (
                <button key={t.key} className={status === t.key ? 'active' : ''} onClick={() => setStatus(t.key)}>
                  {t.label}
                </button>
              ))}
            </div>
            <div className="card-actions">
              <span className={`live-badge ${connected ? '' : 'off'}`}>
                <i />
                {connected ? 'LIVE' : 'OFFLINE'}
              </span>
              {canMutate() && (
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <button className="btn btn-danger btn-sm" onClick={() => setClearConfirm(true)} disabled={loading || total === 0}>
                    <Icon name="trash" className="ic ic-sm" />
                    Clear All
                  </button>
                  {clearConfirm && (
                    <div className="note-strip danger" style={{ padding: 8, fontSize: 12.5 }}>
                      <Icon name="alert" className="ic ic-sm" />
                      <span>
                        <b>Delete ALL {total} alerts?</b> This cannot be undone.
                        <button className="btn btn-danger btn-sm" style={{ marginLeft: 10 }} onClick={clearAllAlerts}>
                          Delete All
                        </button>
                        <button className="btn btn-secondary btn-sm" style={{ marginLeft: 5 }} onClick={() => setClearConfirm(false)}>
                          Cancel
                        </button>
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="alert-list">
            {alerts.length === 0 && (
              <div className="empty">
                {loading ? 'Loading…' : 'No alerts in this view. Replay the sample attack to see detections fire.'}
              </div>
            )}
            {alerts.map((a) => (
              <div
                className={`alert-row ${selected?.id === a.id ? 'selected' : ''}`}
                key={a.id}
                onClick={() => select(a)}
              >
                <Stripe severity={a.severity} />
                <div className="ar-body">
                  <div className="ar-title">{a.title}</div>
                  <div className="ar-meta">
                    <span className="mono">{alertEntityText(a)}</span>
                    <span className="sep" />
                    {(a.attack_techniques ?? []).map((t) => (
                      <span className="tag" key={t}>
                        {t}
                      </span>
                    ))}
                  </div>
                  <div className="ar-meta">
                    <span>
                      {a.event_count} events · {a.rule_name}
                    </span>
                    <span className="sep" />
                    <span className="mono">
                      {fmtTime(a.first_seen)} → {fmtTime(a.last_seen)}
                    </span>
                  </div>
                </div>
                <div className="ar-side">
                  <SeverityBadge severity={a.severity} />
                  <Meter value={a.risk_score} severity={a.severity} />
                  <StatusBadge status={a.status} />
                </div>
              </div>
            ))}
          </div>
          <div className="table-foot">
            Showing <b className="num" style={{ color: 'var(--text-2)' }}>{alerts.length}</b> of{' '}
            <b className="num" style={{ color: 'var(--text-2)' }}>{total.toLocaleString()}</b> alerts
          </div>
        </div>

        <div className="card">
          {selected ? (
            <>
              <div className="card-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <SeverityBadge severity={selected.severity} />
                  <StatusBadge status={selected.status} />
                </div>
                <div className="card-actions">
                  <span className="mono muted" style={{ fontSize: 12 }}>
                    {selected.id.slice(0, 8)}
                  </span>
                </div>
              </div>
              <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
                <div>
                  <h3 style={{ fontSize: 15.5, fontWeight: 700, letterSpacing: '-.2px' }}>{selected.title}</h3>
                  {selected.summary && (
                    <p style={{ fontSize: 13, color: 'var(--text-2)', marginTop: 5 }}>{selected.summary}</p>
                  )}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                  <div
                    className="risk-hero-score"
                    style={{
                      width: 64, height: 64, borderRadius: 16, flex: 'none',
                      display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
                      background: 'var(--crit-bg)', border: '1px solid var(--crit-border)', color: 'var(--crit)',
                    }}
                  >
                    <b style={{ fontSize: 20, fontWeight: 800 }}>{selected.risk_score}</b>
                    <small style={{ fontSize: 9.5, fontWeight: 700, letterSpacing: '.8px' }}>RISK</small>
                  </div>
                  <div style={{ flex: 1 }}>
                    <div className="meter" style={{ height: 9 }}>
                      <span
                        className={`meter-fill ${selected.severity === 'critical' ? 'mf-crit' : selected.severity === 'high' ? 'mf-high' : 'mf-med'}`}
                        style={{ width: `${selected.risk_score}%`, display: 'block' }}
                      />
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 6, fontSize: 11.5, color: 'var(--text-3)' }}>
                      <span>Risk score · 0 to 100</span>
                      <span>{selected.event_count} events</span>
                    </div>
                  </div>
                </div>

                <div>
                  <div className="field-label" style={{ marginBottom: 10 }}>
                    MITRE ATT&amp;CK mapping
                  </div>
                  <div className="chips">
                    {(selected.attack_techniques ?? []).map((t) => (
                      <span className="tag" key={t}>
                        {t}
                      </span>
                    ))}
                    {(selected.attack_tactics ?? []).map((t) => (
                      <span className="tag plain" key={t}>
                        {t}
                      </span>
                    ))}
                    {(selected.attack_techniques ?? []).length === 0 && <span className="tag plain">unmapped</span>}
                  </div>
                </div>

                <dl className="detail-meta">
                  <dt>Rule</dt>
                  <dd className="mono" style={{ fontSize: 12.5 }}>
                    {selected.rule_name}
                  </dd>
                  <dt>Entity</dt>
                  <dd>{alertEntityText(selected) || 'n/a'}</dd>
                  <dt>First seen</dt>
                  <dd className="mono" style={{ fontSize: 12.5 }}>
                    {fmtDateTime(selected.first_seen)}
                  </dd>
                  <dt>Last seen</dt>
                  <dd className="mono" style={{ fontSize: 12.5 }}>
                    {fmtDateTime(selected.last_seen)}
                  </dd>
                </dl>

                {canMutate() && (
                  <div style={{ display: 'flex', gap: 8 }}>
                    {selected.status === 'new' && (
                      <button className="btn btn-secondary" style={{ flex: 1 }} onClick={() => ack(selected)}>
                        <Icon name="check" className="ic ic-sm" />
                        Acknowledge
                      </button>
                    )}
                    {(selected.status === 'new' || selected.status === 'acknowledged') && (
                      <button className="btn btn-primary" style={{ flex: 1 }} onClick={() => resolve(selected)}>
                        <Icon name="check" className="ic ic-sm" />
                        Resolve
                      </button>
                    )}
                    {selected.status !== 'resolved' && selected.status !== 'closed' && !selected.incident_id && (
                      <button className="btn btn-secondary" style={{ flex: 1 }} onClick={() => escalate(selected)}>
                        <Icon name="layers" className="ic ic-sm" />
                        Escalate to incident
                      </button>
                    )}
                  </div>
                )}
                {selected.incident_id && (
                  <div className="note-strip">
                    <Icon name="layers" className="ic ic-sm" />
                    <span>
                      This alert is part of an incident.{' '}
                      <a href={`/incidents/${selected.incident_id}`}>Open it</a>
                    </span>
                  </div>
                )}

                <div>
                  <div className="field-label" style={{ marginBottom: 8 }}>
                    Evidence · latest {Math.min(evidence.length, 8)} of {evidence.length || selected.event_count} events
                  </div>
                  <div style={{ border: '1px solid var(--ink-line)', borderRadius: 10, overflow: 'hidden' }}>
                    <table className="table">
                      <tbody>
                        {evidence.slice(0, 8).map((e) => (
                          <tr key={`${e.id}-${e.ts}`}>
                            <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                              {fmtTime(e.ts)}
                            </td>
                            <td>{e.message || e.action}</td>
                          </tr>
                        ))}
                        {evidence.length === 0 && (
                          <tr>
                            <td className="muted" style={{ padding: 14 }}>
                              No evidence rows loaded.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <a
                    href={`/events?q=${encodeURIComponent(selected.entity?.value ?? selected.title)}`}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12.5, marginTop: 8 }}
                  >
                    Pivot to Event Explorer
                  </a>
                </div>
              </div>
            </>
          ) : (
            <div className="empty" style={{ padding: '80px 20px' }}>
              <Icon name="bell" className="ic ic-lg" />
              <p style={{ marginTop: 10 }}>Select an alert to see its detail and evidence.</p>
            </div>
          )}
        </div>
      </div>

      <p className="page-foot">Live stream updates this page in real time · risk = severity × asset × frequency</p>
    </main>
  )
}