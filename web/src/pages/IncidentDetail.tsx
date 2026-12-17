import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, canMutate, getUser } from '../api/client'
import type { Alert, Incident, TimelineEntry } from '../api/types'
import { Icon } from '../components/Icon'
import { Meter, SeverityBadge, fmtDateTime, fmtTime } from '../components/Bits'

const steps = ['open', 'investigating', 'contained', 'closed']

interface Detail {
  incident: Incident
  alerts: Alert[]
  timeline: TimelineEntry[]
}

const kindIcon: Record<string, string> = { alert: 'bell', event: 'activity', note: 'file', action: 'check' }
const kindDot: Record<string, string> = { alert: 'd-alert', event: 'd-event', note: 'd-note', action: 'd-action' }

export function IncidentDetail() {
  const { id } = useParams()
  const [detail, setDetail] = useState<Detail | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    if (!id) return
    const res = await api<Detail>(`/api/v1/incidents/${id}`)
    setDetail(res)
  }, [id])

  useEffect(() => {
    load()
  }, [load])

  const setStatus = async (status: string) => {
    if (!id) return
    setBusy(true)
    try {
      await api(`/api/v1/incidents/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) })
      await load()
    } finally {
      setBusy(false)
    }
  }

  const addNote = async () => {
    if (!id || !note.trim()) return
    setBusy(true)
    try {
      await api(`/api/v1/incidents/${id}/notes`, { method: 'POST', body: JSON.stringify({ body: note }) })
      setNote('')
      await load()
    } finally {
      setBusy(false)
    }
  }

  if (!detail) {
    return (
      <main className="content">
        <div className="card">
          <div className="empty">Loading incident…</div>
        </div>
      </main>
    )
  }

  const inc = detail.incident
  const currentIdx = steps.indexOf(inc.status)
  const hosts = Array.from(new Set(detail.alerts.map((a) => a.entity?.host ?? '').filter(Boolean)))

  return (
    <main className="content">
      {/* Header + workflow */}
      <div className="card">
        <div className="card-body" style={{ display: 'grid', gridTemplateColumns: '1.6fr 1fr', gap: 28 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span className="inc-id">{inc.ref}</span>
              <SeverityBadge severity={inc.severity} />
              <span className={`badge ${inc.status === 'closed' ? 'b-neutral' : 'b-accent'}`}>{inc.status}</span>
              <span style={{ fontSize: 12.5, color: 'var(--text-3)' }}>
                opened {fmtDateTime(inc.created_at)} by <b>{inc.owner_id ? getUser()?.email : 'system'}</b>
              </span>
            </div>
            <h2 style={{ fontSize: 17, fontWeight: 750, letterSpacing: '-.3px', marginTop: 10 }}>{inc.title}</h2>
            {inc.summary && <p style={{ fontSize: 13.5, color: 'var(--text-2)', marginTop: 8 }}>{inc.summary}</p>}
            <div className="chips" style={{ marginTop: 14 }}>
              {(inc.attack_techniques ?? []).map((t) => (
                <span className="tag" key={t}>
                  {t}
                </span>
              ))}
              {hosts.map((h) => (
                <span className="tag plain" key={h}>
                  {h}
                </span>
              ))}
            </div>
          </div>
          <div style={{ borderLeft: '1px solid var(--ink-line)', paddingLeft: 28 }}>
            <div className="field-label" style={{ marginBottom: 12 }}>Workflow</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {steps.map((s, i) => (
                <div
                  key={s}
                  className={`step ${canMutate() && i > currentIdx ? 'clickable' : ''} ${i < currentIdx ? 'done' : ''} ${i === currentIdx ? 'current' : ''}`}
                  onClick={() => canMutate() && i > currentIdx && !busy && setStatus(s)}
                  title={canMutate() && i > currentIdx ? `Move to ${s}` : undefined}
                >
                  <span className="knob">{i < currentIdx ? <Icon name="check" className="ic ic-sm" /> : i + 1}</span>
                  <span className="lbl">{s}</span>
                </div>
              ))}
            </div>
            <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px dashed var(--ink-line)' }}>
              <div className="detail-meta" style={{ gridTemplateColumns: '90px 1fr' }}>
                <dt>Alerts</dt>
                <dd>{inc.alert_count} linked</dd>
                <dt>Updated</dt>
                <dd className="mono" style={{ fontSize: 12.5 }}>{fmtDateTime(inc.updated_at)}</dd>
                {inc.closed_at && (
                  <>
                    <dt>Closed</dt>
                    <dd className="mono" style={{ fontSize: 12.5 }}>{fmtDateTime(inc.closed_at)}</dd>
                  </>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="split-60-40">
        {/* Timeline */}
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">Investigation timeline</div>
              <div className="card-sub">Merged view of alerts, actions and analyst notes</div>
            </div>
            <div className="card-actions">
              <span className="legend"><i style={{ background: 'var(--crit)', borderRadius: '50%' }} />Alert</span>
              <span className="legend"><i style={{ background: 'var(--accent)', borderRadius: '50%' }} />Note</span>
              <span className="legend"><i style={{ background: 'var(--success)', borderRadius: '50%' }} />Action</span>
            </div>
          </div>
          <div className="card-body">
            <div className="timeline">
              {detail.timeline.map((e) => (
                <div className="tl-item" key={e.id}>
                  <span className={`tl-dot ${kindDot[e.kind] ?? 'd-event'}`}>
                    <Icon name={kindIcon[e.kind] ?? 'activity'} />
                  </span>
                  <div className="tl-time">
                    {fmtTime(e.ts)} · {e.kind.toUpperCase()}
                    {e.actor ? ` · ${e.actor}` : ''}
                  </div>
                  <div className="tl-head">
                    <span className="tl-title">{e.body}</span>
                  </div>
                  {e.kind === 'alert' && e.ref_id && (
                    <div className="tl-card">
                      Linked alert <span className="mono">{e.ref_id.slice(0, 8)}</span>
                    </div>
                  )}
                </div>
              ))}
              {detail.timeline.length === 0 && <div className="empty">Timeline is empty.</div>}
            </div>

            {canMutate() && (
              <div style={{ display: 'flex', gap: 10, marginTop: 8 }}>
                <input
                  className="input"
                  placeholder="Add an investigation note…"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addNote()}
                />
                <button className="btn btn-primary" onClick={addNote} disabled={busy || !note.trim()}>
                  Add note
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Linked alerts */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">Linked alerts</div>
            <div className="card-actions">
              <Link className="btn btn-ghost btn-sm" to="/alerts">
                Back to triage
              </Link>
            </div>
          </div>
          <div className="alert-list">
            {detail.alerts.map((a) => (
              <div className="alert-row" key={a.id} style={{ cursor: 'default' }}>
                <span
                  className="stripe"
                  style={{ background: a.severity === 'critical' ? 'var(--crit)' : a.severity === 'high' ? 'var(--high)' : a.severity === 'medium' ? 'var(--med)' : a.severity === 'low' ? 'var(--low)' : 'var(--info)' }}
                />
                <div className="ar-body">
                  <div className="ar-title" style={{ fontSize: 13 }}>{a.title}</div>
                  <div className="ar-meta">
                    <span>{a.entity ? `${a.entity.type}=${a.entity.value}` : ''}</span>
                    <span className="sep" />
                    <span>{a.event_count} events</span>
                  </div>
                </div>
                <div className="ar-side">
                  <SeverityBadge severity={a.severity} />
                  <Meter value={a.risk_score} severity={a.severity} />
                </div>
              </div>
            ))}
            {detail.alerts.length === 0 && <div className="empty">No alerts linked yet.</div>}
          </div>
        </div>
      </div>

      <p className="page-foot">Incident {inc.ref} · workflow advances one step at a time</p>
    </main>
  )
}
