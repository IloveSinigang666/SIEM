import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, canMutate } from '../api/client'
import type { Incident } from '../api/types'
import { Icon } from '../components/Icon'
import { SeverityBadge, fmtDateTime } from '../components/Bits'

const statusBadge: Record<string, string> = {
  open: 'b-crit',
  investigating: 'b-accent',
  contained: 'b-info',
  closed: 'b-neutral',
}

const steps = ['open', 'investigating', 'contained', 'closed']

export function Incidents() {
  const nav = useNavigate()
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [status, setStatus] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [title, setTitle] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [summary, setSummary] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const res = await api<{ incidents: Incident[] }>('/api/v1/incidents')
    setIncidents(res.incidents)
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const visible = status ? incidents.filter((i) => i.status === status) : incidents
  const countBy = (s: string) => incidents.filter((i) => i.status === s).length

  const create = async () => {
    setBusy(true)
    try {
      const res = await api<Incident>('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify({ title, severity, summary }),
      })
      setCreateOpen(false)
      setTitle('')
      setSummary('')
      nav(`/incidents/${res.id}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="content">
      <div className="page-head">
        <div>
          <h2>Incident register</h2>
          <p>Related alerts grouped into campaigns, each with a full investigation timeline.</p>
        </div>
        <div className="actions">
          {canMutate() && (
            <button className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Icon name="plus" />
              New incident
            </button>
          )}
        </div>
      </div>

      <div className="chips">
        <span className={`chip ${status === '' ? 'active' : ''}`} onClick={() => setStatus('')}>
          All <b className="num">{incidents.length}</b>
        </span>
        {steps.map((s) => (
          <span key={s} className={`chip ${status === s ? 'active' : ''}`} onClick={() => setStatus(s)}>
            {s} <b className="num">{countBy(s)}</b>
          </span>
        ))}
      </div>

      <div className="card">
        {visible.length === 0 && <div className="empty">No incidents in this view. Escalate an alert from triage.</div>}
        {visible.map((inc) => {
          const currentIdx = steps.indexOf(inc.status)
          return (
            <div className="incident-row" key={inc.id} onClick={() => nav(`/incidents/${inc.id}`)}>
              <StripeFor severity={inc.severity} />
              <div className="ar-body">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <span className="inc-id">{inc.ref}</span>
                  <span style={{ fontSize: 14.5, fontWeight: 650 }}>{inc.title}</span>
                  <SeverityBadge severity={inc.severity} />
                  <span className={`badge ${statusBadge[inc.status] ?? 'b-neutral'}`}>{inc.status}</span>
                </div>
                <div className="ar-meta" style={{ marginTop: 6 }}>
                  {(inc.attack_techniques ?? []).map((t) => (
                    <span className="tag" key={t}>
                      {t}
                    </span>
                  ))}
                </div>
                <div className="ar-meta" style={{ marginTop: 5 }}>
                  <span>{inc.alert_count} alerts</span>
                  <span className="sep" />
                  <span>opened {fmtDateTime(inc.created_at)}</span>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                {steps.map((s, i) => (
                  <span key={s} style={{ display: 'flex', alignItems: 'center' }}>
                    <span
                      className="step"
                      style={i < currentIdx ? undefined : i === currentIdx ? undefined : undefined}
                    >
                      <span className={`knob ${i < currentIdx ? '' : ''}`} style={
                        i < currentIdx
                          ? { background: 'var(--accent)', borderColor: 'var(--accent)', color: '#fff' }
                          : i === currentIdx
                            ? { borderColor: 'var(--accent)', color: 'var(--accent-ink)' }
                            : undefined
                      }>
                        {i < currentIdx ? '✓' : i + 1}
                      </span>
                    </span>
                    {i < steps.length - 1 && <span className="step-line" style={i < currentIdx ? { background: 'var(--accent)' } : undefined} />}
                  </span>
                ))}
              </div>
            </div>
          )
        })}
      </div>

      {createOpen && (
        <div className="overlay" onClick={() => setCreateOpen(false)}>
          <div className="dialog" style={{ width: 560 }} onClick={(e) => e.stopPropagation()}>
            <div className="dialog-header">
              <Icon name="plus" className="ic ic-lg" />
              <h3>New incident</h3>
              <button className="icon-btn" style={{ marginLeft: 'auto' }} onClick={() => setCreateOpen(false)}>
                <Icon name="x" className="ic ic-sm" />
              </button>
            </div>
            <div className="dialog-body">
              <div className="field">
                <label className="field-label">Title</label>
                <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Suspected credential access campaign…" />
              </div>
              <div className="field">
                <label className="field-label">Severity</label>
                <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                </select>
              </div>
              <div className="field">
                <label className="field-label">Summary</label>
                <textarea className="input" style={{ minHeight: 90 }} value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="What is happening, scope, initial assessment…" />
              </div>
            </div>
            <div className="dialog-footer">
              <button className="btn btn-secondary" onClick={() => setCreateOpen(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={create} disabled={busy || !title.trim()}>
                Create incident
              </button>
            </div>
          </div>
        </div>
      )}

      <p className="page-foot">Incidents group related alerts · full timeline per incident</p>
    </main>
  )
}

function StripeFor({ severity }: { severity: string }) {
  const cls: Record<string, string> = { critical: 'st-crit', high: 'st-high', medium: 'st-med', low: 'st-low', info: 'st-info' }
  return <span className={`stripe ${cls[severity] ?? 'st-info'}`} />
}
