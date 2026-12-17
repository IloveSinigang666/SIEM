import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import type { Alert, Summary, TimeseriesPoint } from '../api/types'
import { Icon } from '../components/Icon'
import { Meter, SevDot, Stripe, SeverityBadge, fmtTime, alertEntityText } from '../components/Bits'

const sevColor: Record<string, string> = {
  critical: 'var(--crit)',
  high: 'var(--high)',
  medium: 'var(--med)',
  low: 'var(--low)',
  info: 'var(--chart-5)',
}

function VolumeChart({ points }: { points: TimeseriesPoint[] }) {
  if (points.length === 0) return <div className="empty">no data yet</div>
  const W = 640
  const H = 220
  const max = Math.max(...points.map((p) => p.events), 10)
  const stepX = (W - 20) / (points.length - 1 || 1)
  const pt = (i: number, v: number) => `${10 + i * stepX},${H - 20 - (v / max) * (H - 50)}`
  const line = points.map((p, i) => pt(i, p.events)).join(' ')
  const area = `M${pt(0, points[0].events)} L${points.map((p, i) => pt(i, p.events)).join(' L')} L${10 + (points.length - 1) * stepX},${H - 20} L10,${H - 20} Z`

  return (
    <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" style={{ display: 'block' }}>
      <defs>
        <linearGradient id="areaFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#0891B2" stopOpacity=".28" />
          <stop offset="100%" stopColor="#0891B2" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[0, 1, 2, 3].map((i) => (
        <line key={i} x1="0" x2={W} y1={20 + i * ((H - 50) / 3)} y2={20 + i * ((H - 50) / 3)} stroke="var(--ink-line)" />
      ))}
      <path d={area} fill="url(#areaFill)" />
      <polyline points={line} fill="none" stroke="var(--chart-1)" strokeWidth="2.5" strokeLinejoin="round" />
      {points.map((p, i) =>
        i % 4 === 0 ? (
          <text key={p.hour} x={10 + i * stepX} y={H - 4} fontSize="10" fill="var(--text-3)" fontFamily="Inter,sans-serif">
            {p.hour}
          </text>
        ) : null,
      )}
    </svg>
  )
}

export function Dashboard() {
  const [summary, setSummary] = useState<Summary | null>(null)
  const [series, setSeries] = useState<TimeseriesPoint[]>([])
  const [recent, setRecent] = useState<Alert[]>([])

  const load = useCallback(async () => {
    try {
      const [s, t, a] = await Promise.all([
        api<Summary>('/api/v1/stats/summary'),
        api<{ points: TimeseriesPoint[] }>('/api/v1/stats/timeseries'),
        api<{ alerts: Alert[] }>('/api/v1/alerts?limit=7'),
      ])
      setSummary(s)
      setSeries(t.points)
      setRecent(a.alerts)
    } catch {
      /* handled by client */
    }
  }, [])

  useEffect(() => {
    load()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  }, [load])

  const maxSev = Math.max(...(summary?.by_severity ?? []).map((s) => s.count), 1)

  return (
    <main className="content">
      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">
            <Icon name="activity" />
            Events · 24h
          </div>
          <div className="kpi-value num">{summary ? summary.events_24h.toLocaleString() : '…'}</div>
          <div className="kpi-foot">
            <span className="kpi-delta flat">peak {summary ? Math.round(summary.ingest_rate_peak_eps) : 0} eps</span>
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">
            <Icon name="bell" />
            Active alerts
          </div>
          <div className="kpi-value num">{summary?.active_alerts ?? '…'}</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">
            <Icon name="alert" />
            Critical alerts
          </div>
          <div className="kpi-value num" style={summary && summary.critical_alerts > 0 ? { color: 'var(--crit)' } : undefined}>
            {summary?.critical_alerts ?? '…'}
          </div>
          {summary && summary.critical_alerts > 0 && (
            <div className="kpi-foot">
              <Link to="/alerts" className="kpi-delta down">
                needs triage
              </Link>
            </div>
          )}
        </div>
        <div className="kpi">
          <div className="kpi-label">
            <Icon name="file" />
            Rules enabled
          </div>
          <div className="kpi-value num">{summary?.rules_enabled ?? '…'}</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">
            <Icon name="server" />
            Agents
          </div>
          <div className="kpi-value num">live</div>
          <div className="kpi-foot">
            <Link to="/admin" className="kpi-delta flat">
              manage
            </Link>
          </div>
        </div>
      </div>

      <div className="grid">
        <div className="card col-8">
          <div className="card-header">
            <div>
              <div className="card-title">Event volume</div>
              <div className="card-sub">Events per hour, last 24 hours · refreshes every 15s</div>
            </div>
            <div className="card-actions">
              <span className="legend">
                <i style={{ background: 'var(--chart-1)' }} />
                Events/hour
              </span>
            </div>
          </div>
          <div className="card-body">
            <VolumeChart points={series} />
          </div>
        </div>

        <div className="card col-4">
          <div className="card-header">
            <div className="card-title">Alerts by severity</div>
            <div className="card-actions">
              <Link className="btn btn-ghost btn-sm" to="/alerts">
                View all
              </Link>
            </div>
          </div>
          <div className="card-body">
            {(summary?.by_severity ?? [])
              .slice()
              .sort((a, b) => (sevColor[a.severity] ? Object.keys(sevColor).indexOf(a.severity) - Object.keys(sevColor).indexOf(b.severity) : 99))
              .map((s) => (
                <div className="hbar" key={s.severity}>
                  <span className="lbl" style={{ color: sevColor[s.severity] }}>
                    {s.severity}
                  </span>
                  <div className="track">
                    <div className="fill" style={{ width: `${(s.count / maxSev) * 100}%`, background: sevColor[s.severity], display: 'block' }} />
                  </div>
                  <span className="val num">{s.count}</span>
                </div>
              ))}
            {summary && summary.critical_alerts > 0 && (
              <div className="note-strip danger" style={{ marginTop: 18 }}>
                <Icon name="alert" className="ic ic-sm" />
                <span>
                  {summary.critical_alerts} critical alert{summary.critical_alerts > 1 ? 's' : ''} awaiting triage.{' '}
                  <Link to="/alerts">Review now</Link>
                </span>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid">
        <div className="card col-8">
          <div className="card-header">
            <div className="card-title">Latest alerts</div>
            <div className="card-actions">
              <Link className="btn btn-secondary btn-sm" to="/alerts">
                Open triage
              </Link>
            </div>
          </div>
          <div className="alert-list">
            {recent.length === 0 && <div className="empty">No alerts yet. Import Sigma rules or replay the sample attack.</div>}
            {recent.map((a) => (
              <Link className="alert-row" key={a.id} to="/alerts" style={{ color: 'inherit' }}>
                <Stripe severity={a.severity} />
                <div className="ar-body">
                  <div className="ar-title">{a.title}</div>
                  <div className="ar-meta">
                    <span>{alertEntityText(a)}</span>
                    <span className="sep" />
                    <span>{a.event_count} events</span>
                    <span className="sep" />
                    {(a.attack_techniques ?? []).map((t) => (
                      <span className="tag" key={t}>
                        {t}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="ar-side">
                  <SeverityBadge severity={a.severity} />
                  <Meter value={a.risk_score} severity={a.severity} />
                  <span className="mono muted">{fmtTime(a.last_seen)}</span>
                </div>
              </Link>
            ))}
          </div>
        </div>

        <div className="card col-4">
          <div className="card-header">
            <div className="card-title">Top hosts · 24h</div>
          </div>
          <div className="card-body">
            {(summary?.top_hosts ?? []).map((h) => {
              const max = Math.max(...(summary?.top_hosts ?? [{ count: 1 }]).map((x) => x.count), 1)
              return (
                <div className="hbar" key={h.host}>
                  <span className="lbl mono">{h.host}</span>
                  <div className="track">
                    <div
                      className="fill"
                      style={{ width: `${(h.count / max) * 100}%` }}
                    />
                  </div>
                  <span className="val num">{(h.count / 1000).toFixed(1)}k</span>
                </div>
              )
            })}
            <div style={{ marginTop: 20, borderTop: '1px dashed var(--ink-line)', paddingTop: 14 }}>
              <div className="field-label" style={{ marginBottom: 10 }}>
                Top event categories
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5, color: 'var(--text-2)' }}>
                {(summary?.top_categories ?? []).map((c) => (
                  <span key={c.category} style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span>
                      <SevDot severity="info" /> {c.category}
                    </span>
                    <b className="num">{c.count.toLocaleString()}</b>
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      <p className="page-foot">Aegis SIEM · connected to your live database</p>
    </main>
  )
}
