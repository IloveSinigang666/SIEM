import { Fragment, useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api } from '../api/client'
import type { Event } from '../api/types'
import { Icon } from '../components/Icon'
import { SevDot, fmtTime } from '../components/Bits'
import { canMutate } from '../api/client'

export function Events() {
  const [params] = useSearchParams()
  const [host, setHost] = useState(params.get('host') ?? '')
  const [category, setCategory] = useState(params.get('category') ?? '')
  const [severity, setSeverity] = useState(params.get('severity') ?? '')
  const [outcome, setOutcome] = useState(params.get('outcome') ?? '')
  const [q, setQ] = useState(params.get('q') ?? '')
  const [events, setEvents] = useState<Event[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [raw, setRaw] = useState<string>('')
  const [loading, setLoading] = useState(false)
  const [clearConfirm, setClearConfirm] = useState(false)

  const limit = 25

  const load = useCallback(
    async (off: number) => {
      setLoading(true)
      try {
        const qs = new URLSearchParams({ limit: String(limit), offset: String(off) })
        if (host) qs.set('host', host)
        if (category) qs.set('category', category)
        if (severity) qs.set('severity', severity)
        if (outcome) qs.set('outcome', outcome)
        if (q) qs.set('q', q)
        const res = await api<{ total: number; events: Event[] }>(`/api/v1/events?${qs}`)
        setEvents(res.events)
        setTotal(res.total)
        setOffset(off)
      } finally {
        setLoading(false)
      }
    },
    [host, category, severity, outcome, q],
  )

  useEffect(() => {
    load(0)
  }, [load])

  const toggle = async (e: Event) => {
    if (expanded === e.id) {
      setExpanded(null)
      return
    }
    setExpanded(e.id ?? null)
    if (e.raw === undefined) {
      const full = await api<Event>(`/api/v1/events/${e.id}`)
      setRaw(JSON.stringify(full, null, 2))
    } else {
      setRaw(JSON.stringify(e, null, 2))
    }
  }

  const clearAll = async () => {
    try {
      await api('/api/v1/events', { method: 'DELETE' })
      setClearConfirm(false)
      await load(0)
    } catch {
      // error handled by client
    }
  }

  return (
    <main className="content">
      <div className="card">
        <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
            <div className="search-field" style={{ flex: 1 }}>
              <Icon name="search" />
              <input
                className="mono"
                style={{ fontSize: 12.5 }}
                placeholder="substring match on message…"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && load(0)}
              />
            </div>
            <button className="btn btn-primary" onClick={() => load(0)}>
              Apply
            </button>
          </div>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <select className="select" style={{ width: 150 }} value={severity} onChange={(e) => { setSeverity(e.target.value); setOffset(0) }}>
              <option value="">Severity: all</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select className="select" style={{ width: 160 }} value={category} onChange={(e) => { setCategory(e.target.value); setOffset(0) }}>
              <option value="">Category: all</option>
              <option value="authentication">authentication</option>
              <option value="process">process</option>
              <option value="network">network</option>
              <option value="database">database</option>
              <option value="iam">iam</option>
              <option value="device">device</option>
            </select>
            <select className="select" style={{ width: 140 }} value={outcome} onChange={(e) => { setOutcome(e.target.value); setOffset(0) }}>
              <option value="">Outcome: all</option>
              <option value="success">success</option>
              <option value="failure">failure</option>
            </select>
            <input
              className="input"
              style={{ width: 180 }}
              placeholder="host filter…"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && load(0)}
            />
            <button
              className="btn btn-secondary"
              onClick={() => {
                setHost(''); setCategory(''); setSeverity(''); setOutcome(''); setQ(''); setOffset(0)
              }}
            >
              Reset
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <div className="card-title">Results</div>
            <div className="card-sub">
              <b className="num" style={{ color: 'var(--text)' }}>{total.toLocaleString()}</b> matching events
              {loading ? ' · loading…' : ''}
            </div>
          </div>
          <div className="card-actions">
            {canMutate() && (
              <>
                <button className="btn btn-danger btn-sm" onClick={() => setClearConfirm(true)} disabled={loading || total === 0}>
                  <Icon name="x" className="ic ic-sm" />
                  Clear All Events
                </button>
                {clearConfirm && (
                  <div className="note-strip danger" style={{ marginTop: 8, padding: 8, fontSize: 12.5 }}>
                    <Icon name="alert" className="ic ic-sm" />
                    <span>
                      <b>Delete ALL {total} events?</b> This cannot be undone.
                      <button className="btn btn-danger btn-sm" style={{ marginLeft: 10 }} onClick={clearAll}>
                        Delete All
                      </button>
                      <button className="btn btn-secondary btn-sm" style={{ marginLeft: 5 }} onClick={() => setClearConfirm(false)}>
                        Cancel
                      </button>
                    </span>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 110 }}>Time</th>
                <th style={{ width: 50 }}>Sev</th>
                <th style={{ width: 120 }}>Category</th>
                <th style={{ width: 130 }}>Host</th>
                <th style={{ width: 110 }}>User</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <Fragment key={e.id}>
                  <tr className={`clickable ${expanded === e.id ? 'expanded' : ''}`} onClick={() => toggle(e)}>
                    <td className="mono">{fmtTime(e.ts)}</td>
                    <td>
                      <SevDot severity={e.severity} />
                    </td>
                    <td>{e.category}</td>
                    <td className="mono">{e.host}</td>
                    <td className="mono">{e.user_name || 'n/a'}</td>
                    <td>{e.message}</td>
                  </tr>
                  {expanded === e.id && (
                    <tr className="row-detail">
                      <td colSpan={6}>
                        <pre>{raw}</pre>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
              {events.length === 0 && !loading && (
                <tr>
                  <td colSpan={6}>
                    <div className="empty">No events match these filters.</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="table-foot">
          Showing <b className="num" style={{ color: 'var(--text-2)' }}>{events.length ? offset + 1 : 0}–{offset + events.length}</b> of{' '}
          <b className="num" style={{ color: 'var(--text-2)' }}>{total.toLocaleString()}</b>
          <div className="pager">
            <button disabled={offset === 0} onClick={() => load(Math.max(0, offset - limit))}>
              Prev
            </button>
            <button disabled={offset + limit >= total} onClick={() => load(offset + limit)}>
              Next
            </button>
          </div>
        </div>
      </div>

      <p className="page-foot">Click a row to inspect the raw stored payload</p>
    </main>
  )
}
