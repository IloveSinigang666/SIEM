import { useCallback, useEffect, useState } from 'react'
import { api } from '../api/client'
import type { AttackCoverage } from '../api/types'
import { Icon } from '../components/Icon'

export function AttackMatrix() {
  const [coverage, setCoverage] = useState<AttackCoverage | null>(null)
  const [showAll, setShowAll] = useState(true)

  const load = useCallback(async () => {
    const res = await api<AttackCoverage>('/api/v1/attack/coverage')
    setCoverage(res)
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const pct = coverage && coverage.total > 0 ? Math.round((coverage.covered / coverage.total) * 100) : 0

  return (
    <main className="content">
      <div className="grid">
        <div className="card col-8">
          <div className="card-header">
            <div>
              <div className="card-title">Detection coverage</div>
              <div className="card-sub">
                {coverage ? `${coverage.covered} of ${coverage.total} catalog techniques have an enabled rule` : 'loading…'}
              </div>
            </div>
            <div className="card-actions">
              <div className="legend">
                <span><i style={{ background: 'var(--crit-bg)', border: '1px solid var(--crit)' }} />Active alerts</span>
                <span><i style={{ background: 'var(--accent-soft)', border: '1px solid var(--accent)' }} />Covered</span>
                <span><i style={{ background: 'rgba(255,255,255,.5)', border: '1px solid var(--ink-line-strong)' }} />No coverage</span>
              </div>
            </div>
          </div>
          <div className="card-body" style={{ display: 'flex', alignItems: 'center', gap: 24 }}>
            <div style={{ textAlign: 'center', flex: 'none' }}>
              <div style={{ fontSize: 34, fontWeight: 800, letterSpacing: '-1px' }}>{pct}%</div>
              <div style={{ fontSize: 11.5, color: 'var(--text-3)', fontWeight: 600 }}>COVERAGE</div>
            </div>
            <div style={{ flex: 1 }}>
              <div className="progress"><div style={{ width: `${pct}%` }} /></div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 8, fontSize: 12, color: 'var(--text-2)' }}>
                <span><b className="num">{coverage?.active_techniques ?? 0}</b> techniques with live alerts</span>
                <span><b className="num">{coverage ? coverage.total - coverage.covered : 0}</b> uncovered</span>
              </div>
            </div>
            <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13, color: 'var(--text-2)', flex: 'none' }}>
              <label className="switch">
                <input type="checkbox" checked={!showAll} onChange={(e) => setShowAll(!e.target.checked)} />
                <span />
              </label>
              Only detections
            </label>
          </div>
        </div>

        <div className="card col-4">
          <div className="card-header">
            <div className="card-title">Coverage by tactic</div>
          </div>
          <div className="card-body">
            {(coverage?.tactics ?? []).map((t) => {
              const covered = t.techniques.filter((x) => x.covered).length
              return (
                <div className="hbar" key={t.key}>
                  <span className="lbl">{t.name}</span>
                  <div className="track">
                    <div
                      className="fill"
                      style={{ width: `${t.techniques.length ? (covered / t.techniques.length) * 100 : 0}%`, background: 'var(--accent)', display: 'block' }}
                    />
                  </div>
                  <span className="val num">{covered}/{t.techniques.length}</span>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">MITRE ATT&amp;CK Enterprise matrix</div>
            <div className="card-sub">Cell state comes from your enabled rules (covered) and open alerts (red count)</div>
          </div>
        </div>
        <div className="matrix-wrap">
          <div className="matrix">
            {(coverage?.tactics ?? []).map((tactic) => {
              const visible = showAll ? tactic.techniques : tactic.techniques.filter((t) => t.covered || t.active > 0)
              const covered = tactic.techniques.filter((x) => x.covered).length
              return (
                <div className="tactic-col" key={tactic.key}>
                  <div className="tactic-head">
                    <b>{tactic.name}</b>
                    <small>{covered} / {tactic.techniques.length} covered</small>
                  </div>
                  {visible.map((t) => (
                    <div
                      key={t.id}
                      className={`technique ${t.active > 0 ? 'active' : t.covered ? 'covered' : ''}`}
                      title={`${t.id} · ${t.name}${t.covered ? ' · covered' : ' · no rule'}${t.active > 0 ? ` · ${t.active} open alerts` : ''}`}
                    >
                      {t.active > 0 && <span className="tech-count">{t.active}</span>}
                      <b>{t.name}</b>
                      <span className="tech-id">{t.id}</span>
                    </div>
                  ))}
                  {visible.length === 0 && <div className="technique" style={{ opacity: 0.5 }}>no detections</div>}
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {coverage && coverage.unmapped_rules > 0 && (
        <div className="note-strip warning" style={{ maxWidth: 760 }}>
          <Icon name="alert" className="ic ic-sm" />
          <span>
            <b>{coverage.unmapped_rules}</b> rule technique{coverage.unmapped_rules > 1 ? 's are' : ' is'} outside the
            built-in catalog and not shown in the matrix.
          </span>
        </div>
      )}

      <p className="page-foot">MITRE ATT&amp;CK Enterprise · baseline of common techniques · coverage recomputed on each load</p>
    </main>
  )
}
