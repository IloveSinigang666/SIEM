import { useCallback, useEffect, useState } from 'react'
import { api, canMutate, getUser } from '../api/client'
import type { Rule } from '../api/types'
import { Icon } from '../components/Icon'
import { SeverityBadge, fmtDateTime } from '../components/Bits'

const typeIcon: Record<string, string> = { sigma: 'file', match: 'eye', threshold: 'zap' }

export function Rules() {
  const [rules, setRules] = useState<Rule[]>([])
  const [importOpen, setImportOpen] = useState(false)
  const [yaml, setYaml] = useState('')
  const [importError, setImportError] = useState('')
  const [busy, setBusy] = useState(false)
  const [packMsg, setPackMsg] = useState('')
  const isAdmin = getUser()?.role === 'admin'

  const load = useCallback(async () => {
    const res = await api<{ rules: Rule[] }>('/api/v1/rules')
    setRules(res.rules)
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const importPack = async () => {
    setBusy(true)
    setPackMsg('')
    try {
      const res = await api<{ imported: number; skipped: number }>('/api/v1/rules/sigma/import-pack', { method: 'POST' })
      setPackMsg(`Starter Sigma pack: ${res.imported} imported, ${res.skipped} already present.`)
      await load()
    } catch (err) {
      setPackMsg(err instanceof Error ? err.message : 'pack import failed')
    } finally {
      setBusy(false)
    }
  }

  const toggle = async (r: Rule) => {
    const next = r.status === 'enabled' ? 'disabled' : 'enabled'
    await api(`/api/v1/rules/${r.id}`, { method: 'PATCH', body: JSON.stringify({ status: next }) })
    setRules((prev) => prev.map((x) => (x.id === r.id ? { ...x, status: next } : x)))
  }

  const remove = async (r: Rule) => {
    if (!confirm(`Delete rule "${r.name}"? This cannot be undone.`)) return
    await api(`/api/v1/rules/${r.id}`, { method: 'DELETE' })
    setRules((prev) => prev.filter((x) => x.id !== r.id))
  }

  const importSigma = async () => {
    setBusy(true)
    setImportError('')
    try {
      await api<Rule>('/api/v1/rules/sigma/import', { method: 'POST', body: JSON.stringify({ yaml }) })
      setImportOpen(false)
      setYaml('')
      await load()
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'import failed')
    } finally {
      setBusy(false)
    }
  }

  const enabled = rules.filter((r) => r.status === 'enabled').length

  return (
    <main className="content">
      <div className="page-head">
        <div>
          <h2>Rule library</h2>
          <p>
            Stream rules evaluate every event; threshold rules aggregate over sliding windows.{' '}
            <b className="num">{enabled}</b> of {rules.length} enabled.
          </p>
        </div>
        <div className="actions">
          {canMutate() && (
            <>
              <button className="btn btn-secondary" onClick={importPack} disabled={busy}>
                <Icon name="download" />
                Import starter pack
              </button>
              <button className="btn btn-secondary" onClick={() => { setImportOpen(true); setImportError('') }}>
                <Icon name="upload" />
                Import Sigma
              </button>
            </>
          )}
        </div>
      </div>

      {packMsg && (
        <div className="note-strip">
          <Icon name="check" className="ic ic-sm" />
          <span>{packMsg}</span>
        </div>
      )}

      <div className="card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Rule</th>
                <th style={{ width: 110 }}>Type</th>
                <th style={{ width: 100 }}>Severity</th>
                <th style={{ width: 220 }}>ATT&amp;CK</th>
                <th style={{ width: 150 }}>Updated</th>
                <th style={{ width: 90 }}>Status</th>
                <th style={{ width: 60 }} />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="td-main">
                    <strong>{r.name}</strong>
                    <small className="mono">{r.slug}</small>
                  </td>
                  <td>
                    <span className="badge b-accent">
                      <Icon name={typeIcon[r.type] ?? 'file'} className="ic ic-sm" />
                      {r.type}
                    </span>
                  </td>
                  <td>
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td>
                    {(r.attack_techniques ?? []).map((t) => (
                      <span className="tag" key={t} style={{ marginRight: 4 }}>
                        {t}
                      </span>
                    ))}
                    {(r.attack_techniques ?? []).length === 0 && <span className="muted">—</span>}
                  </td>
                  <td className="mono">{fmtDateTime(r.updated_at)}</td>
                  <td>
                    {canMutate() ? (
                      <label className="switch" title={r.status}>
                        <input type="checkbox" checked={r.status === 'enabled'} onChange={() => toggle(r)} />
                        <span />
                      </label>
                    ) : (
                      <span className={`badge ${r.status === 'enabled' ? 'b-success' : 'b-neutral'}`}>{r.status}</span>
                    )}
                  </td>
                  <td className="actions-cell">
                    {isAdmin && (
                      <button className="btn btn-ghost btn-sm" title="Delete rule" onClick={() => remove(r)}>
                        <Icon name="x" className="ic ic-sm" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={7}>
                    <div className="empty">No rules yet. Import Sigma YAML or restart the server to seed the starter pack.</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {importOpen && (
        <div className="overlay" onClick={() => setImportOpen(false)}>
          <div className="dialog" onClick={(e) => e.stopPropagation()}>
            <div className="dialog-header">
              <Icon name="upload" className="ic ic-lg" />
              <h3>Import Sigma rule</h3>
              <button className="icon-btn" style={{ marginLeft: 'auto' }} onClick={() => setImportOpen(false)}>
                <Icon name="x" className="ic ic-sm" />
              </button>
            </div>
            <div className="dialog-body">
              {importError && <div className="note-strip danger">{importError}</div>}
              <div className="field">
                <label className="field-label">Paste Sigma YAML</label>
                <textarea
                  className="input"
                  style={{ minHeight: 280, fontFamily: 'var(--mono)', fontSize: 12.5 }}
                  placeholder={'title: My detection\ndetection:\n  selection:\n    event_category: process\n  condition: selection\nlevel: high\ntags:\n  - attack.t1059.001'}
                  value={yaml}
                  onChange={(e) => setYaml(e.target.value)}
                />
              </div>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Supported: wildcards, <span className="mono">|contains</span>, <span className="mono">|startswith</span>,{' '}
                <span className="mono">|endswith</span>, <span className="mono">|re</span>, and conditions{' '}
                <span className="mono">selection</span>, <span className="mono">a or b</span>,{' '}
                <span className="mono">1 of x*</span>, <span className="mono">all of x*</span>,{' '}
                <span className="mono">selection and not filter</span>.
              </p>
            </div>
            <div className="dialog-footer">
              <button className="btn btn-secondary" onClick={() => setImportOpen(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={importSigma} disabled={busy || !yaml.trim()}>
                <Icon name="check" className="ic ic-sm" />
                {busy ? 'Importing…' : 'Import rule'}
              </button>
            </div>
          </div>
        </div>
      )}

      <p className="page-foot">Disabled rules stay in the library but stop evaluating immediately</p>
    </main>
  )
}
