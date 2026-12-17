import type { Alert } from '../api/types'

const sevClass: Record<string, string> = {
  critical: 'b-crit',
  high: 'b-high',
  medium: 'b-med',
  low: 'b-low',
  info: 'b-info',
}
const sevDot: Record<string, string> = {
  critical: 'sd-crit',
  high: 'sd-high',
  medium: 'sd-med',
  low: 'sd-low',
  info: 'sd-info',
}
const stripeClass: Record<string, string> = {
  critical: 'st-crit',
  high: 'st-high',
  medium: 'st-med',
  low: 'st-low',
  info: 'st-info',
}
const meterClass: Record<string, string> = {
  critical: 'mf-crit',
  high: 'mf-high',
  medium: 'mf-med',
  low: 'mf-low',
  info: 'mf-accent',
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`badge ${sevClass[severity] ?? 'b-neutral'}`}>
      <span className="bd" />
      {severity.toUpperCase()}
    </span>
  )
}

export function SevDot({ severity }: { severity?: string }) {
  return <span className={`sev-dot ${sevDot[severity ?? 'info'] ?? 'sd-info'}`} />
}

export function Stripe({ severity }: { severity: string }) {
  return <span className={`stripe ${stripeClass[severity] ?? 'st-info'}`} />
}

export function Meter({ value, severity }: { value: number; severity: string }) {
  return (
    <span className="ar-risk">
      <span className="meter">
        <span className={`meter-fill ${meterClass[severity] ?? 'mf-accent'}`} style={{ width: `${value}%`, display: 'block' }} />
      </span>
      <span className="mono num">{value}</span>
    </span>
  )
}

const statusClass: Record<string, string> = {
  new: 'b-crit',
  acknowledged: 'b-accent',
  resolved: 'b-success',
  closed: 'b-neutral',
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge ${statusClass[status] ?? 'b-neutral'}`}>{status}</span>
}

export function RiskFillClass(severity: string): string {
  return meterClass[severity] ?? 'mf-accent'
}

export function fmtTime(iso: string): string {
  const d = new Date(iso)
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function fmtDateTime(iso: string): string {
  const d = new Date(iso)
  return d.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

export function alertEntityText(a: Alert): string {
  if (!a.entity) return ''
  const bits = [a.entity.type !== 'host' ? a.entity.value : a.entity.value]
  if (a.entity.host && a.entity.type !== 'host') bits.push(a.entity.host)
  return bits.filter(Boolean).join(' · ')
}
