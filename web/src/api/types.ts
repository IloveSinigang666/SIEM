export interface Event {
  id?: number
  ts: string
  received_at?: string
  source?: string
  agent_id?: string
  host?: string
  category?: string
  action?: string
  outcome?: string
  code?: number
  severity?: string
  user_name?: string
  user_domain?: string
  process_name?: string
  process_id?: number
  src_ip?: string
  src_port?: number
  dst_ip?: string
  dst_port?: number
  message?: string
  fields?: unknown
  raw?: unknown
}

export interface AlertEntity {
  type: string
  value: string
  host?: string
}

export interface Alert {
  id: string
  rule_id?: string
  rule_name: string
  severity: string
  risk_score: number
  status: string
  title: string
  summary?: string
  entity?: AlertEntity
  event_count: number
  attack_tactics?: string[]
  attack_techniques?: string[]
  assigned_to?: string
  incident_id?: string
  first_seen: string
  last_seen: string
  created_at: string
}

export interface Incident {
  id: string
  ref: string
  title: string
  severity: string
  status: string
  summary?: string
  owner_id?: string
  attack_techniques?: string[]
  alert_count: number
  created_at: string
  updated_at: string
  closed_at?: string
}

export interface TimelineEntry {
  id: number
  ts: string
  kind: string
  ref_id?: string
  actor?: string
  body: string
}

export interface Rule {
  id: string
  name: string
  slug: string
  description?: string
  type: string
  status: string
  severity: string
  definition?: unknown
  attack_tactics?: string[]
  attack_techniques?: string[]
  platform?: string[]
  created_at: string
  updated_at: string
}

export interface Agent {
  id: string
  hostname: string
  platform: string
  version: string
  first_seen: string
  last_seen: string
}

export interface APIKey {
  id: string
  name: string
  prefix: string
  scopes: string[]
  created_at: string
  last_used_at?: string
  revoked_at?: string
}

export interface AuditEntry {
  id: number
  ts: string
  actor: string
  action: string
  target: string
  source_ip: string
  result: string
}

export interface Summary {
  events_24h: number
  ingest_rate_peak_eps: number
  active_alerts: number
  critical_alerts: number
  rules_enabled: number
  rules_total: number
  by_severity: { severity: string; count: number }[]
  top_hosts: { host: string; count: number }[]
  top_categories: { category: string; count: number }[]
}

export interface TimeseriesPoint {
  hour: string
  events: number
  alerts: number
}

export interface LiveMessage {
  type: string
  alert?: Alert
}

export interface AttackTechnique {
  id: string
  name: string
  covered: boolean
  active: number
}

export interface AttackTactic {
  key: string
  name: string
  techniques: AttackTechnique[]
}

export interface AttackCoverage {
  tactics: AttackTactic[]
  covered: number
  total: number
  active_techniques: number
  unmapped_rules: number
}
