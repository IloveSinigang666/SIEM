import { useEffect, useRef, useState } from 'react'
import { wsUrl } from '../api/client'
import type { LiveMessage } from '../api/types'

// useLiveAlerts opens the alert stream and survives disconnects with a
// capped backoff. Returns connection status for the LIVE badge.
export function useLiveAlerts(onMessage: (m: LiveMessage) => void, enabled = true): boolean {
  const cbRef = useRef(onMessage)
  cbRef.current = onMessage
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    if (!enabled) return
    let ws: WebSocket | null = null
    let disposed = false
    let retry = 0
    let timer: ReturnType<typeof setTimeout> | undefined

    const connect = () => {
      if (disposed) return
      ws = new WebSocket(wsUrl())
      ws.onopen = () => {
        retry = 0
        setConnected(true)
      }
      ws.onmessage = (ev) => {
        try {
          cbRef.current(JSON.parse(ev.data) as LiveMessage)
        } catch {
          /* ignore malformed frames */
        }
      }
      ws.onclose = () => {
        setConnected(false)
        if (!disposed) {
          retry += 1
          timer = setTimeout(connect, Math.min(5000, 500 * retry))
        }
      }
      ws.onerror = () => ws?.close()
    }
    connect()

    return () => {
      disposed = true
      if (timer) clearTimeout(timer)
      ws?.close()
    }
  }, [enabled])

  return connected
}
