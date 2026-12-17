import { useCallback, useEffect, useState } from 'react'
import { flushSync } from 'react-dom'

type Theme = 'light' | 'dark'

const STORAGE_KEY = 'theme'

function initialTheme(): Theme {
  if (typeof window === 'undefined') return 'light'
  const saved = localStorage.getItem(STORAGE_KEY)
  if (saved === 'light' || saved === 'dark') return saved
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

function applyThemeClass(theme: Theme) {
  document.documentElement.classList.toggle('dark', theme === 'dark')
}

/** Minimal View Transitions shape — independent of the TS DOM lib version. */
type DocumentWithVT = {
  startViewTransition?: (update: () => void) => { ready: Promise<void> }
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(initialTheme)

  useEffect(() => {
    applyThemeClass(theme)
    localStorage.setItem(STORAGE_KEY, theme)
  }, [theme])

  /**
   * Toggle the theme with an expanding-circle reveal from the click point:
   * the old theme stays on screen as the View Transition snapshot while the
   * new theme is unclipped from circle(0px) to circle(150%) at (x, y).
   */
  const toggleTheme = useCallback(
    (x: number, y: number) => {
      const next: Theme = theme === 'dark' ? 'light' : 'dark'

      const doc = document as unknown as DocumentWithVT
      const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
      if (reduced || !doc.startViewTransition) {
        setTheme(next) // graceful fallback: instant swap
        return
      }

      const transition = doc.startViewTransition(() => {
        // Flip the class synchronously so the "new" snapshot shows the next theme.
        applyThemeClass(next)
        flushSync(() => setTheme(next))
      })

      // Circle big enough to reach the farthest screen corner from the click.
      const radius = Math.hypot(
        Math.max(x, window.innerWidth - x),
        Math.max(y, window.innerHeight - y),
      )

      transition.ready
        .then(() => {
          document.documentElement.animate(
            [
              { clipPath: `circle(0px at ${x}px ${y}px)` },
              { clipPath: `circle(${radius}px at ${x}px ${y}px)` },
            ] as unknown as Keyframe[],
            { duration: 600, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' },
          )
        })
        .catch(() => {
          // Transition was skipped (e.g. another one started) — theme already applied.
        })
    },
    [theme],
  )

  return { theme, toggleTheme }
}
