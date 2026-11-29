import { useEffect, useRef } from 'react'

const FOCUSABLE_SELECTOR =
  'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'

/** Form controls that should receive initial focus ahead of the header's close button. */
const INITIAL_FOCUS_SELECTOR =
  '[data-autofocus], input:not([type="hidden"]), select, textarea'

function focusableWithin(root: HTMLElement | null): HTMLElement[] {
  if (!root) return []
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.matches(':disabled') && el.getClientRects().length > 0
  )
}

// useModalA11y bundles the dialog behaviour every modal in the dashboard
// shares: Escape closes, Tab is trapped inside the dialog, the first form
// control (or else the first focusable element) receives focus on open, focus
// returns to the opener on close, and body scrolling is locked while open.
// Attach the returned ref to the dialog panel (the element with role="dialog").
//
// The effect depends on `isOpen` alone. Callers almost always pass an inline
// `onClose`, which is a new function on every render; keying the effect on it
// re-ran open/close on every keystroke in the dialog, moving focus out of the
// field being typed into after the first character.
export function useModalA11y(isOpen: boolean, onClose: () => void) {
  const modalRef = useRef<HTMLDivElement>(null)
  const onCloseRef = useRef(onClose)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    if (!isOpen) return

    const previousActiveElement = document.activeElement as HTMLElement | null

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseRef.current()
        return
      }

      if (e.key !== 'Tab') return
      const focusableElements = focusableWithin(modalRef.current)
      if (focusableElements.length === 0) return

      const firstElement = focusableElements[0]
      const lastElement = focusableElements[focusableElements.length - 1]

      if (e.shiftKey) {
        if (document.activeElement === firstElement) {
          e.preventDefault()
          lastElement.focus()
        }
      } else if (document.activeElement === lastElement) {
        e.preventDefault()
        firstElement.focus()
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'

    const frame = requestAnimationFrame(() => {
      const root = modalRef.current
      if (!root) return
      const preferred = Array.from(
        root.querySelectorAll<HTMLElement>(INITIAL_FOCUS_SELECTOR)
      ).find((el) => !el.matches(':disabled') && el.getClientRects().length > 0)
      ;(preferred ?? focusableWithin(root)[0])?.focus()
    })

    return () => {
      cancelAnimationFrame(frame)
      document.removeEventListener('keydown', handleKeyDown)
      document.body.style.overflow = previousOverflow
      previousActiveElement?.focus?.()
    }
  }, [isOpen])

  return modalRef
}
