import { useId, useState } from 'react'
import { useModalA11y } from '../../hooks/useModalA11y'

interface ConfirmModalProps {
  isOpen: boolean
  onClose: () => void
  /**
   * Runs on confirm. When it returns a promise the dialog stays open with the
   * confirm button disabled until it settles, so a slow request cannot be
   * fired twice and its outcome is reported while the operator is still
   * looking at the action they confirmed. The dialog closes afterwards either
   * way; the caller reports failures (a toast).
   */
  onConfirm: () => void | Promise<unknown>
  title: string
  message: string
  confirmLabel?: string
  /** Confirm-button label while an async onConfirm is pending. */
  busyLabel?: string
  cancelLabel?: string
  variant?: 'danger' | 'warning' | 'default'
}

export function ConfirmModal({
  isOpen,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  busyLabel = 'Working…',
  cancelLabel = 'Cancel',
  variant = 'default',
}: ConfirmModalProps) {
  const [busy, setBusy] = useState(false)
  // Escape / backdrop / Cancel must not abandon an in-flight action half way.
  const requestClose = () => {
    if (!busy) onClose()
  }
  const modalRef = useModalA11y(isOpen, requestClose)
  const titleId = useId()
  const messageId = useId()

  if (!isOpen) return null

  const confirmButtonClasses = {
    danger: 'bg-bifrost-error hover:bg-bifrost-error/80 text-bifrost-on-accent',
    warning: 'bg-bifrost-warning hover:bg-bifrost-warning/80 text-bifrost-on-warning',
    default: 'btn-primary',
  }

  const handleConfirm = async () => {
    if (busy) return
    const result = onConfirm()
    if (result instanceof Promise) {
      setBusy(true)
      try {
        await result
      } catch {
        // The caller owns error reporting; never leave the dialog stuck.
      } finally {
        setBusy(false)
      }
    }
    onClose()
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="presentation">
      {/* Backdrop */}
      <div className="absolute inset-0 bg-bifrost-overlay backdrop-blur-sm" onClick={requestClose} aria-hidden="true" />

      {/* Modal */}
      <div
        ref={modalRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={messageId}
        className="relative w-full max-w-md bg-bifrost-card border border-bifrost-border rounded-xl shadow-2xl animate-slide-up"
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-3 px-4 py-4 sm:px-6 border-b border-bifrost-border">
          <h2 id={titleId} className="min-w-0 break-words text-xl font-semibold text-bifrost-heading">{title}</h2>
          <button
            type="button"
            onClick={requestClose}
            disabled={busy}
            className="shrink-0 p-1 text-bifrost-muted hover:text-bifrost-heading transition-colors"
            aria-label="Close dialog"
          >
            <svg className="w-6 h-6" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Content */}
        <div className="px-4 py-4 sm:px-6">
          <p id={messageId} className="text-bifrost-text break-words">{message}</p>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-3 px-4 py-4 sm:px-6 border-t border-bifrost-border">
          <button type="button" onClick={requestClose} disabled={busy} className="btn btn-secondary">
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            disabled={busy}
            aria-busy={busy}
            className={`btn ${confirmButtonClasses[variant]}`}
          >
            {busy ? busyLabel : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
