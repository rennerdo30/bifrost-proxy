import { useId, useState } from 'react'
import { useModalA11y } from '../hooks/useModalA11y'

interface ConfirmModalProps {
  isOpen: boolean
  onClose: () => void
  onConfirm: () => void | Promise<unknown>
  title: string
  message: string
  confirmLabel?: string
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
  cancelLabel = 'Cancel',
  variant = 'default',
}: ConfirmModalProps) {
  const [busy, setBusy] = useState(false)
  const id = useId()
  const requestClose = () => {
    if (!busy) onClose()
  }
  const modalRef = useModalA11y(isOpen, requestClose)
  const confirm = async () => {
    if (busy) return
    setBusy(true)
    try {
      await onConfirm()
      onClose()
    } catch {
      // The caller displays the failure and can retry from this dialog.
    } finally {
      setBusy(false)
    }
  }

  if (!isOpen) return null

  const confirmButtonClasses = {
    danger: 'bg-bifrost-error hover:bg-bifrost-error/80 text-bifrost-on-accent',
    warning: 'bg-bifrost-warning hover:bg-bifrost-warning/80 text-bifrost-on-warning',
    default: 'btn-primary',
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
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-message`}
        aria-busy={busy}
        className="relative w-full max-w-md bg-bifrost-card border border-bifrost-border rounded-xl shadow-2xl animate-slide-up"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-bifrost-border">
          <h2 id={`${id}-title`} className="text-xl font-semibold text-bifrost-text">{title}</h2>
          <button
            type="button"
            onClick={requestClose}
            disabled={busy}
            className="p-1 text-bifrost-muted hover:text-bifrost-text transition-colors"
            aria-label="Close dialog"
          >
            <svg className="w-6 h-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Content */}
        <div className="px-6 py-4">
          <p id={`${id}-message`} className="text-bifrost-text/80">{message}</p>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-3 px-6 py-4 border-t border-bifrost-border">
          <button type="button" onClick={requestClose} disabled={busy} className="btn btn-secondary">
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={confirm}
            disabled={busy}
            className={`btn ${confirmButtonClasses[variant]}`}
          >
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
