import { useId, type KeyboardEvent, type ReactNode } from 'react'
import { useModalA11y } from '../../hooks/useModalA11y'

/** Input types for which Enter means something other than "submit". */
const NON_TEXT_INPUT_TYPES = new Set(['checkbox', 'radio', 'button', 'submit', 'reset', 'file', 'color', 'range'])

interface ModalProps {
  isOpen: boolean
  onClose: () => void
  title: string
  children: ReactNode
  onSave?: () => void
  saveLabel?: string
  /** Label shown on the save button while `isSaving` is true. */
  savingLabel?: string
  isSaving?: boolean
  size?: 'sm' | 'md' | 'lg' | 'xl'
}

const sizeClasses = {
  sm: 'max-w-md',
  md: 'max-w-lg',
  lg: 'max-w-2xl',
  xl: 'max-w-4xl',
}

export function Modal({
  isOpen,
  onClose,
  title,
  children,
  onSave,
  saveLabel = 'Save',
  savingLabel = 'Saving...',
  isSaving = false,
  size = 'lg',
}: ModalProps) {
  const modalRef = useModalA11y(isOpen, onClose)
  const titleId = useId()

  if (!isOpen) return null

  // Enter in a single-line field submits, as it would in a <form>. The body is
  // deliberately not a <form>: callers render plain <button>s inside it that
  // would all become submit buttons. A child that consumes Enter itself calls
  // preventDefault and is left alone.
  const handleContentKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!onSave || isSaving || e.key !== 'Enter' || e.defaultPrevented) return
    if (e.nativeEvent.isComposing || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey) return
    const target = e.target
    if (!(target instanceof HTMLInputElement)) return
    if (NON_TEXT_INPUT_TYPES.has(target.type)) return
    e.preventDefault()
    onSave()
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="presentation"
    >
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-bifrost-overlay backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal */}
      <div
        ref={modalRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`relative w-full ${sizeClasses[size]} bg-bifrost-card border border-bifrost-border rounded-xl shadow-2xl animate-slide-up`}
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-3 px-4 py-4 sm:px-6 border-b border-bifrost-border">
          <h2 id={titleId} className="min-w-0 break-words text-xl font-semibold text-bifrost-heading">
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="shrink-0 p-1 text-bifrost-muted hover:text-bifrost-heading transition-colors"
            aria-label="Close dialog"
          >
            <svg
              className="w-6 h-6"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              aria-hidden="true"
            >
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Content */}
        <div className="px-4 py-4 sm:px-6 max-h-[60vh] overflow-y-auto" onKeyDown={handleContentKeyDown}>
          {children}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-3 px-4 py-4 sm:px-6 border-t border-bifrost-border">
          <button type="button" onClick={onClose} className="btn btn-secondary">
            Cancel
          </button>
          {onSave && (
            <button
              type="button"
              onClick={onSave}
              disabled={isSaving}
              className="btn btn-primary"
              aria-busy={isSaving}
            >
              {isSaving ? (
                <>
                  <div
                    className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"
                    aria-hidden="true"
                  />
                  {savingLabel}
                </>
              ) : (
                saveLabel
              )}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
