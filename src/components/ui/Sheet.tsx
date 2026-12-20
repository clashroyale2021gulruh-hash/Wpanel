import { useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

interface SheetProps {
  open: boolean;
  onClose?: () => void;
  title?: ReactNode;
  description?: ReactNode;
  wide?: boolean;
  center?: boolean;
  busy?: boolean;
  showClose?: boolean;
  ariaLabel?: string;
  children: ReactNode;
}

/**
 * Portal-rendered modal/bottom sheet aligned with shadcn Sheet/Dialog semantics
 * and styled with Liquid UI frosted opaque tokens.
 * Rendering into document.body avoids CSS containing-block clipping from screen animations.
 */
// Module-level stack ensures stacked sheets (e.g. ConfirmModal over a Sheet)
// only close the topmost sheet on Escape and keep body scroll locked.
const openSheetStack: symbol[] = [];
let savedBodyOverflow = '';

export function Sheet({
  open,
  onClose,
  title,
  description,
  wide = false,
  center = false,
  busy = false,
  showClose = true,
  ariaLabel,
  children,
}: SheetProps) {
  useEffect(() => {
    if (!open) return;
    const token = Symbol('sheet');
    if (openSheetStack.length === 0) {
      savedBodyOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
    }
    openSheetStack.push(token);

    const onKey = (e: KeyboardEvent) => {
      if (
        e.key === 'Escape' &&
        !busy &&
        onClose &&
        openSheetStack[openSheetStack.length - 1] === token
      ) {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      const idx = openSheetStack.indexOf(token);
      if (idx !== -1) openSheetStack.splice(idx, 1);
      if (openSheetStack.length === 0) {
        document.body.style.overflow = savedBodyOverflow;
      }
      window.removeEventListener('keydown', onKey);
    };
  }, [open, busy, onClose]);

  if (!open || typeof document === 'undefined') return null;

  return createPortal(
    <div
      className={`liquid-sheet-wrap ${center ? 'center' : ''}`}
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy && onClose) onClose();
      }}
    >
      <div className={`liquid-sheet ${wide ? 'wide' : ''} ${center ? 'dialog' : ''}`}>
        {!center && <div className="liquid-grabber" />}
        {(title || (showClose && onClose)) && (
          <div className="mb-4 flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              {title && <h3 className="liquid-section-title leading-snug">{title}</h3>}
              {description && (
                <p className="liquid-muted mt-1 text-[13px] leading-relaxed">{description}</p>
              )}
            </div>
            {showClose && onClose && (
              <button
                type="button"
                disabled={busy}
                onClick={onClose}
                className="liquid-icon-btn"
                aria-label="Закрыть"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
        )}
        {children}
      </div>
    </div>,
    document.body
  );
}
