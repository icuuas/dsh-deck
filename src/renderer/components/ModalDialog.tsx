import { useEffect, type ReactNode } from 'react';

export interface ModalDialogProps {
  open: boolean;
  title: string;
  width?: 'sm' | 'md' | 'lg';
  onClose: () => void;
  footer?: ReactNode;
  closeOnBackdrop?: boolean;
  busy?: boolean;
  children: ReactNode;
}

export function ModalDialog({
  open,
  title,
  width = 'md',
  onClose,
  footer,
  closeOnBackdrop = true,
  busy = false,
  children,
}: ModalDialogProps) {
  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape' && !busy) {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, busy, onClose]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (closeOnBackdrop && !busy && e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className={`modal-panel ${width}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-header">
          <h3 className="modal-title">{title}</h3>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onClose}
            disabled={busy}
            aria-label="关闭窗口"
          >
            关闭
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer !== undefined && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}
