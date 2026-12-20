import { Button, Sheet } from './ui';

interface ConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmModal({
  open,
  title,
  description,
  confirmLabel = 'Подтвердить',
  cancelLabel = 'Отмена',
  destructive = false,
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmModalProps) {
  return (
    <Sheet
      open={open}
      onClose={onCancel}
      busy={busy}
      center
      showClose={false}
      title={title}
      description={description}
    >
      <div className="mt-5 flex gap-2.5">
        <Button variant="ghost" block disabled={busy} onClick={onCancel}>
          {cancelLabel}
        </Button>
        <Button
          variant={destructive ? 'destructive' : 'primary'}
          block
          disabled={busy}
          onClick={onConfirm}
        >
          {busy ? 'Выполняем…' : confirmLabel}
        </Button>
      </div>
    </Sheet>
  );
}
