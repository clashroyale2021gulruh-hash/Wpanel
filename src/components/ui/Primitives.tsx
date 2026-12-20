import type { ButtonHTMLAttributes, HTMLAttributes, ReactNode } from 'react';

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'ghost' | 'outline' | 'destructive' | 'subtle';
  size?: 'sm' | 'md' | 'icon';
  block?: boolean;
}

export function Button({
  variant = 'primary',
  size = 'md',
  block = false,
  className,
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cx(
        'liquid-btn',
        variant === 'ghost' && 'ghost',
        variant === 'outline' && 'outline',
        variant === 'destructive' && 'destructive',
        variant === 'subtle' && 'subtle',
        size === 'sm' && 'sm',
        size === 'icon' && 'icon-only',
        block && 'block',
        className
      )}
      {...props}
    />
  );
}

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: 'default' | 'accent' | 'outline' | 'muted';
}

export function Badge({ variant = 'default', className, ...props }: BadgeProps) {
  return <span className={cx('ui-badge', variant, className)} {...props} />;
}

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  size?: 'md' | 'sm';
  strong?: boolean;
}

export function Card({ size = 'md', strong = false, className, ...props }: CardProps) {
  return (
    <div
      className={cx('glass', size === 'sm' && 'small', strong && 'strong', className)}
      {...props}
    />
  );
}

export function Skeleton({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cx('ui-skeleton', className)} aria-hidden="true" {...props} />;
}

export function Separator({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div role="separator" className={cx('ui-separator', className)} {...props} />;
}

export interface ProgressProps {
  value: number;
  max?: number;
  className?: string;
  label?: string;
}

export function Progress({ value, max = 100, className, label }: ProgressProps) {
  const safeMax = max > 0 ? max : 100;
  const pct = Math.max(0, Math.min(100, (value / safeMax) * 100));
  return (
    <div
      className={cx('liquid-meter', className)}
      role="progressbar"
      aria-valuenow={Math.round(pct)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={label}
    >
      <i style={{ width: `${Math.max(value > 0 ? 2 : 0, pct)}%` }} />
    </div>
  );
}

export interface SwitchProps {
  checked: boolean;
  onCheckedChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
}

export function Switch({
  checked,
  onCheckedChange,
  disabled = false,
  ariaLabel,
  className,
}: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => onCheckedChange(!checked)}
      className={cx('liquid-switch', className)}
    />
  );
}

export interface TabsOption<T extends string> {
  id: T;
  label: string;
  count?: number;
}

export interface TabsProps<T extends string> {
  options: Array<TabsOption<T>>;
  value: T;
  onChange: (next: T) => void;
  className?: string;
  wrap?: boolean;
}

export function Tabs<T extends string>({
  options,
  value,
  onChange,
  className,
  wrap = true,
}: TabsProps<T>) {
  return (
    <div
      role="tablist"
      className={cx('ui-tabs', wrap && 'flex-wrap', className)}
    >
      {options.map((opt) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.id)}
            className={cx('ui-tab-trigger', active && 'active')}
          >
            <span>{opt.label}</span>
            {typeof opt.count === 'number' && (
              <span className="ui-tab-count tabular-nums">{opt.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div className={cx('glass p-7 text-center flex flex-col items-center gap-2.5', className)}>
      {icon && <div className="ui-empty-icon">{icon}</div>}
      <div className="liquid-section-title text-[16px]">{title}</div>
      {description && (
        <p className="liquid-muted max-w-[360px] text-[13px] leading-relaxed">{description}</p>
      )}
      {action && <div className="mt-1.5">{action}</div>}
    </div>
  );
}

export interface TooltipProps {
  content: string;
  children: ReactNode;
}

export function Tooltip({ content, children }: TooltipProps) {
  return (
    <span className="ui-tooltip-wrap" data-tooltip={content} title={content}>
      {children}
    </span>
  );
}
