import { useEffect, useState, type FormEvent } from 'react';
import { Eye, EyeOff, LogOut, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../api';

interface AuthScreenProps {
  needsSetup: boolean;
  mustChangePassword?: boolean;
  adminUsername: string;
  persistence?: 'local' | 'blobs' | 'ephemeral';
  persistenceError?: string;
  connectionError?: string | null;
  onRetryStatus?: () => Promise<void> | void;
  onAuthRefresh?: () => Promise<void> | void;
  onAuthenticated: () => Promise<void> | void;
  onLogout?: () => Promise<void> | void;
}

export function AuthScreen({
  needsSetup,
  mustChangePassword = false,
  adminUsername,
  persistence,
  persistenceError,
  connectionError,
  onRetryStatus,
  onAuthRefresh,
  onAuthenticated,
  onLogout,
}: AuthScreenProps) {
  const [username, setUsername] = useState(adminUsername || 'admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Clear password inputs whenever switching between login, setup, and forced password change
  useEffect(() => {
    setPassword('');
    setConfirmPassword('');
    setShowPassword(false);
    setError(null);
    if (needsSetup || mustChangePassword) {
      setUsername(adminUsername || 'admin');
    }
  }, [needsSetup, mustChangePassword, adminUsername]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedUser = username.trim();
    if (needsSetup) {
      if (!/^[a-zA-Z0-9._-]{2,32}$/.test(trimmedUser)) {
        setError('Логин: латиница, цифры, точка, «_» или «-» (2–32 символа).');
        return;
      }
    } else if (!mustChangePassword && !trimmedUser) {
      setError('Введите логин.');
      return;
    }

    if (needsSetup || mustChangePassword) {
      if (password.length < 8) {
        setError('Используйте минимум 8 символов для пароля.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Пароли не совпадают.');
        return;
      }
    } else if (!password) {
      setError('Введите пароль.');
      return;
    }

    setSubmitting(true);
    try {
      if (mustChangePassword) {
        await api.changePassword(password);
        await onAuthenticated();
      } else if (needsSetup) {
        await api.setupAdmin(trimmedUser || 'admin', password);
        await onAuthenticated();
      } else {
        await api.login(trimmedUser, password);
        await onAuthenticated();
      }
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'NEEDS_SETUP' || (err.status === 409 && !needsSetup))) {
        await onAuthRefresh?.();
        setError('Аккаунт владельца ещё не создан. Форма переключена на первый запуск.');
        return;
      }
      setError(err instanceof Error ? err.message : 'Ошибка входа.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="flex min-h-dvh items-center justify-center p-6">
      <div className="glass w-full max-w-[400px] px-6 py-8">
        <div
          className="mx-auto mb-4 grid h-16 w-16 place-items-center rounded-[22px] text-[26px] font-extrabold"
          style={{
            background: 'var(--accent)',
            color: 'var(--accent-ink)',
            boxShadow:
              'inset 0 1px 0 rgba(255,255,255,0.5), 0 12px 30px color-mix(in srgb, var(--accent) 35%, transparent)',
          }}
        >
          V
        </div>

        <h1 className="liquid-title text-center">
          {mustChangePassword ? 'Смена пароля' : needsSetup ? 'Первый запуск' : 'Вход'}
        </h1>
        <p className="liquid-muted mt-1.5 mb-6 text-center leading-relaxed">
          {mustChangePassword
            ? `Вы вошли как ${adminUsername}. Задайте новый личный пароль перед работой с панелью.`
            : needsSetup
              ? 'Создайте аккаунт владельца, чтобы защитить доступ к VPN-панели.'
              : 'Введите логин и пароль владельца или администратора.'}
        </p>

        {connectionError && (
          <div className="glass small mb-4 space-y-2 px-3.5 py-2.5 text-xs leading-relaxed text-[var(--ink)]">
            <div className="flex items-start gap-2">
              <span className="liquid-dot off mt-1 shrink-0" />
              <span>{connectionError}</span>
            </div>
            {onRetryStatus && (
              <button
                type="button"
                onClick={() => void onRetryStatus()}
                className="liquid-btn ghost sm block"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Повторить проверку
              </button>
            )}
          </div>
        )}

        {needsSetup && persistence === 'ephemeral' && (
          <div className="glass small mb-4 space-y-1.5 px-3.5 py-2.5 text-xs leading-relaxed text-[var(--ink-2)]">
            <p>
              Временное хранилище без Netlify Blobs: для постоянного входа выполните{' '}
              <span className="text-[var(--ink)]">Clear cache and deploy site</span> (включает
              Functions v2 + Blobs) или задайте{' '}
              <code className="font-mono text-[var(--ink)]">ADMIN_USERNAME</code> и{' '}
              <code className="font-mono text-[var(--ink)]">ADMIN_PASSWORD</code> в настройках
              хостинга.
            </p>
            {persistenceError && (
              <p className="font-mono text-[11px] text-[var(--ink-3)]">{persistenceError}</p>
            )}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3.5">
          {!mustChangePassword && (
            <label className="liquid-field">
              <span>Логин</span>
              <input
                type="text"
                autoComplete="username"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                placeholder="admin"
                className="liquid-input"
              />
            </label>
          )}

          <label className="liquid-field">
            <span>{mustChangePassword || needsSetup ? 'Новый пароль (мин. 8 символов)' : 'Пароль'}</span>
            <div className="relative">
              <input
                type={showPassword ? 'text' : 'password'}
                autoComplete={mustChangePassword || needsSetup ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                autoFocus
                placeholder="••••••••"
                className="liquid-input pr-11"
              />
              <button
                type="button"
                aria-label={showPassword ? 'Скрыть пароль' : 'Показать пароль'}
                onClick={() => setShowPassword((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-lg p-1.5 text-[var(--ink-3)] transition-colors hover:text-[var(--ink)]"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </label>

          {(needsSetup || mustChangePassword) && (
            <label className="liquid-field">
              <span>Повторите пароль</span>
              <input
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                placeholder="••••••••"
                className="liquid-input"
              />
            </label>
          )}

          {error && (
            <div className="glass small px-3.5 py-2.5 text-xs text-[var(--ink)]">
              <div className="flex items-center gap-2">
                <span className="liquid-dot off shrink-0" />
                <span>{error}</span>
              </div>
            </div>
          )}

          <button type="submit" disabled={submitting} className="liquid-btn block mt-2">
            {submitting
              ? 'Проверяем…'
              : mustChangePassword
                ? 'Сохранить и продолжить'
                : needsSetup
                  ? 'Создать владельца'
                  : 'Войти'}
          </button>

          {mustChangePassword && onLogout && (
            <button
              type="button"
              disabled={submitting}
              onClick={() => void onLogout()}
              className="liquid-btn ghost block"
            >
              <LogOut className="h-4 w-4" />
              Выйти из аккаунта
            </button>
          )}
        </form>

        <p className="liquid-dim mt-4 text-center leading-relaxed">
          После нескольких неудачных попыток вход временно ограничивается. Сессии истекают автоматически.
        </p>
      </div>
    </section>
  );
}
