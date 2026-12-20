import { useState, type FormEvent } from 'react';
import {
  Archive,
  ChevronRight,
  FileCode2,
  History,
  KeyRound,
  Link2,
  Lock,
  LogOut,
  ScrollText,
  Terminal,
} from 'lucide-react';
import { api } from '../api';
import type { AdminRole, NavSection } from '../types';
import { Sheet } from './ui';

interface SystemHubViewProps {
  role: AdminRole;
  adminUsername: string;
  envManaged?: boolean;
  pendingChanges: boolean;
  backupCount?: number;
  backupRetention?: number;
  darkMode: boolean;
  onToggleTheme: () => void;
  onNavigate: (section: NavSection) => void;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onLogout: () => void;
}

export function SystemHubView({
  role,
  adminUsername,
  envManaged = false,
  pendingChanges,
  backupCount,
  backupRetention = 14,
  darkMode,
  onToggleTheme,
  onNavigate,
  onNotify,
  onLogout,
}: SystemHubViewProps) {
  const isOwner = role === 'owner';
  const canChangeOwnPassword = !(isOwner && envManaged);

  const [pwOpen, setPwOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwError, setPwError] = useState<string | null>(null);
  const [savingPw, setSavingPw] = useState(false);

  const openPasswordSheet = () => {
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setPwError(null);
    setPwOpen(true);
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPwError(null);
    if (!currentPassword) {
      setPwError('Введите текущий пароль.');
      return;
    }
    if (newPassword.length < 8) {
      setPwError('Новый пароль должен быть не короче 8 символов.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('Новые пароли не совпадают.');
      return;
    }
    setSavingPw(true);
    try {
      await api.changePassword(newPassword, currentPassword);
      setPwOpen(false);
      onNotify('Пароль обновлён. Остальные сессии сброшены.');
    } catch (err) {
      setPwError(err instanceof Error ? err.message : 'Не удалось сменить пароль.');
    } finally {
      setSavingPw(false);
    }
  };

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar">
        <div>
          <div className="liquid-muted">{adminUsername} · {isOwner ? 'владелец' : 'админ'}</div>
          <h1 className="liquid-title">Система</h1>
        </div>
      </div>

      <div className="glass liquid-list">
        {isOwner && (
          <div className="liquid-item tappable" onClick={() => onNavigate('backups')}>
            <div className="liquid-avatar sm">
              <Archive className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Резервные копии</div>
              <div className="liquid-muted truncate text-[13px]">
                {backupCount !== undefined
                  ? `Хранится ${backupCount} из ${backupRetention} · AES-256-GCM`
                  : 'Ежедневное шифрование и восстановление'}
              </div>
            </div>
            <span className="liquid-chip">Открыть</span>
          </div>
        )}

        <div className="liquid-item tappable" onClick={() => onNavigate('subscriptions')}>
          <div className="liquid-avatar sm">
            <Link2 className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Подписки</div>
            <div className="liquid-muted truncate text-[13px]">
              Поиск клиентов, QR-коды, смена и отзыв токенов
            </div>
          </div>
          <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
        </div>

        <div className="liquid-item tappable" onClick={() => onNavigate('config')}>
          <div className="liquid-avatar sm">
            <FileCode2 className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Конфиг Xray</div>
            <div className="liquid-muted truncate text-[13px]">
              {pendingChanges ? 'Есть неприменённые изменения' : 'Синхронизирован с базой данных'}
            </div>
          </div>
          <span className={`liquid-chip ${pendingChanges ? 'on' : ''}`}>
            {pendingChanges ? 'Применить' : 'Просмотр'}
          </span>
        </div>

        {isOwner && (
          <div className="liquid-item tappable" onClick={() => onNavigate('settings')}>
            <div className="liquid-avatar sm">
              <KeyRound className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Настройки и ключи Reality</div>
              <div className="liquid-muted truncate text-[13px]">
                X25519 keypair, SNI, порт, Happ и портал подписки
              </div>
            </div>
            <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
          </div>
        )}

        <div className="liquid-item tappable" onClick={() => onNavigate('logs')}>
          <div className="liquid-avatar sm">
            <ScrollText className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Логи Xray</div>
            <div className="liquid-muted truncate text-[13px]">Фильтры уровней, поиск и экспорт</div>
          </div>
          <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
        </div>

        <div className="liquid-item tappable" onClick={() => onNavigate('audit')}>
          <div className="liquid-avatar sm">
            <History className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Журнал действий</div>
            <div className="liquid-muted truncate text-[13px]">Кто что создал, изменил или удалил</div>
          </div>
          <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
        </div>

        {isOwner && (
          <div className="liquid-item tappable" onClick={() => onNavigate('vps')}>
            <div className="liquid-avatar sm">
              <Terminal className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Подключение VPS</div>
              <div className="liquid-muted truncate text-[13px]">
                Генератор .env, команды Ubuntu 24.04 и архив Python/Docker
              </div>
            </div>
            <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
          </div>
        )}

        {canChangeOwnPassword && (
          <div className="liquid-item tappable" onClick={openPasswordSheet}>
            <div className="liquid-avatar sm">
              <Lock className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Сменить пароль</div>
              <div className="liquid-muted truncate text-[13px]">
                Обновить пароль для аккаунта {adminUsername}
              </div>
            </div>
            <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
          </div>
        )}

        <div className="liquid-item">
          <div className="min-w-0 flex-1 pl-1">
            <div className="text-[15px] font-semibold">Светлая тема</div>
            <div className="liquid-muted truncate text-[13px]">Графит + мята в светлом исполнении</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={!darkMode}
            aria-label="Переключить тему"
            className="liquid-switch"
            onClick={onToggleTheme}
          />
        </div>
      </div>

      <button type="button" onClick={onLogout} className="liquid-btn ghost block">
        <LogOut className="h-4 w-4" />
        Выйти
      </button>

      <Sheet
        open={pwOpen}
        onClose={() => !savingPw && setPwOpen(false)}
        busy={savingPw}
        center
        title="Смена пароля"
        description={`Аккаунт: ${adminUsername}. После смены остальные сессии будут завершены.`}
      >
        <form onSubmit={handleChangePassword} className="space-y-3.5">
          <label className="liquid-field">
            <span>Текущий пароль</span>
            <input
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              autoFocus
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Новый пароль (мин. 8 символов)</span>
            <input
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Повторите новый пароль</span>
            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
              className="liquid-input"
            />
          </label>

          {pwError && (
            <div className="glass small px-3.5 py-2.5 text-[12px]">
              <span className="liquid-dot off mr-2 align-middle" />
              {pwError}
            </div>
          )}

          <div className="flex gap-2.5 pt-1">
            <button
              type="button"
              disabled={savingPw}
              onClick={() => setPwOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button type="submit" disabled={savingPw} className="liquid-btn block">
              {savingPw ? 'Сохраняем…' : 'Сохранить'}
            </button>
          </div>
        </form>
      </Sheet>
    </div>
  );
}
