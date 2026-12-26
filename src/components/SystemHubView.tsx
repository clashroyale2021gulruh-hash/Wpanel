import { useState, type FormEvent } from 'react';
import {
  Archive,
  BarChart3,
  Bell,
  ChevronRight,
  Cloud,
  ExternalLink,
  FileCode2,
  Gift,
  History,
  KeyRound,
  Link2,
  Lock,
  LogOut,
  Palette,
  ScrollText,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import type { AdminRole, NavSection, SessionInfo } from '../types';
import { ChangelogV15Sheet } from './ChangelogV15Sheet';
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
  driveLinksCount?: number;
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
  driveLinksCount = 0,
}: SystemHubViewProps) {
  const isOwner = role === 'owner';
  const canChangeOwnPassword = !(isOwner && envManaged);

  const [pwOpen, setPwOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwError, setPwError] = useState<string | null>(null);
  const [savingPw, setSavingPw] = useState(false);

  const [sessionsOpen, setSessionsOpen] = useState(false);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [sessionsBusyId, setSessionsBusyId] = useState<string | null>(null);
  const [changelogOpen, setChangelogOpen] = useState(false);

  const openSessionsSheet = async () => {
    setSessionsOpen(true);
    setSessionsLoading(true);
    try {
      const data = await api.listSessions();
      setSessions(data.sessions);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить сессии.', 'error');
    } finally {
      setSessionsLoading(false);
    }
  };

  const handleRevokeSession = async (id: string) => {
    setSessionsBusyId(id);
    try {
      const data = await api.revokeSessionById(id);
      setSessions(data.sessions);
      onNotify('Сессия завершена.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось завершить сессию.', 'error');
    } finally {
      setSessionsBusyId(null);
    }
  };

  const handleRevokeOthers = async () => {
    setSessionsBusyId('others');
    try {
      const data = await api.revokeOtherSessions();
      setSessions(data.sessions);
      onNotify('Все остальные сессии завершены.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сбросить сессии.', 'error');
    } finally {
      setSessionsBusyId(null);
    }
  };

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
          <div className="flex items-center gap-2">
            <h1 className="liquid-title">Система</h1>
            <button
              type="button"
              onClick={() => setChangelogOpen(true)}
              className="liquid-chip on"
              title="Что нового в v2.0"
            >
              <Sparkles className="mr-1 inline h-3 w-3" />
              v2.0
            </button>
          </div>
        </div>
      </div>

      <div className="glass liquid-list">
        <div className="liquid-item tappable" onClick={() => onNavigate('plans')}>
          <div className="liquid-avatar sm">
            <Gift className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Тарифы и промокоды</div>
            <div className="liquid-muted truncate text-[13px]">
              Шаблоны планов, генератор кодов и портал /redeem
            </div>
          </div>
          <span className="liquid-dim text-[12px]">Открыть</span>
        </div>

        <div className="liquid-item tappable" onClick={() => onNavigate('analytics')}>
          <div className="liquid-avatar sm">
            <BarChart3 className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Аналитика и графики</div>
            <div className="liquid-muted truncate text-[13px]">
              Статусы, протоколы, страны, пинг, Drive и экспорт CSV
            </div>
          </div>
          <span className="liquid-dim text-[12px]">Открыть</span>
        </div>

        <div className="liquid-item tappable" onClick={() => onNavigate('notifications')}>
          <div className="liquid-avatar sm">
            <Bell className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Уведомления и объявления</div>
            <div className="liquid-muted truncate text-[13px]">
              Вебхуки Telegram/Discord/HMAC и баннеры для клиентов
            </div>
          </div>
          <span className="liquid-chip on">Max</span>
        </div>

        <div className="liquid-item tappable" onClick={() => onNavigate('automation')}>
          <div className="liquid-avatar sm">
            <Zap className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Автоматизация и профили</div>
            <div className="liquid-muted truncate text-[13px]">
              Авто-правила, конструктор профилей, TCP-проба и JSON-перенос
            </div>
          </div>
          <span className="liquid-chip on">Max</span>
        </div>

        {isOwner && (
          <div className="liquid-item tappable" onClick={() => onNavigate('branding')}>
            <div className="liquid-avatar sm">
              <Palette className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Брендинг и статус-страница</div>
              <div className="liquid-muted truncate text-[13px]">
                Цветовые темы, режим техработ, шаблоны сообщений и /status
              </div>
            </div>
            <span className="liquid-chip on">Max</span>
          </div>
        )}

        <a
          href="/status"
          target="_blank"
          rel="noopener noreferrer"
          className="liquid-item tappable"
        >
          <div className="liquid-avatar sm">
            <ExternalLink className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Публичная статус-страница</div>
            <div className="liquid-muted truncate text-[13px]">
              Открыть /status в новой вкладке (без IP и секретов)
            </div>
          </div>
          <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
        </a>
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

        <div className="liquid-item tappable" onClick={() => onNavigate('drive')}>
          <div className="liquid-avatar sm">
            <Cloud className="h-4 w-4 text-[var(--accent)]" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Google Drive подписки</div>
            <div className="liquid-muted truncate text-[13px]">
              Выгрузка клиентов, серверов и панели на Диск с прямыми ссылками
            </div>
          </div>
          <span className={`liquid-chip ${driveLinksCount > 0 ? 'on' : ''}`}>
            {driveLinksCount > 0 ? `${driveLinksCount} на Диске` : 'Подключить'}
          </span>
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

        <div className="liquid-item tappable" onClick={() => void openSessionsSheet()}>
          <div className="liquid-avatar sm">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold">Активные сессии</div>
            <div className="liquid-muted truncate text-[13px]">
              Просмотр устройств входа и сброс остальных сессий
            </div>
          </div>
          <ChevronRight className="h-4 w-4 text-[var(--ink-3)]" />
        </div>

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

      <Sheet
        open={sessionsOpen}
        onClose={() => setSessionsOpen(false)}
        title="Активные сессии"
        description={`Устройства с действующим входом для аккаунта ${adminUsername}.`}
      >
        <div className="space-y-3">
          {sessionsLoading ? (
            <div className="liquid-muted py-6 text-center text-[13px]">Загрузка сессий…</div>
          ) : sessions.length === 0 ? (
            <div className="liquid-muted py-6 text-center text-[13px]">Активных сессий не найдено.</div>
          ) : (
            <div className="glass small divide-y divide-[var(--hairline)] overflow-hidden">
              {sessions.map((s) => (
                <div key={s.id} className="flex items-center justify-between gap-3 px-3.5 py-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-[14px] font-semibold">
                      <span className="truncate font-mono">{s.ip}</span>
                      {s.current && <span className="liquid-chip on">текущая</span>}
                    </div>
                    <div className="liquid-muted text-[12px]">
                      Вход: {new Date(s.createdAt).toLocaleString('ru-RU')} · до{' '}
                      {new Date(s.expiresAt).toLocaleDateString('ru-RU')}
                    </div>
                  </div>
                  {!s.current && (
                    <button
                      type="button"
                      disabled={sessionsBusyId === s.id}
                      onClick={() => void handleRevokeSession(s.id)}
                      className="liquid-btn ghost sm shrink-0"
                      aria-label="Завершить сессию"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          {sessions.length > 1 && (
            <button
              type="button"
              disabled={sessionsBusyId === 'others'}
              onClick={() => void handleRevokeOthers()}
              className="liquid-btn ghost block"
            >
              {sessionsBusyId === 'others' ? 'Завершаем…' : 'Выйти на остальных устройствах'}
            </button>
          )}
        </div>
      </Sheet>

      <ChangelogV15Sheet
        open={changelogOpen}
        onClose={() => setChangelogOpen(false)}
        onOpenPlans={() => onNavigate('plans')}
        onOpenAnalytics={() => onNavigate('analytics')}
        onOpenNotifications={() => onNavigate('notifications')}
        onOpenAutomation={() => onNavigate('automation')}
        onOpenBranding={isOwner ? () => onNavigate('branding') : undefined}
      />
    </div>
  );
}
