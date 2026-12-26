import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  Activity,
  ArrowLeft,
  Copy,
  Download,
  Eye,
  Filter,
  Pencil,
  Play,
  Plus,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import type {
  AutomationRunResult,
  ProtocolType,
  SafeSettings,
  SubProfile,
} from '../types';
import { downloadTextFile, formatRelativeTime } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { Sheet, Skeleton } from './ui';

interface AutomationViewProps {
  settings: SafeSettings | null;
  isOwner: boolean;
  onSaveSettings: (payload: Record<string, unknown>) => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack: () => void;
}

const PROTOCOLS: ProtocolType[] = [
  'vless-reality',
  'vmess',
  'trojan',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'wireguard',
];

export function AutomationView({
  settings,
  isOwner,
  onSaveSettings,
  onNotify,
  onBack,
}: AutomationViewProps) {
  const [loading, setLoading] = useState(true);
  const [profiles, setProfiles] = useState<SubProfile[]>([]);

  // Automation settings
  const [warningDays, setWarningDays] = useState('7');
  const [trafficPct, setTrafficPct] = useState('85');
  const [autoDisableDead, setAutoDisableDead] = useState(false);
  const [failureThreshold, setFailureThreshold] = useState('3');
  const [autoRecoverNodes, setAutoRecoverNodes] = useState(true);
  const [alertCooldownMin, setAlertCooldownMin] = useState('60');
  const [savingAuto, setSavingAuto] = useState(false);
  const [runningAuto, setRunningAuto] = useState(false);
  const [lastResult, setLastResult] = useState<AutomationRunResult | null>(null);

  // Sub profile constructor
  const [profOpen, setProfOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<SubProfile | null>(null);
  const [profName, setProfName] = useState('');
  const [profDesc, setProfDesc] = useState('');
  const [profProtocols, setProfProtocols] = useState<ProtocolType[]>([]);
  const [profCountries, setProfCountries] = useState('');
  const [profTags, setProfTags] = useState('');
  const [profMaxLatency, setProfMaxLatency] = useState('');
  const [profMaxNodes, setProfMaxNodes] = useState('');
  const [profSortByPing, setProfSortByPing] = useState(true);
  const [profHideDead, setProfHideDead] = useState(true);
  const [profSaving, setProfSaving] = useState(false);
  const [presetBusy, setPresetBusy] = useState<string | null>(null);
  const [deleteProfileTarget, setDeleteProfileTarget] = useState<SubProfile | null>(null);
  const [previewState, setPreviewState] = useState<{
    profileName: string;
    matchedCount: number;
    totalEnabled: number;
    servers: Array<{
      id: string;
      name: string;
      country: string;
      protocol: string;
      latencyMs: number | null;
      healthStatus: string;
    }>;
  } | null>(null);

  // TCP probe
  const [probeHost, setProbeHost] = useState('');
  const [probePort, setProbePort] = useState('443');
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<{
    host: string;
    port: number;
    reachable: boolean;
    latencyMs: number | null;
    error?: string;
  } | null>(null);

  // Portable JSON bundle
  const [exporting, setExporting] = useState(false);
  const [importText, setImportText] = useState('');
  const [importing, setImporting] = useState(false);

  useEffect(() => {
    setWarningDays(String(settings?.automation?.expiringWarningDays ?? 7));
    setTrafficPct(String(settings?.automation?.trafficAlertPercent ?? 85));
    setAutoDisableDead(Boolean(settings?.automation?.autoDisableUnreachableNodes));
    setFailureThreshold(String(settings?.automation?.nodeFailureThreshold ?? 3));
    setAutoRecoverNodes(settings?.automation?.autoRecoverNodes !== false);
    setAlertCooldownMin(String(settings?.automation?.alertCooldownMinutes ?? 60));
  }, [settings]);

  const loadProfiles = async () => {
    setLoading(true);
    try {
      const res = await api.listSubProfiles();
      setProfiles(res.profiles || []);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить профили.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadProfiles();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSaveAutomation = async (e: FormEvent) => {
    e.preventDefault();
    setSavingAuto(true);
    try {
      await onSaveSettings({
        automation: {
          expiringWarningDays: Math.max(1, Math.min(60, Number(warningDays) || 7)),
          trafficAlertPercent: Math.max(10, Math.min(100, Number(trafficPct) || 85)),
          autoDisableUnreachableNodes: autoDisableDead,
          nodeFailureThreshold: Math.max(1, Math.min(10, Number(failureThreshold) || 3)),
          autoRecoverNodes,
          alertCooldownMinutes: Math.max(5, Math.min(1440, Number(alertCooldownMin) || 60)),
          lastRunAt: settings?.automation?.lastRunAt ?? null,
        },
      });
    } finally {
      setSavingAuto(false);
    }
  };

  const handleRunAutomation = async () => {
    setRunningAuto(true);
    try {
      const res = await api.runAutomation();
      setLastResult(res);
      onNotify(
        `Готово: проверено, отключено клиентов: ${res.disabledUsers}, авто-сбросов: ${res.resetUsers}, вебхуков: ${res.webhooksQueued}.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка запуска автоматизации.', 'error');
    } finally {
      setRunningAuto(false);
    }
  };

  const toggleProtocol = (proto: ProtocolType) => {
    setProfProtocols((prev) =>
      prev.includes(proto) ? prev.filter((p) => p !== proto) : [...prev, proto]
    );
  };

  const openCreateProfile = () => {
    setEditingProfile(null);
    setProfName('');
    setProfDesc('');
    setProfProtocols([]);
    setProfCountries('');
    setProfTags('');
    setProfMaxLatency('');
    setProfMaxNodes('');
    setProfSortByPing(true);
    setProfHideDead(true);
    setProfOpen(true);
  };

  const openEditProfile = (profile: SubProfile) => {
    setEditingProfile(profile);
    setProfName(profile.name);
    setProfDesc(profile.description || '');
    setProfProtocols(profile.protocols || []);
    setProfCountries((profile.countries || []).join(', '));
    setProfTags((profile.includeTags || []).join(', '));
    setProfMaxLatency(profile.maxLatencyMs ? String(profile.maxLatencyMs) : '');
    setProfMaxNodes(profile.maxNodes ? String(profile.maxNodes) : '');
    setProfSortByPing(Boolean(profile.sortByPing));
    setProfHideDead(profile.hideUnreachable ?? true);
    setProfOpen(true);
  };

  const PROFILE_PRESETS: Array<{
    key: string;
    label: string;
    payload: Omit<SubProfile, 'id' | 'createdAt' | 'updatedAt'>;
  }> = [
    {
      key: 'gaming',
      label: 'Игровой ≤ 80 мс',
      payload: {
        name: 'Игровой (≤ 80 мс)',
        description: 'Узлы с минимальным пингом для игр и звонков',
        protocols: [],
        countries: [],
        includeTags: [],
        maxLatencyMs: 80,
        sortByPing: true,
        hideUnreachable: true,
        maxNodes: 10,
        remarkTemplate: '',
      },
    },
    {
      key: 'europe',
      label: 'Европа',
      payload: {
        name: 'Европа (DE, NL, FI, SE, PL)',
        description: 'Только европейские локации с сортировкой по скорости',
        protocols: [],
        countries: ['DE', 'NL', 'FI', 'SE', 'PL', 'FR', 'GB'],
        includeTags: [],
        maxLatencyMs: null,
        sortByPing: true,
        hideUnreachable: true,
        maxNodes: null,
        remarkTemplate: '',
      },
    },
    {
      key: 'reality-hy2',
      label: 'VLESS + Hy2',
      payload: {
        name: 'VLESS Reality + Hysteria2',
        description: 'Самые быстрые и устойчивые протоколы',
        protocols: ['vless-reality', 'hysteria2'],
        countries: [],
        includeTags: [],
        maxLatencyMs: null,
        sortByPing: true,
        hideUnreachable: true,
        maxNodes: null,
        remarkTemplate: '',
      },
    },
    {
      key: 'top5',
      label: 'Топ-5 быстрых',
      payload: {
        name: 'Топ-5 самых быстрых',
        description: 'Компактный список из 5 лучших живых серверов',
        protocols: [],
        countries: [],
        includeTags: [],
        maxLatencyMs: null,
        sortByPing: true,
        hideUnreachable: true,
        maxNodes: 5,
        remarkTemplate: '',
      },
    },
  ];

  const handleApplyPreset = async (preset: (typeof PROFILE_PRESETS)[number]) => {
    setPresetBusy(preset.key);
    try {
      await api.createSubProfile(preset.payload);
      await loadProfiles();
      onNotify(`Создан профиль «${preset.payload.name}».`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось создать профиль.', 'error');
    } finally {
      setPresetBusy(null);
    }
  };

  const handleCreateProfile = async (e: FormEvent) => {
    e.preventDefault();
    if (!profName.trim()) {
      onNotify('Введите название профиля.', 'error');
      return;
    }
    setProfSaving(true);
    try {
      const countries = profCountries
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean);
      const includeTags = profTags
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      const payload = {
        name: profName.trim(),
        description: profDesc.trim(),
        protocols: profProtocols,
        countries,
        includeTags,
        maxLatencyMs: profMaxLatency.trim() ? Number(profMaxLatency) : null,
        sortByPing: profSortByPing,
        hideUnreachable: profHideDead,
        maxNodes: profMaxNodes.trim() ? Number(profMaxNodes) : null,
        remarkTemplate: editingProfile?.remarkTemplate || '',
      };
      if (editingProfile) {
        await api.updateSubProfile(editingProfile.id, payload);
        onNotify('Профиль подписки обновлён.');
      } else {
        await api.createSubProfile(payload);
        onNotify('Профиль подписки создан.');
      }
      setProfOpen(false);
      setEditingProfile(null);
      await loadProfiles();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сохранить профиль.', 'error');
    } finally {
      setProfSaving(false);
    }
  };

  const handlePreviewProfile = async (profile: SubProfile) => {
    try {
      const res = await api.previewSubProfile(profile.id);
      setPreviewState({ profileName: profile.name, ...res });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка предпросмотра.', 'error');
    }
  };

  const handleDeleteProfile = async () => {
    if (!deleteProfileTarget) return;
    try {
      await api.deleteSubProfile(deleteProfileTarget.id);
      setDeleteProfileTarget(null);
      await loadProfiles();
      onNotify('Профиль удалён.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить профиль.', 'error');
    }
  };

  const handleProbe = async (e: FormEvent) => {
    e.preventDefault();
    if (!probeHost.trim()) return;
    setProbing(true);
    setProbeResult(null);
    try {
      const res = await api.probeHostPort(probeHost.trim(), Number(probePort) || 443);
      setProbeResult(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка TCP-проверки.', 'error');
    } finally {
      setProbing(false);
    }
  };

  const handleExportBundle = async () => {
    setExporting(true);
    try {
      const bundle = await api.exportPortableBundle();
      const stamp = new Date().toISOString().slice(0, 10);
      downloadTextFile(`vpn-panel-bundle-${stamp}.json`, JSON.stringify(bundle, null, 2), 'application/json');
      onNotify('Файл настроек (JSON) скачан.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось экспортировать настройки.', 'error');
    } finally {
      setExporting(false);
    }
  };

  const handleBundleFilePick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') setImportText(reader.result);
    };
    reader.readAsText(file);
  };

  const handleImportBundle = async () => {
    if (!importText.trim()) {
      onNotify('Вставьте JSON или выберите файл.', 'error');
      return;
    }
    setImporting(true);
    try {
      const parsed = JSON.parse(importText) as Record<string, unknown>;
      const res = await api.importPortableBundle(parsed);
      setImportText('');
      await loadProfiles();
      onNotify(
        `Импортировано: тарифов ${res.importedPlans}, объявлений ${res.importedAnnouncements}, профилей ${res.importedProfiles}.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Некорректный JSON файл переноса.', 'error');
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar flex-wrap">
        <div className="flex items-center gap-3">
          <button type="button" onClick={onBack} className="liquid-btn ghost sm" aria-label="Назад">
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <div className="liquid-muted">Система · v2.0</div>
            <h1 className="liquid-title">Автоматизация и профили</h1>
          </div>
        </div>
        {isOwner && (
          <button
            type="button"
            disabled={runningAuto}
            onClick={() => void handleRunAutomation()}
            className="liquid-btn sm"
          >
            <Play className="h-4 w-4" />
            {runningAuto ? 'Проверяем…' : 'Запустить проверку'}
          </button>
        )}
      </div>

      {/* Automation runner & thresholds */}
      {isOwner && (
        <div className="glass p-[18px] space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="liquid-section-title flex items-center gap-2">
                <Zap className="h-4 w-4 text-[var(--accent)]" />
                Автоматические правила
              </h2>
              <p className="liquid-muted text-[12px]">
                Последний запуск: {settings?.automation?.lastRunAt ? formatRelativeTime(settings.automation.lastRunAt) : 'ещё не запускалось'}
              </p>
            </div>
          </div>

          <form onSubmit={handleSaveAutomation} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="liquid-field">
              <span>Предупреждать об истечении за (дней)</span>
              <input
                type="number"
                min={1}
                max={30}
                value={warningDays}
                onChange={(e) => setWarningDays(e.target.value)}
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Порог алерта трафика (%)</span>
              <input
                type="number"
                min={10}
                max={100}
                value={trafficPct}
                onChange={(e) => setTrafficPct(e.target.value)}
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Сбоев подряд до автоотключения</span>
              <input
                type="number"
                min={1}
                max={10}
                value={failureThreshold}
                onChange={(e) => setFailureThreshold(e.target.value)}
                className="liquid-input tabular-nums"
              />
            </label>
            <label className="liquid-field">
              <span>Антиспам-пауза оповещений (мин)</span>
              <input
                type="number"
                min={5}
                max={1440}
                value={alertCooldownMin}
                onChange={(e) => setAlertCooldownMin(e.target.value)}
                className="liquid-input tabular-nums"
              />
            </label>
            <div className="glass small flex items-center justify-between gap-3 px-3.5 py-2.5 sm:col-span-2">
              <div className="min-w-0">
                <div className="text-[13px] font-semibold">Авто-отключать недоступные узлы</div>
                <div className="liquid-muted text-[11px]">
                  После заданного числа сбоев подряд узел временно выключается и обновляет подписки на Google Drive
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={autoDisableDead}
                aria-label="Авто-отключение недоступных узлов"
                onClick={() => setAutoDisableDead((v) => !v)}
                className="liquid-switch shrink-0"
              />
            </div>
            <div className="glass small flex items-center justify-between gap-3 px-3.5 py-2.5 sm:col-span-2">
              <div className="min-w-0">
                <div className="text-[13px] font-semibold">Автовозврат восстановленных узлов</div>
                <div className="liquid-muted text-[11px]">
                  Включать обратно только автоматически отключённые серверы после успешной проверки (ручные отключения не трогает)
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={autoRecoverNodes}
                aria-label="Автовозврат восстановленных узлов"
                onClick={() => setAutoRecoverNodes((v) => !v)}
                className="liquid-switch shrink-0"
              />
            </div>
            <div className="sm:col-span-2 flex justify-end">
              <button type="submit" disabled={savingAuto} className="liquid-btn ghost sm">
                {savingAuto ? 'Сохраняем…' : 'Сохранить правила'}
              </button>
            </div>
          </form>

          {lastResult && (
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 pt-1">
              <div className="glass small p-3">
                <div className="liquid-muted text-[11px]">Отключено клиентов</div>
                <div className="liquid-num text-[20px]">{lastResult.disabledUsers}</div>
              </div>
              <div className="glass small p-3">
                <div className="liquid-muted text-[11px]">Авто-сбросов трафика</div>
                <div className="liquid-num text-[20px]">{lastResult.resetUsers}</div>
              </div>
              <div className="glass small p-3">
                <div className="liquid-muted text-[11px]">Истекают скоро</div>
                <div className="liquid-num text-[20px]">{lastResult.expiringSoonCount}</div>
              </div>
              <div className="glass small p-3">
                <div className="liquid-muted text-[11px]">Вебхуков отправлено</div>
                <div className="liquid-num text-[20px]">{lastResult.webhooksQueued}</div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Subscription Profiles Constructor */}
      <div className="glass p-[18px] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="liquid-section-title flex items-center gap-2">
              <Filter className="h-4 w-4 text-[var(--accent)]" />
              Конструктор профилей подписок
            </h2>
            <p className="liquid-muted text-[12px]">
              Правила отбора узлов по протоколам, странам, пингу и лимиту количества с живым предпросмотром.
            </p>
          </div>
          {isOwner && (
            <button type="button" onClick={openCreateProfile} className="liquid-btn ghost sm">
              <Plus className="h-4 w-4" />
              Профиль
            </button>
          )}
        </div>

        {isOwner && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="liquid-dim text-[11px] mr-1">Шаблоны:</span>
            {PROFILE_PRESETS.map((preset) => (
              <button
                key={preset.key}
                type="button"
                disabled={presetBusy === preset.key}
                onClick={() => void handleApplyPreset(preset)}
                className="liquid-chip cursor-pointer text-[11px]"
              >
                + {presetBusy === preset.key ? '…' : preset.label}
              </button>
            ))}
          </div>
        )}

        {loading ? (
          <Skeleton className="h-24 w-full rounded-[16px]" />
        ) : profiles.length === 0 ? (
          <div className="liquid-muted py-4 text-center text-[13px]">
            Профилей пока нет. Создайте, например, «Игровой (пинг ≤ 80 мс)» или «Только VLESS Европа».
          </div>
        ) : (
          <div className="divide-y divide-[var(--hairline)]">
            {profiles.map((p) => (
              <div key={p.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="text-[15px] font-semibold">{p.name}</div>
                  {p.description && <div className="liquid-muted text-[12px]">{p.description}</div>}
                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {p.protocols.length > 0 && (
                      <span className="liquid-chip">{p.protocols.join(', ')}</span>
                    )}
                    {p.countries.length > 0 && (
                      <span className="liquid-chip">{p.countries.join(', ')}</span>
                    )}
                    {p.includeTags.length > 0 && (
                      <span className="liquid-chip">#{p.includeTags.join(' #')}</span>
                    )}
                    {p.maxLatencyMs && <span className="liquid-chip">≤ {p.maxLatencyMs} мс</span>}
                    {p.maxNodes && <span className="liquid-chip">до {p.maxNodes} узлов</span>}
                    {p.sortByPing && <span className="liquid-chip on">Сортировка по пингу</span>}
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(`?profile=${p.id}`).catch(() => {});
                        onNotify(`Скопирован параметр ?profile=${p.id}`);
                      }}
                      className="liquid-chip cursor-pointer font-mono text-[11px]"
                      title="Добавить к ссылке подписки клиента"
                    >
                      <Copy className="mr-1 inline h-3 w-3" />
                      ?profile={p.id.slice(0, 6)}
                    </button>
                    {(['happ', 'clash', 'singbox'] as const).map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => {
                          const qs = `?format=${fmt}&profile=${p.id}`;
                          navigator.clipboard?.writeText(qs).catch(() => {});
                          onNotify(`Скопировано: ${qs}`);
                        }}
                        className="liquid-chip cursor-pointer text-[10px] uppercase"
                        title={`Скопировать параметр для ${fmt}`}
                      >
                        {fmt}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handlePreviewProfile(p)}
                    className="liquid-btn ghost sm"
                  >
                    <Eye className="h-3.5 w-3.5" />
                    Предпросмотр
                  </button>
                  {isOwner && (
                    <>
                      <button
                        type="button"
                        onClick={() => openEditProfile(p)}
                        className="liquid-btn ghost sm"
                        aria-label="Редактировать профиль"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteProfileTarget(p)}
                        className="liquid-btn ghost sm"
                        aria-label="Удалить профиль"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* TCP Host:Port Quick Probe */}
      <div className="glass p-[18px] space-y-3">
        <h2 className="liquid-section-title flex items-center gap-2">
          <Activity className="h-4 w-4 text-[var(--accent)]" />
          Быстрая проверка порта (TCP)
        </h2>
        <form onSubmit={handleProbe} className="flex flex-col gap-2.5 sm:flex-row">
          <input
            type="text"
            value={probeHost}
            onChange={(e) => setProbeHost(e.target.value)}
            placeholder="example.com или IP-адрес сервера"
            className="liquid-input flex-1 font-mono text-[13px]"
            required
          />
          <input
            type="number"
            min={1}
            max={65535}
            value={probePort}
            onChange={(e) => setProbePort(e.target.value)}
            className="liquid-input sm:w-28 font-mono text-[13px]"
            required
          />
          <button type="submit" disabled={probing} className="liquid-btn sm shrink-0">
            {probing ? 'Проверяем…' : 'Проверить'}
          </button>
        </form>
        {probeResult && (
          <div className="glass small flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-[13px]">
            <div>
              <span className={`liquid-dot ${probeResult.reachable ? '' : 'off'} mr-2 align-middle`} />
              <span className="font-mono font-semibold">
                {probeResult.host}:{probeResult.port}
              </span>{' '}
              — {probeResult.reachable ? 'порт открыт' : 'недоступен'}
            </div>
            <span className="liquid-chip tabular-nums">
              {probeResult.latencyMs !== null
                ? `${probeResult.latencyMs} мс`
                : probeResult.error || 'таймаут'}
            </span>
          </div>
        )}
      </div>

      {/* Portable JSON Export / Import */}
      {isOwner && (
        <div className="glass p-[18px] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="liquid-section-title">Перенос настроек (JSON)</h2>
              <p className="liquid-muted text-[12px]">
                Экспорт и импорт тарифов, профилей, объявлений и брендинга без секретов и паролей.
              </p>
            </div>
            <button
              type="button"
              disabled={exporting}
              onClick={() => void handleExportBundle()}
              className="liquid-btn ghost sm"
            >
              <Download className="h-4 w-4" />
              {exporting ? 'Собираем…' : 'Скачать JSON'}
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="liquid-chip cursor-pointer">
              <Upload className="mr-1.5 inline h-3.5 w-3.5" />
              Загрузить файл .json
              <input
                type="file"
                accept="application/json,.json"
                onChange={handleBundleFilePick}
                className="hidden"
              />
            </label>
          </div>
          <textarea
            rows={4}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder="Вставьте содержимое файла vpn-panel-bundle-*.json для переноса…"
            className="liquid-input font-mono text-[12px] resize-none"
          />
          <button
            type="button"
            disabled={importing || !importText.trim()}
            onClick={() => void handleImportBundle()}
            className="liquid-btn sm"
          >
            <Upload className="h-4 w-4" />
            {importing ? 'Импортируем…' : 'Импортировать настройки'}
          </button>
        </div>
      )}

      {/* Create Profile Sheet */}
      <Sheet
        open={profOpen}
        onClose={() => !profSaving && setProfOpen(false)}
        busy={profSaving}
        title={editingProfile ? `Редактировать: ${editingProfile.name}` : 'Новый профиль подписки'}
        description="Отберите нужные серверы по протоколу, стране, тегам и максимальному пингу."
      >
        <form onSubmit={handleCreateProfile} className="space-y-3.5">
          <label className="liquid-field">
            <span>Название</span>
            <input
              type="text"
              value={profName}
              onChange={(e) => setProfName(e.target.value)}
              placeholder="Игровой · Низкий пинг"
              className="liquid-input"
              required
            />
          </label>
          <label className="liquid-field">
            <span>Описание (опционально)</span>
            <input
              type="text"
              value={profDesc}
              onChange={(e) => setProfDesc(e.target.value)}
              placeholder="Только быстрые европейские узлы VLESS/Hy2"
              className="liquid-input"
            />
          </label>
          <div>
            <div className="liquid-label mb-1.5">Протоколы (пусто = все)</div>
            <div className="flex flex-wrap gap-1.5">
              {PROTOCOLS.map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => toggleProtocol(proto)}
                  className={`liquid-chip cursor-pointer ${profProtocols.includes(proto) ? 'on' : ''}`}
                >
                  {proto}
                </button>
              ))}
            </div>
          </div>
          <label className="liquid-field">
            <span>Страны или фрагменты через запятую</span>
            <input
              type="text"
              value={profCountries}
              onChange={(e) => setProfCountries(e.target.value)}
              placeholder="DE, NL, FI"
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Теги серверов через запятую (опционально)</span>
            <input
              type="text"
              value={profTags}
              onChange={(e) => setProfTags(e.target.value)}
              placeholder="gaming, vip, streaming"
              className="liquid-input"
            />
          </label>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="liquid-field">
              <span>Макс. пинг (мс)</span>
              <input
                type="number"
                min={1}
                value={profMaxLatency}
                onChange={(e) => setProfMaxLatency(e.target.value)}
                placeholder="150"
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Макс. узлов</span>
              <input
                type="number"
                min={1}
                value={profMaxNodes}
                onChange={(e) => setProfMaxNodes(e.target.value)}
                placeholder="15"
                className="liquid-input"
              />
            </label>
          </div>
          <div className="glass small space-y-2.5 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px]">Сортировать по пингу (сначала быстрые)</span>
              <button
                type="button"
                role="switch"
                aria-checked={profSortByPing}
                aria-label="Сортировать по пингу"
                onClick={() => setProfSortByPing((v) => !v)}
                className="liquid-switch"
              />
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px]">Скрывать недоступные узлы</span>
              <button
                type="button"
                role="switch"
                aria-checked={profHideDead}
                aria-label="Скрывать недоступные узлы"
                onClick={() => setProfHideDead((v) => !v)}
                className="liquid-switch"
              />
            </div>
          </div>
          <div className="flex gap-2.5 pt-1">
            <button type="button" disabled={profSaving} onClick={() => setProfOpen(false)} className="liquid-btn ghost block">
              Отмена
            </button>
            <button type="submit" disabled={profSaving} className="liquid-btn block">
              {profSaving ? 'Создаём…' : 'Сохранить'}
            </button>
          </div>
        </form>
      </Sheet>

      {/* Preview Profile Sheet */}
      <Sheet
        open={Boolean(previewState)}
        onClose={() => setPreviewState(null)}
        title={`Предпросмотр: ${previewState?.profileName || ''}`}
        description={
          previewState
            ? `Подобрано узлов: ${previewState.matchedCount} из ${previewState.totalEnabled} включённых.`
            : undefined
        }
      >
        {previewState && (
          <div className="space-y-2">
            {previewState.servers.length === 0 ? (
              <div className="liquid-muted py-6 text-center text-[13px]">
                Ни один сервер не подходит под фильтры этого профиля.
              </div>
            ) : (
              <div className="glass small divide-y divide-[var(--hairline)] max-h-80 overflow-auto">
                {previewState.servers.map((s) => (
                  <div key={s.id} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-[13px]">
                    <div className="min-w-0">
                      <div className="truncate font-semibold">{s.name}</div>
                      <div className="liquid-dim text-[11px]">
                        {s.country} · {s.protocol}
                      </div>
                    </div>
                    <span className="liquid-chip tabular-nums">
                      {s.latencyMs !== null ? `${s.latencyMs} мс` : s.healthStatus}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </Sheet>

      <ConfirmModal
        open={Boolean(deleteProfileTarget)}
        title={`Удалить профиль «${deleteProfileTarget?.name || ''}»?`}
        description="Сохранённое правило фильтрации будет удалено. Сами серверы останутся без изменений."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        destructive
        onConfirm={() => void handleDeleteProfile()}
        onCancel={() => setDeleteProfileTarget(null)}
      />
    </div>
  );
}
