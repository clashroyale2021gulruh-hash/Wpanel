import { useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import type {
  RoutingMatchType,
  RoutingOutboundTag,
  RoutingRule,
  RoutingSettings,
  SafeSettings,
  WarpSettings,
} from '../types';
import { Badge, Button, Switch } from './ui';

interface RoutingWarpPanelProps {
  settings: SafeSettings | null;
  canEdit: boolean;
  onSave: (payload: Record<string, unknown>) => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const DEFAULT_ROUTING: RoutingSettings = {
  blockBitTorrent: true,
  blockPrivateIp: true,
  blockAds: false,
  blockQuic: false,
  directRu: false,
  customRules: [],
};

const DEFAULT_WARP: WarpSettings = {
  enabled: false,
  endpoint: 'engage.cloudflareclient.com:2408',
  privateKey: '',
  publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
  addresses: ['172.16.0.2/32'],
  mtu: 1280,
};

const QUICK_RULE_PRESETS: Array<{
  label: string;
  rule: Omit<RoutingRule, 'id'>;
}> = [
  {
    label: '+ OpenAI → WARP',
    rule: {
      enabled: true,
      name: 'OpenAI через WARP',
      matchType: 'domain',
      values: ['geosite:openai', 'domain:chatgpt.com'],
      outboundTag: 'warp',
    },
  },
  {
    label: '+ Google → WARP',
    rule: {
      enabled: true,
      name: 'Google / Gemini через WARP',
      matchType: 'domain',
      values: ['geosite:google'],
      outboundTag: 'warp',
    },
  },
  {
    label: '+ Netflix → WARP',
    rule: {
      enabled: true,
      name: 'Netflix через WARP',
      matchType: 'domain',
      values: ['geosite:netflix'],
      outboundTag: 'warp',
    },
  },
  {
    label: '+ Блок телеметрии Windows',
    rule: {
      enabled: true,
      name: 'Блок телеметрии Windows',
      matchType: 'domain',
      values: ['geosite:win-spy'],
      outboundTag: 'block',
    },
  },
];

export function RoutingWarpPanel({
  settings,
  canEdit,
  onSave,
  onNotify,
}: RoutingWarpPanelProps) {
  const [routing, setRouting] = useState<RoutingSettings>(DEFAULT_ROUTING);
  const [warp, setWarp] = useState<WarpSettings>(DEFAULT_WARP);
  const [warpAddrText, setWarpAddrText] = useState('172.16.0.2/32');
  const [saving, setSaving] = useState(false);

  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState<RoutingMatchType>('domain');
  const [newValues, setNewValues] = useState('');
  const [newTarget, setNewTarget] = useState<RoutingOutboundTag>('block');

  useEffect(() => {
    if (!settings) return;
    setRouting({
      ...DEFAULT_ROUTING,
      ...(settings.routing || {}),
      customRules: Array.isArray(settings.routing?.customRules)
        ? settings.routing.customRules
        : [],
    });
    const w: WarpSettings = {
      ...DEFAULT_WARP,
      ...(settings.warp || {}),
      privateKey: '',
    };
    setWarp(w);
    setWarpAddrText((w.addresses || ['172.16.0.2/32']).join(', '));
  }, [settings]);

  const addCustomRule = () => {
    const vals = newValues
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean);
    if (!newName.trim() || vals.length === 0) {
      onNotify('Укажите название правила и хотя бы одно значение.', 'error');
      return;
    }
    const rule: RoutingRule = {
      id: `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      enabled: true,
      name: newName.trim(),
      matchType: newType,
      values: vals,
      outboundTag: newTarget,
    };
    setRouting((prev) => ({ ...prev, customRules: [...prev.customRules, rule] }));
    setNewName('');
    setNewValues('');
  };

  const addPresetRule = (preset: Omit<RoutingRule, 'id'>) => {
    setRouting((prev) => ({
      ...prev,
      customRules: [
        ...prev.customRules,
        { ...preset, id: `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}` },
      ],
    }));
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const addresses = warpAddrText
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
      const warpPayload: Record<string, unknown> = {
        enabled: warp.enabled,
        endpoint: warp.endpoint.trim() || 'engage.cloudflareclient.com:2408',
        publicKey: warp.publicKey.trim(),
        addresses: addresses.length > 0 ? addresses : ['172.16.0.2/32'],
        mtu: Math.max(1000, Math.min(1500, Number(warp.mtu) || 1280)),
      };
      if (warp.privateKey.trim()) {
        warpPayload.privateKey = warp.privateKey.trim();
      }
      await onSave({ routing, warp: warpPayload });
      setWarp((prev) => ({ ...prev, privateKey: '' }));
      onNotify('Маршрутизация и WARP сохранены — проверьте diff конфига.');
    } finally {
      setSaving(false);
    }
  };

  if (!settings) return null;

  return (
    <div className="space-y-3.5">
      <div className="glass p-[18px] space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="liquid-section-title">Встроенные правила Xray (3x-ui / s-ui)</div>
            <p className="liquid-muted mt-0.5 text-[13px]">
              Компилируются напрямую в блок <code className="font-mono">routing.rules</code> при генерации конфига.
            </p>
          </div>
          <Badge variant="accent">
            {routing.customRules.filter((r) => r.enabled).length} кастом.
          </Badge>
        </div>

        <div className="glass small divide-y divide-[var(--edge-soft)] px-3.5">
          {[
            {
              key: 'blockBitTorrent' as const,
              title: 'Блокировать BitTorrent / P2P',
              desc: 'protocol: ["bittorrent"] → block (защита VPS от абузов)',
            },
            {
              key: 'blockPrivateIp' as const,
              title: 'Блокировать приватные IP',
              desc: 'ip: ["geoip:private"] → block (защита локальной сети)',
            },
            {
              key: 'blockAds' as const,
              title: 'Блокировка рекламы (AdBlock)',
              desc: 'domain: ["geosite:category-ads-all"] → block',
            },
            {
              key: 'blockQuic' as const,
              title: 'Блокировать QUIC (UDP:443)',
              desc: 'Вынуждает клиентов работать по стабильному TCP/TLS',
            },
            {
              key: 'directRu' as const,
              title: 'RU сайты напрямую (Direct RU)',
              desc: 'geosite:category-ru и geoip:ru → direct',
            },
          ].map((item) => (
            <div key={item.key} className="flex items-center justify-between gap-3 py-3">
              <div className="min-w-0">
                <div className="text-[14px] font-medium">{item.title}</div>
                <div className="liquid-dim font-mono text-[11px]">{item.desc}</div>
              </div>
              <Switch
                checked={routing[item.key]}
                disabled={!canEdit}
                ariaLabel={item.title}
                onCheckedChange={(next) =>
                  setRouting((prev) => ({ ...prev, [item.key]: next }))
                }
              />
            </div>
          ))}
        </div>
      </div>

      {/* Cloudflare WARP Outbound */}
      <div className="glass p-[18px] space-y-3.5">
        <div className="flex items-center justify-between gap-3">
          <div>
            <div className="liquid-section-title">Cloudflare WARP Outbound (WireGuard)</div>
            <p className="liquid-muted mt-0.5 text-[13px]">
              Добавляет исходящий туннель <code className="font-mono">tag: "warp"</code> для обхода капчи и гео-блокировок.
            </p>
          </div>
          <Switch
            checked={warp.enabled}
            disabled={!canEdit}
            ariaLabel="Включить Cloudflare WARP"
            onCheckedChange={(next) => setWarp((prev) => ({ ...prev, enabled: next }))}
          />
        </div>

        {warp.enabled && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="liquid-field">
              <span>Endpoint (host:port)</span>
              <input
                disabled={!canEdit}
                value={warp.endpoint}
                onChange={(e) => setWarp((prev) => ({ ...prev, endpoint: e.target.value }))}
                className="liquid-input font-mono text-[13px]"
                placeholder="engage.cloudflareclient.com:2408"
              />
            </label>
            <label className="liquid-field">
              <span>MTU</span>
              <input
                disabled={!canEdit}
                type="number"
                min={1000}
                max={1500}
                value={warp.mtu}
                onChange={(e) =>
                  setWarp((prev) => ({ ...prev, mtu: Number(e.target.value) || 1280 }))
                }
                className="liquid-input font-mono text-[13px] tabular-nums"
              />
            </label>
            <label className="liquid-field">
              <span>
                Приватный ключ WARP{' '}
                {settings.hasWarpPrivateKey ? '(сохранён — оставьте пустым)' : '(обязателен)'}
              </span>
              <input
                disabled={!canEdit}
                type="password"
                autoComplete="off"
                value={warp.privateKey}
                onChange={(e) => setWarp((prev) => ({ ...prev, privateKey: e.target.value }))}
                placeholder={settings.hasWarpPrivateKey ? '••••••••••••' : 'base64 WireGuard secretKey'}
                className="liquid-input font-mono text-[13px]"
              />
            </label>
            <label className="liquid-field">
              <span>Публичный ключ пира</span>
              <input
                disabled={!canEdit}
                value={warp.publicKey}
                onChange={(e) => setWarp((prev) => ({ ...prev, publicKey: e.target.value }))}
                className="liquid-input font-mono text-[13px]"
              />
            </label>
            <label className="liquid-field sm:col-span-2">
              <span>Адреса интерфейса (через запятую)</span>
              <input
                disabled={!canEdit}
                value={warpAddrText}
                onChange={(e) => setWarpAddrText(e.target.value)}
                placeholder="172.16.0.2/32, 2606:4700:110::1/128"
                className="liquid-input font-mono text-[13px]"
              />
            </label>
          </div>
        )}
      </div>

      {/* Custom Rules */}
      <div className="glass p-[18px] space-y-3.5">
        <div className="liquid-section-title">Пользовательские правила</div>

        {canEdit && (
          <>
            <div className="flex flex-wrap gap-1.5">
              {QUICK_RULE_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => addPresetRule(p.rule)}
                  className="liquid-chip text-[12px]"
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Название (напр. Spotify через WARP)"
                className="liquid-input text-[13px]"
              />
              <div className="flex gap-2">
                <select
                  value={newType}
                  onChange={(e) => setNewType(e.target.value as RoutingMatchType)}
                  className="liquid-input text-[13px]"
                >
                  <option value="domain">domain / geosite</option>
                  <option value="ip">ip / geoip</option>
                  <option value="protocol">protocol</option>
                </select>
                <select
                  value={newTarget}
                  onChange={(e) => setNewTarget(e.target.value as RoutingOutboundTag)}
                  className="liquid-input text-[13px]"
                >
                  <option value="block">→ block</option>
                  <option value="direct">→ direct</option>
                  <option value="warp">→ warp</option>
                </select>
              </div>
              <input
                value={newValues}
                onChange={(e) => setNewValues(e.target.value)}
                placeholder="geosite:spotify, domain:example.com (через запятую)"
                className="liquid-input font-mono text-[13px] sm:col-span-2"
              />
            </div>

            <Button variant="ghost" size="sm" onClick={addCustomRule}>
              <Plus className="h-4 w-4" />
              Добавить правило
            </Button>
          </>
        )}

        {routing.customRules.length === 0 ? (
          <div className="liquid-dim py-2 text-[13px]">Пользовательских правил пока нет.</div>
        ) : (
          <div className="glass small divide-y divide-[var(--edge-soft)] px-3.5">
            {routing.customRules.map((rule) => (
              <div key={rule.id} className="flex flex-wrap items-center gap-3 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[14px] font-medium">{rule.name}</span>
                    <Badge variant={rule.outboundTag === 'warp' ? 'accent' : 'outline'}>
                      {rule.outboundTag}
                    </Badge>
                    <Badge variant="muted">{rule.matchType}</Badge>
                  </div>
                  <div className="liquid-dim mt-0.5 truncate font-mono text-[11px]">
                    {rule.values.join(', ')}
                  </div>
                </div>
                {canEdit && (
                  <div className="flex items-center gap-2">
                    <Switch
                      checked={rule.enabled}
                      ariaLabel={`Переключить ${rule.name}`}
                      onCheckedChange={(next) =>
                        setRouting((prev) => ({
                          ...prev,
                          customRules: prev.customRules.map((r) =>
                            r.id === rule.id ? { ...r, enabled: next } : r
                          ),
                        }))
                      }
                    />
                    <button
                      type="button"
                      className="liquid-icon-btn"
                      aria-label={`Удалить ${rule.name}`}
                      onClick={() =>
                        setRouting((prev) => ({
                          ...prev,
                          customRules: prev.customRules.filter((r) => r.id !== rule.id),
                        }))
                      }
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {canEdit && (
        <Button block disabled={saving} onClick={handleSave}>
          {saving ? 'Сохраняем…' : 'Сохранить маршрутизацию и WARP'}
        </Button>
      )}
    </div>
  );
}
