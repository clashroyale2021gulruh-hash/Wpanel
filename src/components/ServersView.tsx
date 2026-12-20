import { useEffect, useState, type FormEvent } from 'react';
import { Check, Copy, ExternalLink, Plus, QrCode, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { AdminRole, ServerSharePayload, VpnServer } from '../types';
import {
  buildClientDeepLinks,
  formatBytes,
  formatRelativeTime,
  getHealthLabel,
  getMetricsSourceLabel,
} from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { Sheet } from './ui';

interface ServersViewProps {
  servers: VpnServer[];
  role: AdminRole;
  initialServerId?: string | null;
  onConsumeInitial?: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const REALITY_SNI_PRESETS = [
  'www.microsoft.com',
  'www.apple.com',
  'dl.google.com',
  'www.samsung.com',
  'swdist.apple.com',
  'www.cloudflare.com',
  'www.yahoo.com',
];

export function ServersView({
  servers,
  role,
  initialServerId,
  onConsumeInitial,
  onRefresh,
  onNotify,
}: ServersViewProps) {
  const isOwner = role === 'owner';
  const [detailServerId, setDetailServerId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<VpnServer | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [country, setCountry] = useState('DE');
  const [port, setPort] = useState('443');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [credentials, setCredentials] = useState('');
  const [sni, setSni] = useState('www.microsoft.com');
  const [maxUsers, setMaxUsers] = useState('100');
  const [maxMonthlyTrafficGb, setMaxMonthlyTrafficGb] = useState('1000');
  const [enabled, setEnabled] = useState(true);
  const [ssEnabled, setSsEnabled] = useState(true);
  const [ssPort, setSsPort] = useState('8388');
  const [ssCipher, setSsCipher] = useState<VpnServer['ssCipher']>('2022-blake3-aes-256-gcm');
  const [hy2Enabled, setHy2Enabled] = useState(true);
  const [hy2Port, setHy2Port] = useState('8443');
  const [hy2Sni, setHy2Sni] = useState('www.microsoft.com');
  const [hy2Insecure, setHy2Insecure] = useState(false);
  const [vmessEnabled, setVmessEnabled] = useState(false);
  const [vmessPort, setVmessPort] = useState('10086');
  const [vmessNetwork, setVmessNetwork] = useState<'ws' | 'tcp'>('ws');
  const [vmessSecurity, setVmessSecurity] = useState<VpnServer['vmessSecurity']>('auto');
  const [vmessPath, setVmessPath] = useState('/vmess');
  const [vmessHost, setVmessHost] = useState('');
  const [vmessTls, setVmessTls] = useState(false);
  const [trojanEnabled, setTrojanEnabled] = useState(false);
  const [trojanPort, setTrojanPort] = useState('8444');
  const [trojanSni, setTrojanSni] = useState('');
  const [trojanAllowInsecure, setTrojanAllowInsecure] = useState(false);

  const [hy2Modal, setHy2Modal] = useState<{ serverName: string; yaml: string } | null>(null);
  const [hy2Copied, setHy2Copied] = useState(false);
  const [setupTarget, setSetupTarget] = useState<VpnServer | null>(null);
  const [setupCopied, setSetupCopied] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<VpnServer | null>(null);
  const [rotateTarget, setRotateTarget] = useState<VpnServer | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const [shareModal, setShareModal] = useState<ServerSharePayload | null>(null);
  const [shareQrMode, setShareQrMode] = useState<'sub' | 'node'>('sub');
  const [shareTab, setShareTab] = useState<'happ' | 'vless' | 'vmess' | 'trojan' | 'ss' | 'hy2' | 'clash' | 'singbox'>('happ');
  const [shareCopied, setShareCopied] = useState<string | null>(null);
  const [shareBusy, setShareBusy] = useState(false);
  const [rotateShareTarget, setRotateShareTarget] = useState<ServerSharePayload | null>(null);

  const detailServer = detailServerId ? servers.find((s) => s.id === detailServerId) || null : null;

  useEffect(() => {
    if (initialServerId) {
      setDetailServerId(initialServerId);
      onConsumeInitial?.();
    }
  }, [initialServerId, onConsumeInitial]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (rotateShareTarget) setRotateShareTarget(null);
      else if (shareModal) setShareModal(null);
      else if (hy2Modal) setHy2Modal(null);
      else if (setupTarget) setSetupTarget(null);
      else if (modalOpen && !saving) setModalOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [rotateShareTarget, shareModal, hy2Modal, setupTarget, modalOpen, saving]);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setAddress('');
    setCountry('FI');
    setPort('443');
    setEndpointUrl('');
    setCredentials('');
    setSni('www.microsoft.com');
    setMaxUsers('100');
    setMaxMonthlyTrafficGb('1000');
    setEnabled(true);
    setSsEnabled(true);
    setSsPort('8388');
    setSsCipher('2022-blake3-aes-256-gcm');
    setHy2Enabled(true);
    setHy2Port('8443');
    setHy2Sni('www.microsoft.com');
    setHy2Insecure(false);
    setVmessEnabled(false);
    setVmessPort('10086');
    setVmessNetwork('ws');
    setVmessSecurity('auto');
    setVmessPath('/vmess');
    setVmessHost('');
    setVmessTls(false);
    setTrojanEnabled(false);
    setTrojanPort('8444');
    setTrojanSni('');
    setTrojanAllowInsecure(false);
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (srv: VpnServer) => {
    setEditing(srv);
    setName(srv.name);
    setAddress(srv.address);
    setCountry(srv.country);
    setPort(String(srv.port));
    setEndpointUrl(srv.endpointUrl);
    setCredentials('');
    setSni(srv.sni);
    setMaxUsers(srv.maxUsers !== null ? String(srv.maxUsers) : '');
    setMaxMonthlyTrafficGb(srv.maxMonthlyTrafficGb !== null ? String(srv.maxMonthlyTrafficGb) : '');
    setEnabled(srv.enabled);
    setSsEnabled(Boolean(srv.ssEnabled));
    setSsPort(String(srv.ssPort || 8388));
    setSsCipher(srv.ssCipher || '2022-blake3-aes-256-gcm');
    setHy2Enabled(Boolean(srv.hy2Enabled));
    setHy2Port(String(srv.hy2Port || 8443));
    setHy2Sni(srv.hy2Sni || srv.sni);
    setHy2Insecure(Boolean(srv.hy2Insecure));
    setVmessEnabled(Boolean(srv.vmessEnabled));
    setVmessPort(String(srv.vmessPort || 10086));
    setVmessNetwork(srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws');
    setVmessSecurity(srv.vmessSecurity || 'auto');
    setVmessPath(srv.vmessPath || '/vmess');
    setVmessHost(srv.vmessHost || '');
    setVmessTls(Boolean(srv.vmessTls));
    setTrojanEnabled(Boolean(srv.trojanEnabled));
    setTrojanPort(String(srv.trojanPort || 8444));
    setTrojanSni(srv.trojanSni || '');
    setTrojanAllowInsecure(Boolean(srv.trojanAllowInsecure));
    setFormError(null);
    setModalOpen(true);
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        address: address.trim(),
        country: country.trim().toUpperCase(),
        port: Number(port),
        endpointUrl: endpointUrl.trim(),
        sni: sni.trim(),
        dest: `${sni.trim()}:443`,
        maxUsers: maxUsers.trim() === '' ? null : Number(maxUsers),
        maxMonthlyTrafficGb: maxMonthlyTrafficGb.trim() === '' ? null : Number(maxMonthlyTrafficGb),
        enabled,
        ssEnabled,
        ssPort: Number(ssPort) || 8388,
        ssCipher,
        hy2Enabled,
        hy2Port: Number(hy2Port) || 8443,
        hy2Sni: hy2Sni.trim() || sni.trim(),
        hy2Insecure,
        vmessEnabled,
        vmessPort: Number(vmessPort) || 10086,
        vmessNetwork,
        vmessSecurity,
        vmessPath: vmessPath.trim() || '/vmess',
        vmessHost: vmessHost.trim(),
        vmessTls,
        trojanEnabled,
        trojanPort: Number(trojanPort) || 8444,
        trojanSni: trojanSni.trim() || sni.trim(),
        trojanAllowInsecure,
      };
      if (credentials.trim()) payload.credentials = credentials.trim();

      if (editing) {
        await api.updateServer(editing.id, payload);
        onNotify(`Сервер «${name.trim()}» обновлён.`);
        setModalOpen(false);
        await onRefresh();
      } else {
        const res = await api.createServer(payload);
        setModalOpen(false);
        await onRefresh();
        if (res.share) {
          setShareQrMode('sub');
          setShareTab('happ');
          setShareCopied(null);
          setShareModal(res.share);
          onNotify(`Сервер «${name.trim()}» добавлен. Ссылка подписки готова.`);
        } else {
          onNotify(`Сервер «${name.trim()}» добавлен.`);
        }
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Не удалось сохранить сервер.');
    } finally {
      setSaving(false);
    }
  };

  const handleHealthCheck = async (srv: VpnServer) => {
    setBusyId(`hc:${srv.id}`);
    try {
      await api.healthCheckServer(srv.id);
      await onRefresh();
      onNotify(`Проверка завершена: ${srv.name}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка проверки.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleSync = async (srv: VpnServer) => {
    setBusyId(`sync:${srv.id}`);
    try {
      await api.syncServer(srv.id);
      await onRefresh();
      onNotify(`Конфиг Xray синхронизирован: ${srv.name}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка синхронизации.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const openHy2Yaml = async (srv: VpnServer) => {
    setBusyId(`hy2:${srv.id}`);
    try {
      const res = await api.getServerHysteriaConfig(srv.id);
      setHy2Copied(false);
      setHy2Modal({ serverName: res.serverName, yaml: res.hysteria2Yaml });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить Hysteria2 YAML.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setConfirmBusy(true);
    try {
      await api.deleteServer(deleteTarget.id);
      onNotify(`Удалён сервер «${deleteTarget.name}».`);
      if (detailServerId === deleteTarget.id) setDetailServerId(null);
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить сервер.', 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const confirmRotate = async () => {
    if (!rotateTarget) return;
    setConfirmBusy(true);
    try {
      const res = await api.rotateServerKeys(rotateTarget.id);
      onNotify(`Ключи Reality обновлены для ${rotateTarget.name} (${res.method}).`);
      setRotateTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка смены ключей.', 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const openServerShare = async (srv: VpnServer) => {
    setBusyId(`share:${srv.id}`);
    try {
      const data = await api.getServerShare(srv.id);
      setShareQrMode('sub');
      setShareTab('happ');
      setShareCopied(null);
      setShareModal(data);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить подписку сервера.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleShare = async (enabled: boolean) => {
    if (!shareModal) return;
    setShareBusy(true);
    try {
      const data = await api.toggleServerShare(shareModal.serverId, enabled);
      setShareModal(data.share);
      onNotify(enabled ? 'Подписка сервера включена.' : 'Подписка сервера отключена.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить статус ссылки.', 'error');
    } finally {
      setShareBusy(false);
    }
  };

  const handleConfirmRotateShare = async () => {
    if (!rotateShareTarget) return;
    setShareBusy(true);
    try {
      const data = await api.rotateServerShare(rotateShareTarget.serverId);
      setShareModal(data.share);
      setRotateShareTarget(null);
      onNotify('Выдана новая ссылка подписки сервера. Прежняя больше не работает.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сменить ссылку сервера.', 'error');
    } finally {
      setShareBusy(false);
    }
  };

  const copyShareText = async (id: string, value: string, label = 'Скопировано') => {
    try {
      await navigator.clipboard.writeText(value);
      setShareCopied(id);
      onNotify(label);
      setTimeout(() => setShareCopied(null), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const renderFormAndModals = () => (
    <>
      <Sheet
        open={modalOpen}
        onClose={() => !saving && setModalOpen(false)}
        busy={saving}
        title={editing ? `Редактировать: ${editing.name}` : 'Новый сервер'}
      >
        <form onSubmit={handleSave} className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="liquid-field sm:col-span-2">
                  <span>Название</span>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Например, Амстердам"
                    className="liquid-input"
                  />
                </label>
                <label className="liquid-field">
                  <span>Страна</span>
                  <input
                    required
                    maxLength={8}
                    value={country}
                    onChange={(e) => setCountry(e.target.value)}
                    placeholder="NL"
                    className="liquid-input font-mono uppercase"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="liquid-field sm:col-span-2">
                  <span>Адрес сервера / IP</span>
                  <input
                    required
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                    placeholder="203.0.113.10"
                    className="liquid-input font-mono"
                  />
                </label>
                <label className="liquid-field">
                  <span>Порт VLESS</span>
                  <input
                    required
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
              </div>

              <div className="space-y-2">
                <label className="liquid-field">
                  <span>Reality SNI</span>
                  <input
                    required
                    value={sni}
                    onChange={(e) => setSni(e.target.value)}
                    className="liquid-input font-mono"
                  />
                </label>
                <div className="flex gap-1.5 overflow-x-auto pb-0.5">
                  {REALITY_SNI_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => {
                        setHy2Sni((prev) => (!prev || prev === sni ? preset : prev));
                        setSni(preset);
                      }}
                      className={`liquid-chip whitespace-nowrap font-mono text-[11px] ${sni === preset ? 'on' : ''}`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <label className="liquid-field">
                <span>Endpoint удалённой ноды (необязательно)</span>
                <input
                  value={endpointUrl}
                  onChange={(e) => setEndpointUrl(e.target.value)}
                  placeholder="https://nl.example.com:8443"
                  className="liquid-input font-mono"
                />
              </label>

              <label className="liquid-field">
                <span>API-токен ноды (шифруется при хранении)</span>
                <input
                  type="password"
                  value={credentials}
                  onChange={(e) => setCredentials(e.target.value)}
                  placeholder={editing?.hasCredentials ? 'Оставьте пустым, чтобы сохранить текущий' : 'Секретный токен'}
                  className="liquid-input font-mono"
                />
              </label>

              <div className="grid grid-cols-2 gap-3">
                <label className="liquid-field">
                  <span>Макс. пользователей</span>
                  <input
                    type="number"
                    min={1}
                    value={maxUsers}
                    onChange={(e) => setMaxUsers(e.target.value)}
                    placeholder="∞"
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
                <label className="liquid-field">
                  <span>Трафик / мес., ГБ</span>
                  <input
                    type="number"
                    min={1}
                    value={maxMonthlyTrafficGb}
                    onChange={(e) => setMaxMonthlyTrafficGb(e.target.value)}
                    placeholder="∞"
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
              </div>

              {/* Shadowsocks 2022 */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">Shadowsocks 2022 (ss://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={ssEnabled}
                    onClick={() => setSsEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {ssEnabled && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <label className="liquid-field">
                      <span>Порт</span>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={ssPort}
                        onChange={(e) => setSsPort(e.target.value)}
                        className="liquid-input font-mono tabular-nums"
                      />
                    </label>
                    <label className="liquid-field sm:col-span-2">
                      <span>Шифр</span>
                      <select
                        value={ssCipher}
                        onChange={(e) => setSsCipher(e.target.value as VpnServer['ssCipher'])}
                        className="liquid-input font-mono text-[12px]"
                      >
                        <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
                        <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
                        <option value="2022-blake3-chacha20-poly1305">2022-blake3-chacha20-poly1305</option>
                      </select>
                    </label>
                  </div>
                )}
              </div>

              {/* Hysteria2 */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">Hysteria2 QUIC (hysteria2://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={hy2Enabled}
                    onClick={() => setHy2Enabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {hy2Enabled && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-2 gap-3">
                      <label className="liquid-field">
                        <span>Порт UDP</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={hy2Port}
                          onChange={(e) => setHy2Port(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>TLS SNI</span>
                        <input
                          value={hy2Sni}
                          onChange={(e) => setHy2Sni(e.target.value)}
                          className="liquid-input font-mono"
                        />
                      </label>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Самоподписанный сертификат (insecure=1)</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={hy2Insecure}
                        onClick={() => setHy2Insecure((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* VMess */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">VMess (vmess://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={vmessEnabled}
                    onClick={() => setVmessEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {vmessEnabled && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <label className="liquid-field">
                        <span>Порт</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={vmessPort}
                          onChange={(e) => setVmessPort(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>Транспорт</span>
                        <select
                          value={vmessNetwork}
                          onChange={(e) => setVmessNetwork(e.target.value === 'tcp' ? 'tcp' : 'ws')}
                          className="liquid-input font-mono text-[12px]"
                        >
                          <option value="ws">WebSocket (ws)</option>
                          <option value="tcp">TCP</option>
                        </select>
                      </label>
                      <label className="liquid-field">
                        <span>Шифрование</span>
                        <select
                          value={vmessSecurity}
                          onChange={(e) => setVmessSecurity(e.target.value as VpnServer['vmessSecurity'])}
                          className="liquid-input font-mono text-[12px]"
                        >
                          <option value="auto">auto</option>
                          <option value="aes-128-gcm">aes-128-gcm</option>
                          <option value="chacha20-poly1305">chacha20-poly1305</option>
                          <option value="none">none</option>
                        </select>
                      </label>
                    </div>
                    {vmessNetwork === 'ws' && (
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <label className="liquid-field">
                          <span>WS Path</span>
                          <input
                            value={vmessPath}
                            onChange={(e) => setVmessPath(e.target.value)}
                            placeholder="/vmess"
                            className="liquid-input font-mono text-[12px]"
                          />
                        </label>
                        <label className="liquid-field">
                          <span>Host / SNI</span>
                          <input
                            value={vmessHost}
                            onChange={(e) => setVmessHost(e.target.value)}
                            placeholder={sni || 'example.com'}
                            className="liquid-input font-mono text-[12px]"
                          />
                        </label>
                      </div>
                    )}
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Включить TLS для VMess</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={vmessTls}
                        onClick={() => setVmessTls((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* Trojan */}
              <div className="glass small p-3.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[14px] font-medium">Trojan (trojan:// · TLS)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={trojanEnabled}
                    onClick={() => setTrojanEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {trojanEnabled && (
                  <div className="space-y-2.5 pt-1">
                    <div className="grid grid-cols-2 gap-2.5">
                      <label className="liquid-field">
                        <span>Порт Trojan</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={trojanPort}
                          onChange={(e) => setTrojanPort(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>SNI (TLS)</span>
                        <input
                          value={trojanSni}
                          onChange={(e) => setTrojanSni(e.target.value)}
                          placeholder={sni || 'example.com'}
                          className="liquid-input font-mono text-[12px]"
                        />
                      </label>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Разрешить самоподписанный TLS</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={trojanAllowInsecure}
                        onClick={() => setTrojanAllowInsecure((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between py-1">
                <span className="text-[14px]">Сервер включён в подписки</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={enabled}
                  onClick={() => setEnabled((v) => !v)}
                  className="liquid-switch"
                />
              </div>

              {formError && (
                <div className="glass small px-3.5 py-2.5 text-[12px]">
                  <span className="liquid-dot off mr-2 align-middle" />
                  {formError}
                </div>
              )}

              <div className="flex gap-2.5 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="liquid-btn ghost block">
                  Отмена
                </button>
                <button type="submit" disabled={saving} className="liquid-btn block">
                  {saving ? 'Сохраняем…' : editing ? 'Сохранить' : 'Добавить'}
                </button>
              </div>
        </form>
      </Sheet>

      <Sheet
        open={Boolean(hy2Modal)}
        onClose={() => setHy2Modal(null)}
        wide
        title={hy2Modal ? `Hysteria2 config.yaml · ${hy2Modal.serverName}` : ''}
        description="Обфускация Salamander и активные userpass записи."
      >
        {hy2Modal && (
          <div>
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(hy2Modal.yaml);
                  setHy2Copied(true);
                  onNotify('YAML скопирован');
                  setTimeout(() => setHy2Copied(false), 1600);
                } catch {
                  onNotify('Не удалось скопировать YAML.', 'error');
                }
              }}
              className="liquid-chip mb-3"
            >
              {hy2Copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {hy2Copied ? 'Скопировано' : 'Копировать YAML'}
            </button>
            <pre className="liquid-code max-h-80 overflow-auto p-4 text-[11px]">{hy2Modal.yaml}</pre>
          </div>
        )}
      </Sheet>

      {setupTarget && (() => {
        const cmds = [
          `# Порты Ubuntu 24.04 (UFW) для ${setupTarget.name} (${setupTarget.address})`,
          'sudo ufw allow 22/tcp',
          `sudo ufw allow ${setupTarget.port}/tcp   # VLESS + Reality`,
          setupTarget.vmessEnabled ? `sudo ufw allow ${setupTarget.vmessPort || 10086}/tcp   # VMess (${setupTarget.vmessNetwork || 'ws'})` : '# VMess выключен',
          setupTarget.trojanEnabled ? `sudo ufw allow ${setupTarget.trojanPort || 8444}/tcp   # Trojan (TLS)` : '# Trojan выключен',
          setupTarget.ssEnabled ? `sudo ufw allow ${setupTarget.ssPort}/tcp   # Shadowsocks 2022` : '# Shadowsocks 2022 выключен',
          setupTarget.ssEnabled ? `sudo ufw allow ${setupTarget.ssPort}/udp   # Shadowsocks 2022 UDP` : null,
          setupTarget.hy2Enabled ? `sudo ufw allow ${setupTarget.hy2Port}/udp   # Hysteria2 QUIC` : '# Hysteria2 выключен',
          'sudo ufw --force enable',
          '',
          '# Проверка конфига Xray перед перезапуском:',
          'xray run -test -config /etc/xray/config.json',
          'sudo systemctl restart xray',
        ].filter((line): line is string => line !== null).join('\n');

        return (
          <Sheet
            open={true}
            onClose={() => setSetupTarget(null)}
            wide
            title={`Настройка VPS · ${setupTarget.name}`}
            description="Откройте порты на Ubuntu 24.04 и проверьте конфиг Xray."
          >
            <div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(cmds);
                    setSetupCopied(true);
                    onNotify('Команды скопированы');
                    setTimeout(() => setSetupCopied(false), 1600);
                  } catch {
                    onNotify('Не удалось скопировать команды.', 'error');
                  }
                }}
                className="liquid-chip mb-3"
              >
                {setupCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {setupCopied ? 'Скопировано' : 'Копировать команды'}
              </button>
              <pre className="liquid-code max-h-80 overflow-auto p-4 text-[11px]">{cmds}</pre>
            </div>
          </Sheet>
        );
      })()}

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Удалить сервер «${deleteTarget?.name || ''}»?`}
        description="Сервер удалится из реестра и будет отвязан от пользователей и прав администраторов."
        confirmLabel="Удалить"
        cancelLabel="Оставить"
        busy={confirmBusy}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />

      <ConfirmModal
        open={Boolean(rotateTarget)}
        title={`Сменить ключи Reality для «${rotateTarget?.name || ''}»?`}
        description="Новый приватный ключ шифруется в базе, а подписки обновятся автоматически. После смены синхронизируйте конфиг сервера."
        confirmLabel="Сменить ключи"
        cancelLabel="Отмена"
        busy={confirmBusy}
        onConfirm={confirmRotate}
        onCancel={() => setRotateTarget(null)}
      />

      {shareModal && (() => {
        const shareContent =
          shareTab === 'happ'
            ? shareModal.happSubscriptionText
            : shareTab === 'vless'
              ? shareModal.vlessLink
              : shareTab === 'vmess'
                ? shareModal.vmessLink || ''
                : shareTab === 'trojan'
                  ? shareModal.trojanLink || ''
                  : shareTab === 'ss'
                  ? shareModal.ssLink || ''
                  : shareTab === 'hy2'
                    ? shareModal.hy2Link || ''
                    : shareTab === 'clash'
                      ? shareModal.clashYaml
                      : shareModal.singboxJson;

        const clientLinks = buildClientDeepLinks(shareModal.subscriptionUrl, shareModal.serverName);

        return (
          <Sheet
            open={true}
            onClose={() => setShareModal(null)}
            wide
            title={`Подписка сервера · ${shareModal.serverName}`}
            description={`${shareModal.country} · ${shareModal.address}:${shareModal.port} · ${shareModal.allLinks.length} протокол(а)`}
          >
            <div className="space-y-3.5">

              <div className="glass small flex flex-col items-center p-4">
                <div className="mb-3 flex gap-2">
                  <button
                    type="button"
                    onClick={() => setShareQrMode('sub')}
                    className={`liquid-chip ${shareQrMode === 'sub' ? 'on' : ''}`}
                  >
                    Подписка
                  </button>
                  <button
                    type="button"
                    onClick={() => setShareQrMode('node')}
                    className={`liquid-chip ${shareQrMode === 'node' ? 'on' : ''}`}
                  >
                    Прямой узел
                  </button>
                </div>
                <img
                  src={shareQrMode === 'sub' ? shareModal.qrDataUrl : shareModal.nodeQrDataUrl}
                  alt={`QR подписки сервера ${shareModal.serverName}`}
                  className="h-48 w-48 rounded-[20px] bg-white p-2.5 shadow-lg"
                />
                <p className="liquid-muted mt-2.5 text-center text-[12px]">
                  {shareQrMode === 'sub'
                    ? 'Сканируйте в Happ, v2rayNG, Shadowrocket или Streisand — подтянет все активные протоколы сервера.'
                    : 'Прямой VLESS-Reality QR этого сервера.'}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <a href={shareModal.happDeepLink} className="liquid-btn sm block">
                  Открыть в Happ
                </a>
                <a
                  href={shareModal.subPageUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="liquid-btn ghost sm block"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Портал сервера
                </a>
              </div>

              <div>
                <div className="liquid-label mb-1.5">Импорт в клиент</div>
                <div className="flex flex-wrap gap-1.5">
                  {clientLinks.clients.map((c) => (
                    <a key={c.id} href={c.href} className="liquid-chip">
                      {c.label}
                    </a>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <span className="liquid-label">Ссылка подписки сервера</span>
                  <button
                    type="button"
                    onClick={() => copyShareText('url', shareModal.subscriptionUrl, 'Ссылка подписки скопирована')}
                    className="liquid-chip on"
                  >
                    {shareCopied === 'url' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {shareCopied === 'url' ? 'Скопировано' : 'Копировать'}
                  </button>
                </div>
                <input
                  readOnly
                  value={shareModal.subscriptionUrl}
                  className="liquid-input font-mono text-[12px]"
                />
                {!shareModal.shareEnabled && (
                  <p className="mt-1 text-[12px] text-[var(--ink-2)]">
                    Доступ по ссылке сейчас отключён — клиенты получат 404.
                  </p>
                )}
              </div>

              <div className="glass small flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    role="switch"
                    disabled={shareBusy}
                    aria-checked={shareModal.shareEnabled}
                    onClick={() => handleToggleShare(!shareModal.shareEnabled)}
                    className="liquid-switch"
                  />
                  <div>
                    <div className="text-[13px] font-medium">Доступ по ссылке</div>
                    <div className="liquid-dim text-[11px] font-mono">{shareModal.shareTokenPreview}</div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={shareBusy}
                  onClick={() => setRotateShareTarget(shareModal)}
                  className="liquid-chip"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Сменить ссылку
                </button>
              </div>

              <div>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {([
                      ['happ', 'Happ'],
                      ['vless', 'VLESS'],
                      ['vmess', 'VMess'],
                      ['trojan', 'Trojan'],
                      ['ss', 'SS-2022'],
                      ['hy2', 'Hy2'],
                      ['clash', 'Clash'],
                      ['singbox', 'sing-box'],
                    ] as const).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setShareTab(id)}
                        className={`liquid-chip ${shareTab === id ? 'on' : ''}`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyShareText('fmt', shareContent, 'Конфиг скопирован')}
                    className="liquid-chip"
                  >
                    {shareCopied === 'fmt' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {shareCopied === 'fmt' ? 'Готово' : 'Копировать'}
                  </button>
                </div>
                <pre className="liquid-code max-h-52 overflow-auto p-3.5 text-[11px]">
                  {shareContent || '# Этот протокол выключен на сервере'}
                </pre>
              </div>
            </div>
          </Sheet>
        );
      })()}

      <ConfirmModal
        open={Boolean(rotateShareTarget)}
        title={`Сменить ссылку подписки «${rotateShareTarget?.serverName || ''}»?`}
        description="Прежний URL подписки этого сервера сразу перестанет работать. Серверные ключи и пользователи останутся прежними."
        confirmLabel="Сменить ссылку"
        cancelLabel="Отмена"
        busy={shareBusy}
        onConfirm={handleConfirmRotateShare}
        onCancel={() => setRotateShareTarget(null)}
      />
    </>
  );

  // SERVER DETAIL SUB-SCREEN
  if (detailServer) {
    const monthlyLimit = detailServer.maxMonthlyTrafficGb ? detailServer.maxMonthlyTrafficGb * 1024 ** 3 : 0;
    const trafficPct = monthlyLimit > 0 ? Math.min(100, (detailServer.monthlyUsedBytes / monthlyLimit) * 100) : 0;
    const usersPct =
      detailServer.maxUsers && detailServer.maxUsers > 0
        ? Math.min(100, ((detailServer.activeUserCount ?? 0) / detailServer.maxUsers) * 100)
        : 0;
    const healthy = detailServer.healthStatus === 'healthy';

    return (
      <div className="liquid-screen space-y-3.5">
        <div className="liquid-topbar">
          <button type="button" onClick={() => setDetailServerId(null)} className="liquid-btn ghost back">
            Назад
          </button>
          <span className="liquid-status">
            <span className={`liquid-dot ${healthy ? '' : 'off'}`} />
            {getHealthLabel(detailServer.healthStatus)}
          </span>
        </div>

        <div className="glass p-[18px]">
          <h2 className="text-[24px] font-bold tracking-tight">
            {detailServer.name}{' '}
            <span className="liquid-dim font-mono text-[14px] font-normal">{detailServer.country}</span>
          </h2>
          <p className="liquid-muted mt-1 font-mono text-[13px]">
            VLESS :{detailServer.port} · VMess{' '}
            {detailServer.vmessEnabled ? `:${detailServer.vmessPort || 10086}` : 'выкл'} · Trojan{' '}
            {detailServer.trojanEnabled ? `:${detailServer.trojanPort || 8444}` : 'выкл'} · SS-2022{' '}
            {detailServer.ssEnabled ? `:${detailServer.ssPort}` : 'выкл'} · Hy2{' '}
            {detailServer.hy2Enabled ? `:${detailServer.hy2Port}` : 'выкл'}
          </p>
          <p className="liquid-dim mt-1 font-mono text-[12px]">
            {detailServer.address} · SNI {detailServer.sni} · проверен {formatRelativeTime(detailServer.lastCheckedAt)}
          </p>
        </div>

        <div className="glass p-[18px] space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="liquid-label">Показатели сервера</span>
            <span className="liquid-chip py-0.5 text-[11px]">
              {getMetricsSourceLabel(detailServer.metricsSource)}
              {detailServer.latencyMs !== null ? ` · ${detailServer.latencyMs} мс` : ''}
            </span>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Процессор</span>
              <span className="liquid-num">
                {detailServer.cpuPercent !== null ? `${detailServer.cpuPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.cpuPercent !== null ? Math.max(2, detailServer.cpuPercent) : 0}%` }} />
            </div>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Память</span>
              <span className="liquid-num">
                {detailServer.ramPercent !== null ? `${detailServer.ramPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.ramPercent !== null ? Math.max(2, detailServer.ramPercent) : 0}%` }} />
            </div>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Диск</span>
              <span className="liquid-num">
                {detailServer.diskPercent !== null ? `${detailServer.diskPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.diskPercent !== null ? Math.max(2, detailServer.diskPercent) : 0}%` }} />
            </div>
          </div>
          {detailServer.lastProbeError && (
            <p className="liquid-dim text-[12px]">{detailServer.lastProbeError}</p>
          )}
        </div>

        <div className="glass p-[18px] space-y-4">
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Пользователей</span>
              <span className="liquid-num">
                {detailServer.activeUserCount ?? 0} из {detailServer.maxUsers ?? '∞'}
              </span>
            </div>
            {detailServer.maxUsers ? (
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(2, usersPct)}%` }} />
              </div>
            ) : null}
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Трафик за месяц</span>
              <span className="liquid-num">
                {formatBytes(detailServer.monthlyUsedBytes)}
                {detailServer.maxMonthlyTrafficGb ? ` из ${detailServer.maxMonthlyTrafficGb} ГБ` : ''}
              </span>
            </div>
            {monthlyLimit > 0 && (
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(2, trafficPct)}%` }} />
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busyId === `share:${detailServer.id}`}
            onClick={() => openServerShare(detailServer)}
            className="liquid-btn sm"
          >
            <QrCode className="h-4 w-4" />
            {busyId === `share:${detailServer.id}` ? 'Загрузка…' : 'Подписка / QR'}
          </button>
          <button
            type="button"
            disabled={busyId === `hc:${detailServer.id}`}
            onClick={() => handleHealthCheck(detailServer)}
            className="liquid-btn ghost sm"
          >
            Проверить сейчас
          </button>
          <button
            type="button"
            disabled={busyId === `sync:${detailServer.id}`}
            onClick={() => handleSync(detailServer)}
            className="liquid-btn ghost sm"
          >
            Синхронизировать
          </button>
          <button
            type="button"
            onClick={() => {
              setSetupCopied(false);
              setSetupTarget(detailServer);
            }}
            className="liquid-btn ghost sm"
          >
            Порты UFW
          </button>
          {detailServer.hy2Enabled && (
            <button
              type="button"
              disabled={busyId === `hy2:${detailServer.id}`}
              onClick={() => openHy2Yaml(detailServer)}
              className="liquid-btn ghost sm"
            >
              Hy2 YAML
            </button>
          )}
          {isOwner && (
            <>
              <button type="button" onClick={() => setRotateTarget(detailServer)} className="liquid-btn ghost sm">
                Ключи Reality
              </button>
              <button type="button" onClick={() => openEdit(detailServer)} className="liquid-btn ghost sm">
                Изменить
              </button>
              {!detailServer.isPrimary && (
                <button type="button" onClick={() => setDeleteTarget(detailServer)} className="liquid-btn ghost sm">
                  Удалить
                </button>
              )}
            </>
          )}
        </div>

        {renderFormAndModals()}
      </div>
    );
  }

  return (
    <div className="liquid-screen space-y-3.5">
      <div className="liquid-topbar">
        <div>
          <div className="liquid-muted">{servers.length} серв.</div>
          <h1 className="liquid-title">Серверы</h1>
        </div>
        {isOwner && (
          <button type="button" onClick={openCreate} className="liquid-btn sm">
            <Plus className="h-4 w-4" />
            Сервер
          </button>
        )}
      </div>

      {servers.length === 0 ? (
        <div className="glass p-6 text-center space-y-3">
          <div className="text-[17px] font-semibold">Серверов пока нет</div>
          <p className="liquid-muted mx-auto max-w-md text-[13px]">
            Добавьте свой реальный VPS (IP или домен, порты VLESS Reality / SS-2022 / Hysteria2) — сразу после этого панель выдаст рабочую ссылку подписки и QR-код сервера.
          </p>
          {isOwner && (
            <button type="button" onClick={openCreate} className="liquid-btn sm">
              <Plus className="h-4 w-4" />
              Добавить сервер
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3.5">
          {servers.map((srv) => {
          const usersPct =
            srv.maxUsers && srv.maxUsers > 0
              ? Math.min(100, ((srv.activeUserCount ?? 0) / srv.maxUsers) * 100)
              : 0;
          const healthy = srv.healthStatus === 'healthy';
          return (
            <div
              key={srv.id}
              className="glass cursor-pointer p-[18px] transition-transform active:scale-[0.992]"
              onClick={() => setDetailServerId(srv.id)}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-[18px] font-semibold">{srv.name}</span>
                    <span className="liquid-dim font-mono text-[12px]">{srv.country}</span>
                    {srv.isPrimary && <span className="liquid-chip on py-0.5 text-[11px]">основной</span>}
                  </div>
                  <div className="liquid-muted mt-0.5 text-[13px]">
                    VLESS · Reality :{srv.port}
                    {srv.vmessEnabled ? ` · VMess :${srv.vmessPort || 10086}` : ''}
                    {srv.trojanEnabled ? ` · Trojan :${srv.trojanPort || 8444}` : ''}
                    {srv.ssEnabled ? ` · SS-2022 :${srv.ssPort}` : ''}
                    {srv.hy2Enabled ? ` · Hy2 :${srv.hy2Port}` : ''}
                  </div>
                  <div className="liquid-dim mt-1 text-[12px] tabular-nums">
                    {srv.cpuPercent !== null ? `CPU ${srv.cpuPercent.toFixed(0)}%` : 'CPU —'} ·{' '}
                    {srv.ramPercent !== null ? `RAM ${srv.ramPercent.toFixed(0)}%` : 'RAM —'}
                    {srv.latencyMs !== null ? ` · ${srv.latencyMs} мс` : ''} ·{' '}
                    {getMetricsSourceLabel(srv.metricsSource)}
                  </div>
                </div>
                <span className="liquid-status">
                  <span className={`liquid-dot ${healthy ? '' : 'off'}`} />
                  {getHealthLabel(srv.healthStatus)}
                </span>
              </div>

              <div className="mt-4 flex items-center justify-between text-[13px]">
                <span className="liquid-muted">Пользователей</span>
                <span className="liquid-num">
                  {srv.activeUserCount ?? 0} из {srv.maxUsers ?? '∞'}
                </span>
              </div>
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(srv.maxUsers ? 2 : 0, usersPct)}%` }} />
              </div>

              <div
                className="mt-4 flex flex-wrap gap-2"
                onClick={(e) => e.stopPropagation()}
              >
                <button
                  type="button"
                  disabled={busyId === `share:${srv.id}`}
                  onClick={() => openServerShare(srv)}
                  className="liquid-chip on"
                >
                  <QrCode className="h-3.5 w-3.5" />
                  {busyId === `share:${srv.id}` ? 'Загрузка…' : 'Подписка / QR'}
                </button>
                <button
                  type="button"
                  disabled={busyId === `hc:${srv.id}`}
                  onClick={() => handleHealthCheck(srv)}
                  className="liquid-chip"
                >
                  {busyId === `hc:${srv.id}` ? 'Проверка…' : 'Проверить'}
                </button>
                <button
                  type="button"
                  disabled={busyId === `sync:${srv.id}`}
                  onClick={() => handleSync(srv)}
                  className="liquid-chip"
                >
                  {busyId === `sync:${srv.id}` ? 'Синхронизация…' : 'Синк'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSetupCopied(false);
                    setSetupTarget(srv);
                  }}
                  className="liquid-chip"
                >
                  UFW
                </button>
                {isOwner && (
                  <button type="button" onClick={() => setRotateTarget(srv)} className="liquid-chip">
                    Ключи
                  </button>
                )}
              </div>
            </div>
          );
        })}
        </div>
      )}

      {renderFormAndModals()}
    </div>
  );
}
