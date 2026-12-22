// server.ts
import "dotenv/config";
import crypto8 from "node:crypto";
import fs6 from "node:fs";
import http from "node:http";
import os5 from "node:os";
import path5 from "node:path";
import express from "express";
import QRCode from "qrcode";
import { z } from "zod";

// server/store.ts
import crypto3 from "node:crypto";
import fs3 from "node:fs";
import os3 from "node:os";
import path2 from "node:path";

// server/xrayCore.ts
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
var GIB = 1024 * 1024 * 1024;
var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
var BASE64URL_32_RE = /^[A-Za-z0-9_-]{42,44}$/;
var HEX_SHORT_ID_RE = /^[0-9a-f]{0,16}$/i;
var cachedBinaryCheck = {
  checked: false,
  available: false,
  version: ""
};
function getXrayBinaryPath() {
  return process.env.XRAY_BINARY?.trim() || "xray";
}
function detectXrayBinary() {
  if (cachedBinaryCheck.checked) {
    return { available: cachedBinaryCheck.available, version: cachedBinaryCheck.version };
  }
  const binary = getXrayBinaryPath();
  try {
    const out = execFileSync(binary, ["version"], {
      encoding: "utf8",
      timeout: 3e3,
      stdio: ["ignore", "pipe", "pipe"]
    });
    const firstLine = out.split(/\r?\n/)[0]?.trim() || "Xray-core";
    cachedBinaryCheck = { checked: true, available: true, version: firstLine };
  } catch {
    cachedBinaryCheck = {
      checked: true,
      available: false,
      version: "Preview engine (xray binary not installed)"
    };
  }
  return { available: cachedBinaryCheck.available, version: cachedBinaryCheck.version };
}
function toBase64Url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function generateRealityKeypair() {
  const { available } = detectXrayBinary();
  if (available) {
    try {
      const out = execFileSync(getXrayBinaryPath(), ["x25519"], {
        encoding: "utf8",
        timeout: 4e3,
        stdio: ["ignore", "pipe", "pipe"]
      });
      const privMatch = out.match(/Private\s*key:\s*([A-Za-z0-9+/=_-]+)/i);
      const pubMatch = out.match(/(?:Public\s*key|Password):\s*([A-Za-z0-9+/=_-]+)/i);
      if (privMatch?.[1] && pubMatch?.[1]) {
        return { privateKey: privMatch[1].trim(), publicKey: pubMatch[1].trim(), method: "xray" };
      }
    } catch {
    }
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync("x25519");
  const privDer = privateKey.export({ format: "der", type: "pkcs8" });
  const rawPriv = privDer.subarray(privDer.length - 32);
  const pubDer = publicKey.export({ format: "der", type: "spki" });
  const rawPub = pubDer.subarray(pubDer.length - 32);
  return {
    privateKey: toBase64Url(rawPriv),
    publicKey: toBase64Url(rawPub),
    method: "crypto"
  };
}
function generateShortId(byteLength = 8) {
  const clamped = Math.max(2, Math.min(8, byteLength));
  return crypto.randomBytes(clamped).toString("hex");
}
function isUserExpired(user, now = /* @__PURE__ */ new Date()) {
  if (!user.expiresAt) return false;
  const raw = user.expiresAt.trim();
  if (!raw) return false;
  const expiryMs = /^\d{4}-\d{2}-\d{2}$/.test(raw) ? Date.parse(`${raw}T23:59:59.999Z`) : Date.parse(raw);
  if (Number.isNaN(expiryMs)) return false;
  return now.getTime() > expiryMs;
}
function isUserOverLimit(user) {
  if (user.trafficLimitGb === null || user.trafficLimitGb === void 0 || user.trafficLimitGb <= 0) {
    return false;
  }
  const limitBytes = user.trafficLimitGb * GIB;
  const usedBytes = Math.max(0, user.uploadBytes) + Math.max(0, user.downloadBytes);
  return usedBytes >= limitBytes;
}
function getUserStatus(user, now = /* @__PURE__ */ new Date()) {
  if (!user.enabled) {
    if (isUserOverLimit(user)) return "over_limit";
    if (isUserExpired(user, now)) return "expired";
    return "disabled";
  }
  if (isUserOverLimit(user)) return "over_limit";
  if (isUserExpired(user, now)) return "expired";
  return "active";
}
function isUserEligibleForConfig(user, now = /* @__PURE__ */ new Date()) {
  return user.enabled && !isUserExpired(user, now) && !isUserOverLimit(user);
}
function shouldResetUserTraffic(user, now = /* @__PURE__ */ new Date()) {
  const strategy = user.trafficResetStrategy || "no_reset";
  if (strategy === "no_reset") return false;
  const anchorIso = user.lastTrafficResetAt || user.createdAt;
  const anchor = new Date(anchorIso);
  if (Number.isNaN(anchor.getTime()) || anchor.getTime() > now.getTime()) return false;
  if (strategy === "day") {
    return now.getUTCFullYear() !== anchor.getUTCFullYear() || now.getUTCMonth() !== anchor.getUTCMonth() || now.getUTCDate() !== anchor.getUTCDate();
  }
  if (strategy === "week") {
    return now.getTime() - anchor.getTime() >= 7 * 24 * 3600 * 1e3;
  }
  if (strategy === "month") {
    return now.getUTCFullYear() !== anchor.getUTCFullYear() || now.getUTCMonth() !== anchor.getUTCMonth();
  }
  return false;
}
function defaultRoutingSettings() {
  return {
    blockBitTorrent: true,
    blockPrivateIp: true,
    blockAds: false,
    blockQuic: false,
    directRu: false,
    customRules: []
  };
}
function defaultWarpSettings() {
  return {
    enabled: false,
    endpoint: "engage.cloudflareclient.com:2408",
    privateKey: "",
    publicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
    addresses: ["172.16.0.2/32"],
    mtu: 1280
  };
}
function buildVlessLink(user, settings) {
  const host = settings.serverAddress.includes(":") && !settings.serverAddress.startsWith("[") ? `[${settings.serverAddress}]` : settings.serverAddress;
  const params = new URLSearchParams();
  params.set("encryption", "none");
  if (settings.flow && settings.networkType === "tcp") {
    params.set("flow", settings.flow);
  }
  params.set("security", "reality");
  params.set("sni", settings.sni);
  params.set("fp", settings.fingerprint);
  params.set("pbk", settings.publicKey);
  params.set("sid", settings.shortIds[0] || "");
  params.set("type", settings.networkType);
  if (settings.networkType === "tcp") {
    params.set("headerType", "none");
  } else if (settings.networkType === "grpc") {
    params.set("serviceName", "grpc");
  }
  const fragment = encodeURIComponent(user.name.trim() || "xray-client");
  return `vless://${user.uuid}@${host}:${settings.port}?${params.toString()}#${fragment}`;
}
function buildVmessLink(params) {
  const net4 = params.network === "tcp" ? "tcp" : "ws";
  const payload = {
    v: "2",
    ps: params.tag.trim() || "vmess",
    add: params.serverAddress.trim(),
    port: String(params.port),
    id: params.uuid,
    aid: "0",
    scy: params.security || "auto",
    net: net4,
    type: "none",
    host: params.host?.trim() || params.sni?.trim() || "",
    path: net4 === "ws" ? params.path?.trim() || "/vmess" : "",
    tls: params.tls ? "tls" : "",
    sni: params.tls ? params.sni?.trim() || params.host?.trim() || "" : ""
  };
  return `vmess://${Buffer.from(JSON.stringify(payload), "utf8").toString("base64")}`;
}
var ALL_PROTOCOLS = ["vless-reality", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "socks", "http"];
function defaultAdminPermissions(role) {
  if (role === "owner") {
    return {
      canDeleteUsers: true,
      canResetTraffic: true,
      canManageSubscriptions: true,
      canSyncServers: true,
      canViewLogs: true,
      canViewAudit: true,
      canManageSquads: true,
      canImportNodes: true
    };
  }
  return {
    canDeleteUsers: false,
    canResetTraffic: true,
    canManageSubscriptions: true,
    canSyncServers: false,
    canViewLogs: false,
    canViewAudit: true,
    canManageSquads: false,
    canImportNodes: false
  };
}
function generateShadowsocks2022Key(cipher = "2022-blake3-aes-256-gcm") {
  const bytes = cipher === "2022-blake3-aes-128-gcm" || cipher === "aes-128-gcm" ? 16 : 32;
  return crypto.randomBytes(bytes).toString("base64");
}
function generateHysteriaPassword(byteLength = 18) {
  return crypto.randomBytes(byteLength).toString("base64url");
}
function generateTrojanPassword(byteLength = 20) {
  return crypto.randomBytes(byteLength).toString("base64url");
}
function buildTrojanLink(params) {
  const host = params.serverAddress.includes(":") && !params.serverAddress.startsWith("[") ? `[${params.serverAddress}]` : params.serverAddress;
  const qp = new URLSearchParams({
    security: "tls",
    type: "tcp",
    sni: params.sni || params.serverAddress
  });
  if (params.allowInsecure) {
    qp.set("allowInsecure", "1");
  }
  const tag = encodeURIComponent(params.tag.trim() || "trojan");
  return `trojan://${encodeURIComponent(params.password)}@${host}:${params.port}?${qp.toString()}#${tag}`;
}
function formatHostForUri(address) {
  return address.includes(":") && !address.startsWith("[") ? `[${address}]` : address;
}
function buildShadowsocksLink(params) {
  const host = formatHostForUri(params.serverAddress);
  const password = params.cipher.startsWith("2022-") ? params.serverKey ? `${params.serverKey}:${params.userKey}` : params.userKey : params.userKey;
  const fragment = encodeURIComponent(params.tag.trim() || "ss-2022");
  if (params.cipher.startsWith("2022-")) {
    const encodedUserInfo = `${params.cipher}:${encodeURIComponent(password)}`;
    return `ss://${encodedUserInfo}@${host}:${params.port}#${fragment}`;
  }
  const b64 = Buffer.from(`${params.cipher}:${password}`, "utf8").toString("base64url");
  return `ss://${b64}@${host}:${params.port}#${fragment}`;
}
function buildHysteria2Link(params) {
  const host = formatHostForUri(params.serverAddress);
  const q = new URLSearchParams();
  if (params.sni) q.set("sni", params.sni);
  q.set("insecure", params.insecure ? "1" : "0");
  if (params.obfsPassword) {
    q.set("obfs", "salamander");
    q.set("obfs-password", params.obfsPassword);
  }
  const fragment = encodeURIComponent(params.tag.trim() || "hysteria2");
  return `hysteria2://${encodeURIComponent(params.password)}@${host}:${params.port}/?${q.toString()}#${fragment}`;
}
function buildHysteria2ServerYaml(params) {
  const userpassLines = params.users.length > 0 ? params.users.map((u) => `    ${JSON.stringify(u.name)}: ${JSON.stringify(u.password)}`).join("\n") : "    # No active users";
  const obfsBlock = params.obfsPassword ? [
    "obfs:",
    "  type: salamander",
    "  salamander:",
    `    password: ${JSON.stringify(params.obfsPassword)}`
  ].join("\n") : "# obfs disabled";
  return [
    `listen: :${params.port}`,
    "",
    "acme:",
    "  domains:",
    `    - ${params.sni}`,
    "  email: admin@example.com",
    "",
    obfsBlock,
    "",
    "auth:",
    "  type: userpass",
    "  userpass:",
    userpassLines,
    "",
    "masquerade:",
    "  type: proxy",
    "  proxy:",
    `    url: https://${params.sni}`,
    "    rewriteHost: true",
    ""
  ].join("\n");
}
function buildXrayConfig(users, settings, now = /* @__PURE__ */ new Date(), ssOptions, vmessOptions, trojanOptions) {
  const eligibleUsers = users.filter((u) => isUserEligibleForConfig(u, now));
  const serverNames = settings.serverNames.length > 0 ? settings.serverNames : [settings.sni];
  const shortIds = settings.shortIds.length > 0 ? settings.shortIds : [""];
  const clients = eligibleUsers.map((u) => {
    const client = {
      id: u.uuid,
      email: u.name
    };
    if (settings.flow && settings.networkType === "tcp") {
      client.flow = settings.flow;
    }
    return client;
  });
  const inbounds = [
    {
      tag: "api",
      listen: "127.0.0.1",
      port: settings.statsApiPort || 10085,
      protocol: "dokodemo-door",
      settings: {
        address: "127.0.0.1"
      }
    },
    {
      tag: "vless-reality",
      listen: "0.0.0.0",
      port: settings.port,
      protocol: "vless",
      settings: {
        clients,
        decryption: "none"
      },
      streamSettings: {
        network: settings.networkType,
        security: "reality",
        realitySettings: {
          show: false,
          dest: settings.dest || `${settings.sni}:443`,
          xver: 0,
          serverNames,
          privateKey: settings.privateKey,
          shortIds
        }
      },
      sniffing: {
        enabled: true,
        destOverride: ["http", "tls", "quic"],
        routeOnly: true
      }
    }
  ];
  if (ssOptions?.enabled && ssOptions.port > 0) {
    const cipher = ssOptions.cipher || "2022-blake3-aes-256-gcm";
    const is2022 = cipher.startsWith("2022-");
    if (is2022 ? Boolean(ssOptions.serverKey) : true) {
      const ssClients = eligibleUsers.filter((u) => Boolean(u.ssPassword)).map((u) => ({
        password: u.ssPassword,
        email: u.name,
        level: 0
      }));
      const inboundSettings = {
        method: cipher,
        network: "tcp,udp",
        clients: ssClients
      };
      if (is2022 && ssOptions.serverKey) {
        inboundSettings.password = ssOptions.serverKey;
      }
      inbounds.push({
        tag: is2022 ? "shadowsocks-2022" : "shadowsocks",
        listen: "0.0.0.0",
        port: ssOptions.port || 8388,
        protocol: "shadowsocks",
        settings: inboundSettings,
        sniffing: {
          enabled: true,
          destOverride: ["http", "tls", "quic"],
          routeOnly: true
        }
      });
    }
  }
  if (vmessOptions?.enabled && vmessOptions.port > 0) {
    const vmessClients = eligibleUsers.map((u) => ({
      id: u.uuid,
      alterId: 0,
      email: u.name,
      level: 0
    }));
    const vmessNet = vmessOptions.network === "tcp" ? "tcp" : "ws";
    const streamSettings = {
      network: vmessNet,
      security: vmessOptions.tls ? "tls" : "none"
    };
    if (vmessNet === "ws") {
      const wsSettings = {
        path: vmessOptions.path?.trim() || "/vmess"
      };
      if (vmessOptions.host?.trim()) {
        wsSettings.headers = { Host: vmessOptions.host.trim() };
      }
      streamSettings.wsSettings = wsSettings;
    }
    inbounds.push({
      tag: "vmess",
      listen: "0.0.0.0",
      port: vmessOptions.port,
      protocol: "vmess",
      settings: {
        clients: vmessClients
      },
      streamSettings,
      sniffing: {
        enabled: true,
        destOverride: ["http", "tls", "quic"],
        routeOnly: true
      }
    });
  }
  if (trojanOptions?.enabled && trojanOptions.port > 0) {
    const trojanClients = eligibleUsers.filter((u) => Boolean(u.trojanPassword)).map((u) => ({
      password: u.trojanPassword,
      email: u.name,
      level: 0
    }));
    inbounds.push({
      tag: "trojan-tls",
      listen: "0.0.0.0",
      port: trojanOptions.port,
      protocol: "trojan",
      settings: {
        clients: trojanClients
      },
      streamSettings: {
        network: "tcp",
        security: "tls",
        tlsSettings: {
          serverName: trojanOptions.sni || settings.sni,
          alpn: ["h2", "http/1.1"],
          allowInsecure: Boolean(trojanOptions.allowInsecure)
        }
      },
      sniffing: {
        enabled: true,
        destOverride: ["http", "tls", "quic"],
        routeOnly: true
      }
    });
  }
  const routingCfg = {
    ...defaultRoutingSettings(),
    ...settings.routing || {},
    customRules: Array.isArray(settings.routing?.customRules) ? settings.routing.customRules : []
  };
  const warpCfg = {
    ...defaultWarpSettings(),
    ...settings.warp || {}
  };
  const warpActive = Boolean(
    warpCfg.enabled && warpCfg.privateKey.trim() && warpCfg.publicKey.trim() && warpCfg.endpoint.trim()
  );
  const outbounds = [
    {
      tag: "direct",
      protocol: "freedom",
      settings: {
        domainStrategy: "UseIPv4"
      }
    },
    {
      tag: "block",
      protocol: "blackhole"
    }
  ];
  if (warpActive) {
    outbounds.push({
      tag: "warp",
      protocol: "wireguard",
      settings: {
        secretKey: warpCfg.privateKey.trim(),
        address: warpCfg.addresses.length > 0 ? warpCfg.addresses : ["172.16.0.2/32"],
        peers: [
          {
            publicKey: warpCfg.publicKey.trim(),
            endpoint: warpCfg.endpoint.trim()
          }
        ],
        mtu: warpCfg.mtu || 1280
      }
    });
  }
  const routingRules = [
    {
      type: "field",
      inboundTag: ["api"],
      outboundTag: "api"
    }
  ];
  if (routingCfg.blockBitTorrent) {
    routingRules.push({
      type: "field",
      protocol: ["bittorrent"],
      outboundTag: "block"
    });
  }
  if (routingCfg.blockPrivateIp) {
    routingRules.push({
      type: "field",
      ip: ["geoip:private"],
      outboundTag: "block"
    });
  }
  if (routingCfg.blockAds) {
    routingRules.push({
      type: "field",
      domain: ["geosite:category-ads-all"],
      outboundTag: "block"
    });
  }
  if (routingCfg.blockQuic) {
    routingRules.push({
      type: "field",
      network: "udp",
      port: "443",
      outboundTag: "block"
    });
  }
  for (const rule of routingCfg.customRules) {
    if (!rule.enabled || !Array.isArray(rule.values) || rule.values.length === 0) continue;
    const targetTag = rule.outboundTag === "warp" && !warpActive ? "direct" : rule.outboundTag;
    const cleanValues = rule.values.map((v) => v.trim()).filter(Boolean);
    if (cleanValues.length === 0) continue;
    if (rule.matchType === "domain") {
      routingRules.push({ type: "field", domain: cleanValues, outboundTag: targetTag });
    } else if (rule.matchType === "ip") {
      routingRules.push({ type: "field", ip: cleanValues, outboundTag: targetTag });
    } else if (rule.matchType === "protocol") {
      routingRules.push({ type: "field", protocol: cleanValues, outboundTag: targetTag });
    }
  }
  if (routingCfg.directRu) {
    routingRules.push({
      type: "field",
      domain: ["geosite:category-ru"],
      outboundTag: "direct"
    });
    routingRules.push({
      type: "field",
      ip: ["geoip:ru"],
      outboundTag: "direct"
    });
  }
  return {
    log: {
      loglevel: settings.xrayLogLevel || "warning",
      access: "/var/log/xray/access.log",
      error: "/var/log/xray/error.log"
    },
    stats: {},
    api: {
      tag: "api",
      services: ["StatsService", "HandlerService"]
    },
    policy: {
      levels: {
        "0": {
          statsUserUplink: true,
          statsUserDownlink: true,
          statsUserOnline: true
        }
      },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true
      }
    },
    inbounds,
    outbounds,
    routing: {
      domainStrategy: "IPIfNonMatch",
      rules: routingRules
    }
  };
}
function validateXrayConfig(configObj) {
  const errors = [];
  if (!configObj || typeof configObj !== "object") {
    return { valid: false, mode: "schema", output: "Config must be a JSON object.", errors: ["Invalid JSON root"] };
  }
  const cfg = configObj;
  const inbounds = Array.isArray(cfg.inbounds) ? cfg.inbounds : null;
  const outbounds = Array.isArray(cfg.outbounds) ? cfg.outbounds : null;
  if (!inbounds || inbounds.length === 0) {
    errors.push("At least one inbound must be configured.");
  }
  if (!outbounds || outbounds.length === 0) {
    errors.push("At least one outbound must be configured.");
  }
  const vlessInbound = inbounds?.find((ib) => ib.protocol === "vless");
  if (!vlessInbound) {
    errors.push("Missing VLESS inbound block.");
  } else {
    const port = Number(vlessInbound.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push(`Invalid inbound port: ${String(vlessInbound.port)}.`);
    }
    const settings = vlessInbound.settings;
    const clients = Array.isArray(settings?.clients) ? settings.clients : [];
    const seenUuids = /* @__PURE__ */ new Set();
    for (const client of clients) {
      const id = String(client.id || "");
      if (!UUID_RE.test(id)) {
        errors.push(`Client "${String(client.email || "unknown")}" has an invalid UUID.`);
      }
      if (seenUuids.has(id)) {
        errors.push(`Duplicate client UUID detected: ${id}.`);
      }
      seenUuids.add(id);
    }
    const streamSettings = vlessInbound.streamSettings;
    const reality = streamSettings?.realitySettings;
    if (streamSettings?.security !== "reality" || !reality) {
      errors.push('VLESS inbound must configure streamSettings.security = "reality".');
    } else {
      const priv = String(reality.privateKey || "");
      if (!BASE64URL_32_RE.test(priv)) {
        errors.push("realitySettings.privateKey must be a valid base64url 32-byte X25519 key.");
      }
      const names = Array.isArray(reality.serverNames) ? reality.serverNames : [];
      if (names.length === 0 || names.some((n) => typeof n !== "string" || !n.trim())) {
        errors.push("realitySettings.serverNames must include at least one valid domain.");
      }
      const sids = Array.isArray(reality.shortIds) ? reality.shortIds : [];
      for (const sid of sids) {
        if (typeof sid !== "string" || !HEX_SHORT_ID_RE.test(sid)) {
          errors.push(`Invalid reality shortId: "${String(sid)}" (expected 0-16 hex characters).`);
        }
      }
      if (typeof reality.dest !== "string" || !reality.dest.includes(":")) {
        errors.push("realitySettings.dest must use host:port format.");
      }
    }
  }
  const serialized = JSON.stringify(configObj, null, 2);
  const { available } = detectXrayBinary();
  if (available && errors.length === 0) {
    const tmpFile = path.join(os.tmpdir(), `xray-test-${crypto.randomBytes(6).toString("hex")}.json`);
    try {
      fs.writeFileSync(tmpFile, serialized, { mode: 384 });
      const out = execFileSync(getXrayBinaryPath(), ["run", "-test", "-config", tmpFile], {
        encoding: "utf8",
        timeout: 6e3,
        stdio: ["ignore", "pipe", "pipe"]
      });
      return {
        valid: true,
        mode: "binary",
        output: out.trim() || "Configuration OK.",
        errors: []
      };
    } catch (err) {
      const msg = err && typeof err === "object" && "stderr" in err ? String(err.stderr || err.stdout || "") : err instanceof Error ? err.message : "xray run -test failed";
      return {
        valid: false,
        mode: "binary",
        output: msg.trim(),
        errors: [msg.trim() || "xray run -test failed"]
      };
    } finally {
      try {
        if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
      } catch {
      }
    }
  }
  const clientCount = vlessInbound?.settings?.clients?.length ?? 0;
  return {
    valid: errors.length === 0,
    mode: "schema",
    output: errors.length === 0 ? `Schema validation passed (${clientCount} active client${clientCount === 1 ? "" : "s"}, Reality settings OK). Note: xray binary is not installed in this preview container; on Ubuntu VPS this runs \`xray run -test\`.` : `Validation failed with ${errors.length} error(s).`,
    errors
  };
}
function sha256Hex(content) {
  return crypto.createHash("sha256").update(content).digest("hex");
}
function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

// server/crypto.ts
import crypto2 from "node:crypto";
var PREFIX = "enc:v1:";
var ALGORITHM = "aes-256-gcm";
var ephemeralFallbackKey = null;
var warnedMissingKey = false;
function isEncryptionEnvConfigured() {
  return Boolean(process.env.ENCRYPTION_KEY && process.env.ENCRYPTION_KEY.trim().length > 0);
}
function getKey() {
  const envKey = process.env.ENCRYPTION_KEY?.trim();
  if (envKey) {
    return crypto2.createHash("sha256").update(envKey, "utf8").digest();
  }
  if (!ephemeralFallbackKey) {
    ephemeralFallbackKey = crypto2.randomBytes(32);
    if (!warnedMissingKey) {
      warnedMissingKey = true;
      console.warn(
        "[security] ENCRYPTION_KEY is not set. Using an ephemeral in-memory key for this session. Set ENCRYPTION_KEY in .env for persistent encryption across restarts."
      );
    }
  }
  return ephemeralFallbackKey;
}
function encryptSecret(plaintext) {
  if (!plaintext) return "";
  if (plaintext.startsWith(PREFIX)) return plaintext;
  const key = getKey();
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${PREFIX}${iv.toString("base64url")}.${authTag.toString("base64url")}.${encrypted.toString("base64url")}`;
}
function decryptSecret(stored) {
  if (!stored) return "";
  if (!stored.startsWith(PREFIX)) {
    return stored;
  }
  try {
    const body = stored.slice(PREFIX.length);
    const [ivB64, tagB64, dataB64] = body.split(".");
    if (!ivB64 || !tagB64 || !dataB64) return "";
    const key = getKey();
    const iv = Buffer.from(ivB64, "base64url");
    const authTag = Buffer.from(tagB64, "base64url");
    const ciphertext = Buffer.from(dataB64, "base64url");
    const decipher = crypto2.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString("utf8");
  } catch {
    return "";
  }
}
function maskSecret(value) {
  if (!value) return "Not set";
  if (value.startsWith(PREFIX)) {
    return "Encrypted (AES-256-GCM)";
  }
  if (value.length <= 10) return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  return `${value.slice(0, 6)}\u2022\u2022\u2022\u2022\u2022\u2022${value.slice(-4)}`;
}
function generateStrongPassword(length = 18) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
  const bytes = crypto2.randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}
var BACKUP_PREFIX = "enc:bak:v1:";
function getBackupKeySource() {
  if (process.env.BACKUP_ENCRYPTION_KEY?.trim()) return "BACKUP_ENCRYPTION_KEY";
  if (process.env.ENCRYPTION_KEY?.trim()) return "ENCRYPTION_KEY";
  return "ephemeral";
}
function isBackupEncryptionEnvConfigured() {
  return getBackupKeySource() !== "ephemeral";
}
function getBackupKey(overrideKey) {
  if (overrideKey && overrideKey.trim().length > 0) {
    return crypto2.createHash("sha256").update(overrideKey.trim(), "utf8").digest();
  }
  const envBackupKey = process.env.BACKUP_ENCRYPTION_KEY?.trim();
  if (envBackupKey) {
    return crypto2.createHash("sha256").update(envBackupKey, "utf8").digest();
  }
  return getKey();
}
function encryptBackupPayload(plaintext, overrideKey) {
  const key = getBackupKey(overrideKey);
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${BACKUP_PREFIX}${iv.toString("base64url")}.${authTag.toString("base64url")}.${encrypted.toString("base64url")}`;
}
function decryptBackupPayload(envelope, overrideKey) {
  if (!envelope || !envelope.startsWith(BACKUP_PREFIX)) {
    throw new Error("Invalid backup envelope format.");
  }
  const body = envelope.slice(BACKUP_PREFIX.length);
  const parts = body.split(".");
  if (parts.length !== 3) {
    throw new Error("Corrupted backup envelope structure.");
  }
  const [ivB64, tagB64, dataB64] = parts;
  const key = getBackupKey(overrideKey);
  const iv = Buffer.from(ivB64, "base64url");
  const authTag = Buffer.from(tagB64, "base64url");
  const ciphertext = Buffer.from(dataB64, "base64url");
  const decipher = crypto2.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString("utf8");
}
function redactSecrets(input) {
  if (!input) return "";
  let out = String(input);
  const envSecrets = [
    process.env.ENCRYPTION_KEY,
    process.env.BACKUP_ENCRYPTION_KEY,
    process.env.SESSION_SECRET,
    process.env.ADMIN_PASSWORD,
    process.env.BACKUP_S3_SECRET_KEY,
    process.env.BACKUP_S3_ACCESS_KEY
  ];
  for (const s of envSecrets) {
    if (s && s.trim().length >= 6) {
      out = out.split(s.trim()).join("[REDACTED]");
    }
  }
  out = out.replace(/enc:(?:bak:)?v1:[A-Za-z0-9_.-]+/g, "[ENCRYPTED_BLOB]").replace(/("privateKey"\s*:\s*")[^"]+(")/gi, "$1[REDACTED]$2").replace(/("password"\s*:\s*")[^"]+(")/gi, "$1[REDACTED]$2");
  return out;
}

// server/nodeUriParser.ts
var VALID_HOST_RE = /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?)$/;
var COUNTRY_CODE_RE = /(?:^|[\s|()[\]{}.,:;/_-])([A-Z]{2})(?:$|[\s|()[\]{}.,:;/_-])/;
function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
function decodeBase64Flexible(input) {
  const cleaned = input.trim().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = cleaned.length % 4 === 0 ? cleaned : cleaned + "=".repeat(4 - cleaned.length % 4);
  return Buffer.from(padded, "base64").toString("utf8");
}
function isProbablyBase64(value) {
  if (!value || value.length < 4) return false;
  return /^[A-Za-z0-9+/=_-]+$/.test(value);
}
function encodeBase64Std(value) {
  return Buffer.from(value, "utf8").toString("base64");
}
function encodeBase64Url(value) {
  return Buffer.from(value, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function extractCountryFromRemark(remark) {
  if (!remark) return "UN";
  const chars = Array.from(remark);
  for (let i = 0; i < chars.length - 1; i++) {
    const c1 = chars[i].codePointAt(0);
    const c2 = chars[i + 1].codePointAt(0);
    if (c1 !== void 0 && c2 !== void 0 && c1 >= 127462 && c1 <= 127487 && c2 >= 127462 && c2 <= 127487) {
      const a = String.fromCharCode(65 + (c1 - 127462));
      const b = String.fromCharCode(65 + (c2 - 127462));
      return `${a}${b}`;
    }
  }
  const lower = remark.toLowerCase();
  const map = [
    ["united states", "US"],
    ["usa", "US"],
    ["\u0441\u0448\u0430", "US"],
    ["\u0430\u043C\u0435\u0440\u0438\u043A", "US"],
    ["germany", "DE"],
    ["\u0433\u0435\u0440\u043C\u0430\u043D", "DE"],
    ["frankfurt", "DE"],
    ["netherlands", "NL"],
    ["\u043D\u0438\u0434\u0435\u0440\u043B\u0430\u043D\u0434", "NL"],
    ["\u0433\u043E\u043B\u043B\u0430\u043D", "NL"],
    ["amsterdam", "NL"],
    ["finland", "FI"],
    ["\u0444\u0438\u043D\u043B\u044F\u043D\u0434", "FI"],
    ["helsinki", "FI"],
    ["sweden", "SE"],
    ["\u0448\u0432\u0435\u0446\u0438", "SE"],
    ["stockholm", "SE"],
    ["france", "FR"],
    ["\u0444\u0440\u0430\u043D\u0446", "FR"],
    ["paris", "FR"],
    ["united kingdom", "GB"],
    ["england", "GB"],
    ["\u0432\u0435\u043B\u0438\u043A\u043E\u0431\u0440\u0438\u0442", "GB"],
    ["london", "GB"],
    ["poland", "PL"],
    ["\u043F\u043E\u043B\u044C\u0448", "PL"],
    ["warsaw", "PL"],
    ["turkey", "TR"],
    ["\u0442\u0443\u0440\u0446\u0438", "TR"],
    ["istanbul", "TR"],
    ["kazakhstan", "KZ"],
    ["\u043A\u0430\u0437\u0430\u0445\u0441\u0442", "KZ"],
    ["russia", "RU"],
    ["\u0440\u043E\u0441\u0441\u0438", "RU"],
    ["moscow", "RU"],
    ["japan", "JP"],
    ["\u044F\u043F\u043E\u043D", "JP"],
    ["tokyo", "JP"],
    ["singapore", "SG"],
    ["\u0441\u0438\u043D\u0433\u0430\u043F\u0443\u0440", "SG"],
    ["canada", "CA"],
    ["\u043A\u0430\u043D\u0430\u0434", "CA"],
    ["switzerland", "CH"],
    ["\u0448\u0432\u0435\u0439\u0446\u0430\u0440", "CH"],
    ["austria", "AT"],
    ["\u0430\u0432\u0441\u0442\u0440\u0438", "AT"],
    ["estonia", "EE"],
    ["\u044D\u0441\u0442\u043E\u043D\u0438", "EE"],
    ["latvia", "LV"],
    ["\u043B\u0430\u0442\u0432\u0438", "LV"],
    ["lithuania", "LT"],
    ["\u043B\u0438\u0442\u0432", "LT"],
    ["ukraine", "UA"],
    ["\u0443\u043A\u0440\u0430\u0438\u043D", "UA"],
    ["spain", "ES"],
    ["\u0438\u0441\u043F\u0430\u043D", "ES"],
    ["italy", "IT"],
    ["\u0438\u0442\u0430\u043B", "IT"],
    ["hong kong", "HK"],
    ["\u0433\u043E\u043D\u043A\u043E\u043D\u0433", "HK"],
    ["korea", "KR"],
    ["\u043A\u043E\u0440\u0435", "KR"],
    ["india", "IN"],
    ["\u0438\u043D\u0434\u0438", "IN"],
    ["brazil", "BR"],
    ["\u0431\u0440\u0430\u0437\u0438\u043B", "BR"],
    ["australia", "AU"],
    ["\u0430\u0432\u0441\u0442\u0440\u0430\u043B", "AU"],
    ["uae", "AE"],
    ["dubai", "AE"],
    ["\u043E\u0430\u044D", "AE"],
    ["ireland", "IE"],
    ["\u0438\u0440\u043B\u0430\u043D\u0434", "IE"],
    ["norway", "NO"],
    ["\u043D\u043E\u0440\u0432\u0435\u0433", "NO"],
    ["denmark", "DK"],
    ["\u0434\u0430\u043D\u0438", "DK"],
    ["czech", "CZ"],
    ["\u0447\u0435\u0445\u0438", "CZ"],
    ["romania", "RO"],
    ["\u0440\u0443\u043C\u044B\u043D", "RO"],
    ["bulgaria", "BG"],
    ["\u0431\u043E\u043B\u0433\u0430\u0440", "BG"],
    ["moldova", "MD"],
    ["\u043C\u043E\u043B\u0434\u043E\u0432", "MD"],
    ["georgia", "GE"],
    ["\u0433\u0440\u0443\u0437\u0438", "GE"],
    ["armenia", "AM"],
    ["\u0430\u0440\u043C\u0435\u043D\u0438", "AM"],
    ["israel", "IL"],
    ["\u0438\u0437\u0440\u0430\u0438\u043B", "IL"]
  ];
  for (const [needle, code] of map) {
    if (lower.includes(needle)) return code;
  }
  const ignored = /* @__PURE__ */ new Set(["SS", "WS", "GR", "PC", "IP", "V2", "V4", "V5", "V6", "WG", "H2", "TX", "RX", "OK", "ON", "ID", "NO"]);
  const match = remark.match(COUNTRY_CODE_RE);
  if (match && match[1] && !ignored.has(match[1])) {
    return match[1];
  }
  return "UN";
}
function splitFragment(input) {
  const idx = input.indexOf("#");
  if (idx === -1) return { body: input, fragment: "" };
  return {
    body: input.slice(0, idx),
    fragment: safeDecodeURIComponent(input.slice(idx + 1)).trim()
  };
}
function splitQuery(input) {
  const idx = input.indexOf("?");
  if (idx === -1) return { body: input, params: {} };
  const params = {};
  const qs = input.slice(idx + 1);
  for (const part of qs.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq === -1) {
      params[safeDecodeURIComponent(part)] = "";
    } else {
      params[safeDecodeURIComponent(part.slice(0, eq))] = safeDecodeURIComponent(part.slice(eq + 1));
    }
  }
  return { body: input.slice(0, idx), params };
}
function parseHostPort(hostPort, defaultPort) {
  const trimmed = hostPort.trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  let host = "";
  let portStr = "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) return null;
    host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (rest.startsWith(":")) {
      portStr = rest.slice(1);
    } else if (rest.length > 0) {
      return null;
    }
  } else {
    const lastColon = trimmed.lastIndexOf(":");
    if (lastColon === -1) {
      host = trimmed;
    } else {
      host = trimmed.slice(0, lastColon);
      portStr = trimmed.slice(lastColon + 1);
    }
  }
  host = host.trim();
  if (!host || !VALID_HOST_RE.test(host) && !host.includes(":")) return null;
  let port = defaultPort ?? 0;
  if (portStr) {
    if (!/^\d+$/.test(portStr)) return null;
    port = Number(portStr);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}
function formatHostForUri2(host) {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}
var KNOWN_SS_CIPHERS = /* @__PURE__ */ new Set([
  "aes-128-gcm",
  "aes-192-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "chacha20-poly1305",
  "xchacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
  "aes-128-cfb",
  "aes-192-cfb",
  "aes-256-cfb",
  "aes-128-ctr",
  "aes-192-ctr",
  "aes-256-ctr",
  "rc4-md5",
  "none"
]);
function normalizeSsCipher(cipher) {
  const c = cipher.trim().toLowerCase();
  if (c === "chacha20-poly1305") return "chacha20-ietf-poly1305";
  return c;
}
function parseShadowsocksUri(raw) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice("ss://".length));
  const { body, params } = splitQuery(withoutHash);
  let userinfo = "";
  let hostPort = "";
  const atIdx = body.lastIndexOf("@");
  if (atIdx !== -1) {
    userinfo = body.slice(0, atIdx);
    hostPort = body.slice(atIdx + 1);
  } else {
    if (!isProbablyBase64(body)) {
      return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 ss://: \u043E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442 @host:port" };
    }
    const decoded = decodeBase64Flexible(body);
    const decodedAt = decoded.lastIndexOf("@");
    if (decodedAt === -1) {
      return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 ss:// (legacy base64)" };
    }
    userinfo = decoded.slice(0, decodedAt);
    hostPort = decoded.slice(decodedAt + 1);
  }
  const cleanHostPort = hostPort.replace(/\/+$/, "");
  const hp = parseHostPort(cleanHostPort);
  if (!hp) {
    return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 ss://" };
  }
  let cipher = "";
  let password = "";
  const rawUserinfo = safeDecodeURIComponent(userinfo);
  const directColon = rawUserinfo.indexOf(":");
  if (directColon !== -1 && KNOWN_SS_CIPHERS.has(rawUserinfo.slice(0, directColon).trim().toLowerCase())) {
    cipher = rawUserinfo.slice(0, directColon).trim().toLowerCase();
    password = rawUserinfo.slice(directColon + 1);
  } else if (isProbablyBase64(userinfo)) {
    const decodedUser = decodeBase64Flexible(userinfo);
    const decodedColon = decodedUser.indexOf(":");
    if (decodedColon !== -1) {
      cipher = decodedUser.slice(0, decodedColon).trim().toLowerCase();
      password = decodedUser.slice(decodedColon + 1);
    }
  }
  if (!cipher && directColon !== -1) {
    cipher = rawUserinfo.slice(0, directColon).trim().toLowerCase();
    password = rawUserinfo.slice(directColon + 1);
  }
  if (!cipher || !password) {
    return { error: "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0438\u0437\u0432\u043B\u0435\u0447\u044C \u0448\u0438\u0444\u0440 \u0438 \u043F\u0430\u0440\u043E\u043B\u044C \u0438\u0437 \u0441\u0441\u044B\u043B\u043A\u0438 ss://" };
  }
  const name = fragment || `SS ${hp.host}:${hp.port}`;
  const countryCode = extractCountryFromRemark(name);
  return {
    raw,
    scheme: "ss",
    protocol: "shadowsocks",
    name,
    countryCode,
    host: hp.host,
    port: hp.port,
    cipher,
    password,
    plugin: params.plugin || void 0,
    params: Object.keys(params).length ? params : void 0
  };
}
function parseVlessUri(raw) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice("vless://".length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 vless://: \u043E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442 @host:port" };
  const uuid = safeDecodeURIComponent(body.slice(0, atIdx)).trim();
  const hp = parseHostPort(body.slice(atIdx + 1));
  if (!uuid) return { error: "\u041E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442 UUID \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 vless://" };
  if (!hp) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 vless://" };
  const security = (params.security || "none").toLowerCase();
  const network = (params.type || "tcp").toLowerCase();
  const name = fragment || `VLESS ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: "vless",
    protocol: "vless-reality",
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    uuid,
    security,
    network,
    sni: params.sni || params.servername || void 0,
    hostHeader: params.host || void 0,
    path: params.path || void 0,
    serviceName: params.serviceName || void 0,
    publicKey: params.pbk || void 0,
    shortId: params.sid || void 0,
    fingerprint: params.fp || void 0,
    flow: params.flow || void 0,
    alpn: params.alpn || void 0,
    allowInsecure: params.allowInsecure === "1" || params.allowInsecure === "true" || params.insecure === "1",
    params: Object.keys(params).length ? params : void 0
  };
}
function parseVmessUri(raw) {
  const b64 = raw.slice("vmess://".length).trim();
  if (!b64) return { error: "\u041F\u0443\u0441\u0442\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 vmess://" };
  let obj;
  try {
    obj = JSON.parse(decodeBase64Flexible(b64));
  } catch {
    return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 JSON \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 vmess://" };
  }
  const host = String(obj.add || "").trim();
  const port = Number(obj.port);
  const uuid = String(obj.id || "").trim();
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !uuid) {
    return { error: "\u0412 \u0441\u0441\u044B\u043B\u043A\u0435 vmess:// \u043E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u044E\u0442 \u043E\u0431\u044F\u0437\u0430\u0442\u0435\u043B\u044C\u043D\u044B\u0435 \u043F\u043E\u043B\u044F add/port/id" };
  }
  const name = String(obj.ps || `VMess ${host}:${port}`).trim();
  const tls = String(obj.tls || "").toLowerCase() === "tls";
  return {
    raw,
    scheme: "vmess",
    protocol: "vmess",
    name,
    countryCode: extractCountryFromRemark(name),
    host,
    port,
    uuid,
    cipher: String(obj.scy || "auto"),
    aid: Number(obj.aid || 0) || 0,
    network: String(obj.net || "tcp").toLowerCase(),
    tls,
    security: tls ? "tls" : "none",
    sni: String(obj.sni || "") || void 0,
    hostHeader: String(obj.host || "") || void 0,
    path: String(obj.path || "") || void 0,
    fingerprint: String(obj.fp || "") || void 0,
    alpn: String(obj.alpn || "") || void 0,
    vmessJson: obj
  };
}
function parseTrojanUri(raw) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice("trojan://".length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 trojan://" };
  const password = safeDecodeURIComponent(body.slice(0, atIdx));
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!password || !hp) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u043F\u0430\u0440\u043E\u043B\u044C, \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 trojan://" };
  const name = fragment || `Trojan ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: "trojan",
    protocol: "trojan",
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password,
    security: (params.security || "tls").toLowerCase(),
    network: (params.type || "tcp").toLowerCase(),
    sni: params.sni || params.peer || hp.host,
    hostHeader: params.host || void 0,
    path: params.path || void 0,
    serviceName: params.serviceName || void 0,
    fingerprint: params.fp || void 0,
    alpn: params.alpn || void 0,
    allowInsecure: params.allowInsecure === "1" || params.allowInsecure === "true" || params.insecure === "1",
    params: Object.keys(params).length ? params : void 0
  };
}
function parseHysteria2Uri(raw, schemePrefix) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(schemePrefix.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 hysteria2://" };
  const password = safeDecodeURIComponent(body.slice(0, atIdx));
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!password || !hp) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u043F\u0430\u0440\u043E\u043B\u044C, \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 hysteria2://" };
  const name = fragment || `Hysteria2 ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: "hysteria2",
    protocol: "hysteria2",
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password,
    sni: params.sni || hp.host,
    alpn: params.alpn || void 0,
    obfs: params.obfs || void 0,
    obfsPassword: params["obfs-password"] || void 0,
    allowInsecure: params.insecure === "1" || params.insecure === "true" || params.allowInsecure === "1",
    params: Object.keys(params).length ? params : void 0
  };
}
function parseTuicUri(raw) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice("tuic://".length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 tuic://" };
  const auth = safeDecodeURIComponent(body.slice(0, atIdx));
  const colonIdx = auth.indexOf(":");
  const uuid = (colonIdx === -1 ? auth : auth.slice(0, colonIdx)).trim();
  const password = colonIdx === -1 ? "" : auth.slice(colonIdx + 1);
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!uuid || !hp) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 UUID, \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 tuic://" };
  const name = fragment || `TUIC ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: "tuic",
    protocol: "tuic",
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    uuid,
    password,
    sni: params.sni || hp.host,
    alpn: params.alpn || "h3",
    congestionControl: params.congestion_control || "bbr",
    udpRelayMode: params.udp_relay_mode || "native",
    allowInsecure: params.allow_insecure === "1" || params.allowInsecure === "1" || params.insecure === "1",
    params: Object.keys(params).length ? params : void 0
  };
}
function parseWireguardUri(raw, prefix) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(prefix.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u0430\u044F \u0441\u0441\u044B\u043B\u043A\u0430 wireguard://" };
  const privateKey = safeDecodeURIComponent(body.slice(0, atIdx)).trim();
  const hp = parseHostPort(body.slice(atIdx + 1), 51820);
  if (!privateKey || !hp) return { error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u043A\u043B\u044E\u0447, \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 wireguard://" };
  const name = fragment || `WireGuard ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: "wireguard",
    protocol: "wireguard",
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password: privateKey,
    publicKey: params.publickey || params.publicKey || void 0,
    presharedKey: params.presharedkey || params.presharedKey || void 0,
    address: params.address || "10.66.66.2/32",
    dns: params.dns || "1.1.1.1",
    mtu: params.mtu ? Number(params.mtu) || 1280 : 1280,
    reserved: params.reserved || void 0,
    params: Object.keys(params).length ? params : void 0
  };
}
function parseProxyUri(raw, scheme, prefix, defaultPort, tls) {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(prefix.length));
  const { body, params } = splitQuery(withoutHash);
  let username = "";
  let password = "";
  let hostPort = body;
  const atIdx = body.lastIndexOf("@");
  if (atIdx !== -1) {
    const authRaw = body.slice(0, atIdx);
    hostPort = body.slice(atIdx + 1);
    const decodedAuth = safeDecodeURIComponent(authRaw);
    if (decodedAuth.includes(":")) {
      const ci = decodedAuth.indexOf(":");
      username = decodedAuth.slice(0, ci);
      password = decodedAuth.slice(ci + 1);
    } else if (isProbablyBase64(authRaw)) {
      const b64Auth = decodeBase64Flexible(authRaw);
      const ci = b64Auth.indexOf(":");
      if (ci !== -1) {
        username = b64Auth.slice(0, ci);
        password = b64Auth.slice(ci + 1);
      } else {
        username = decodedAuth;
      }
    } else {
      username = decodedAuth;
    }
  }
  const hp = parseHostPort(hostPort, defaultPort);
  if (!hp) return { error: `\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442 \u0432 \u0441\u0441\u044B\u043B\u043A\u0435 ${prefix}` };
  const label = scheme === "socks" ? "SOCKS5" : tls ? "HTTPS" : "HTTP";
  const name = fragment || `${label} ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme,
    protocol: scheme,
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    username: username || void 0,
    password: password || void 0,
    tls,
    security: tls ? "tls" : "none",
    params: Object.keys(params).length ? params : void 0
  };
}
function parseNodeUri(input) {
  const raw = input.trim();
  if (!raw) return { error: "\u041F\u0443\u0441\u0442\u0430\u044F \u0441\u0442\u0440\u043E\u043A\u0430" };
  const lower = raw.toLowerCase();
  if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("file:")) {
    return { error: "\u041D\u0435\u0434\u043E\u043F\u0443\u0441\u0442\u0438\u043C\u0430\u044F \u0441\u0445\u0435\u043C\u0430 \u0441\u0441\u044B\u043B\u043A\u0438" };
  }
  if (lower.startsWith("ss://")) return parseShadowsocksUri(raw);
  if (lower.startsWith("vless://")) return parseVlessUri(raw);
  if (lower.startsWith("vmess://")) return parseVmessUri(raw);
  if (lower.startsWith("trojan://")) return parseTrojanUri(raw);
  if (lower.startsWith("hysteria2://")) return parseHysteria2Uri(raw, "hysteria2://");
  if (lower.startsWith("hy2://")) return parseHysteria2Uri(raw, "hy2://");
  if (lower.startsWith("tuic://")) return parseTuicUri(raw);
  if (lower.startsWith("wireguard://")) return parseWireguardUri(raw, "wireguard://");
  if (lower.startsWith("wg://")) return parseWireguardUri(raw, "wg://");
  if (lower.startsWith("socks5://")) return parseProxyUri(raw, "socks", "socks5://", 1080, false);
  if (lower.startsWith("socks://")) return parseProxyUri(raw, "socks", "socks://", 1080, false);
  if (lower.startsWith("https://")) return parseProxyUri(raw, "http", "https://", 443, true);
  if (lower.startsWith("http://")) return parseProxyUri(raw, "http", "http://", 8080, false);
  return {
    error: "\u041D\u0435\u043F\u043E\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u0435\u043C\u044B\u0439 \u043F\u0440\u043E\u0442\u043E\u043A\u043E\u043B. \u041F\u043E\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u044E\u0442\u0441\u044F: ss://, vless://, vmess://, trojan://, hysteria2://, hy2://, tuic://, wireguard://, socks5://, http://, https://"
  };
}
function parseManyNodeUris(text) {
  const parsed = [];
  const errors = [];
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    const result = parseNodeUri(trimmed);
    if ("error" in result) {
      errors.push({ line: i + 1, input: trimmed.slice(0, 80), error: result.error });
    } else {
      parsed.push(result);
    }
  }
  return { parsed, errors };
}
function formatExternalNodeUri(node, tagOverride) {
  const tag = (tagOverride || node.name || `${node.protocol} ${node.host}:${node.port}`).trim();
  const encTag = encodeURIComponent(tag);
  if (node.scheme === "ss") {
    const cipher = node.cipher || "aes-256-gcm";
    const password = node.password || "";
    const userinfo = encodeBase64Url(`${cipher}:${password}`);
    const query = node.plugin ? `/?plugin=${encodeURIComponent(node.plugin)}` : "";
    return `ss://${userinfo}@${formatHostForUri2(node.host)}:${node.port}${query}#${encTag}`;
  }
  if (node.scheme === "vmess") {
    const base2 = node.vmessJson ? { ...node.vmessJson, ps: tag } : {
      v: "2",
      ps: tag,
      add: node.host,
      port: String(node.port),
      id: node.uuid || "",
      aid: String(node.aid || 0),
      scy: node.cipher || "auto",
      net: node.network || "tcp",
      type: "none",
      host: node.hostHeader || "",
      path: node.path || "",
      tls: node.tls ? "tls" : "",
      sni: node.sni || ""
    };
    return `vmess://${encodeBase64Std(JSON.stringify(base2))}`;
  }
  const hashIdx = node.raw.indexOf("#");
  const base = hashIdx === -1 ? node.raw : node.raw.slice(0, hashIdx);
  return `${base}#${encTag}`;
}
function parsedNodeToClashProxy(node, nameOverride) {
  const name = (nameOverride || node.name || `${node.protocol}-${node.host}`).trim();
  if (node.scheme === "ss") {
    const proxy2 = {
      name,
      type: "ss",
      server: node.host,
      port: node.port,
      cipher: normalizeSsCipher(node.cipher || "aes-256-gcm"),
      password: node.password || "",
      udp: true
    };
    return proxy2;
  }
  if (node.scheme === "vless") {
    const proxy2 = {
      name,
      type: "vless",
      server: node.host,
      port: node.port,
      uuid: node.uuid || "",
      udp: true,
      tls: node.security === "tls" || node.security === "reality",
      network: node.network || "tcp"
    };
    if (node.flow) proxy2.flow = node.flow;
    if (node.sni) proxy2.servername = node.sni;
    if (node.fingerprint) proxy2["client-fingerprint"] = node.fingerprint;
    if (node.allowInsecure) proxy2["skip-cert-verify"] = true;
    if (node.security === "reality" && node.publicKey) {
      proxy2["reality-opts"] = {
        "public-key": node.publicKey,
        "short-id": node.shortId || ""
      };
    }
    if (node.network === "ws") {
      proxy2["ws-opts"] = {
        path: node.path || "/",
        ...node.hostHeader ? { headers: { Host: node.hostHeader } } : {}
      };
    }
    if (node.network === "grpc" && node.serviceName) {
      proxy2["grpc-opts"] = { "grpc-service-name": node.serviceName };
    }
    return proxy2;
  }
  if (node.scheme === "vmess") {
    const proxy2 = {
      name,
      type: "vmess",
      server: node.host,
      port: node.port,
      uuid: node.uuid || "",
      alterId: node.aid || 0,
      cipher: node.cipher || "auto",
      udp: true,
      tls: Boolean(node.tls),
      network: node.network || "tcp"
    };
    if (node.sni) proxy2.servername = node.sni;
    if (node.network === "ws") {
      proxy2["ws-opts"] = {
        path: node.path || "/",
        ...node.hostHeader ? { headers: { Host: node.hostHeader } } : {}
      };
    }
    return proxy2;
  }
  if (node.scheme === "trojan") {
    const proxy2 = {
      name,
      type: "trojan",
      server: node.host,
      port: node.port,
      password: node.password || "",
      sni: node.sni || node.host,
      udp: true,
      "skip-cert-verify": Boolean(node.allowInsecure)
    };
    if (node.network && node.network !== "tcp") proxy2.network = node.network;
    if (node.alpn) proxy2.alpn = node.alpn.split(",").map((s) => s.trim()).filter(Boolean);
    return proxy2;
  }
  if (node.scheme === "hysteria2") {
    const proxy2 = {
      name,
      type: "hysteria2",
      server: node.host,
      port: node.port,
      password: node.password || "",
      sni: node.sni || node.host,
      "skip-cert-verify": Boolean(node.allowInsecure)
    };
    if (node.obfs) proxy2.obfs = node.obfs;
    if (node.obfsPassword) proxy2["obfs-password"] = node.obfsPassword;
    return proxy2;
  }
  if (node.scheme === "tuic") {
    return {
      name,
      type: "tuic",
      server: node.host,
      port: node.port,
      uuid: node.uuid || "",
      password: node.password || "",
      sni: node.sni || node.host,
      "congestion-controller": node.congestionControl || "bbr",
      "udp-relay-mode": node.udpRelayMode || "native",
      "skip-cert-verify": Boolean(node.allowInsecure),
      alpn: (node.alpn || "h3").split(",").map((s) => s.trim()).filter(Boolean)
    };
  }
  if (node.scheme === "wireguard") {
    const addr = (node.address || "10.66.66.2/32").split(",")[0].trim();
    const proxy2 = {
      name,
      type: "wireguard",
      server: node.host,
      port: node.port,
      ip: addr.split("/")[0],
      "private-key": node.password || "",
      "public-key": node.publicKey || "",
      udp: true,
      mtu: node.mtu || 1280
    };
    if (node.presharedKey) proxy2["preshared-key"] = node.presharedKey;
    return proxy2;
  }
  if (node.scheme === "socks") {
    const proxy2 = {
      name,
      type: "socks5",
      server: node.host,
      port: node.port,
      udp: true
    };
    if (node.username) proxy2.username = node.username;
    if (node.password) proxy2.password = node.password;
    return proxy2;
  }
  const proxy = {
    name,
    type: "http",
    server: node.host,
    port: node.port,
    tls: Boolean(node.tls)
  };
  if (node.username) proxy.username = node.username;
  if (node.password) proxy.password = node.password;
  return proxy;
}
function parsedNodeToSingboxOutbound(node, tagOverride) {
  const tag = (tagOverride || node.name || `${node.protocol}-${node.host}`).trim();
  if (node.scheme === "ss") {
    return {
      type: "shadowsocks",
      tag,
      server: node.host,
      server_port: node.port,
      method: normalizeSsCipher(node.cipher || "aes-256-gcm"),
      password: node.password || ""
    };
  }
  if (node.scheme === "vless") {
    const out2 = {
      type: "vless",
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || ""
    };
    if (node.flow) out2.flow = node.flow;
    if (node.security === "tls" || node.security === "reality") {
      const tls = {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure)
      };
      if (node.fingerprint) tls.utls = { enabled: true, fingerprint: node.fingerprint };
      if (node.security === "reality" && node.publicKey) {
        tls.reality = {
          enabled: true,
          public_key: node.publicKey,
          short_id: node.shortId || ""
        };
      }
      out2.tls = tls;
    }
    if (node.network === "ws") {
      out2.transport = {
        type: "ws",
        path: node.path || "/",
        ...node.hostHeader ? { headers: { Host: node.hostHeader } } : {}
      };
    } else if (node.network === "grpc" && node.serviceName) {
      out2.transport = { type: "grpc", service_name: node.serviceName };
    }
    return out2;
  }
  if (node.scheme === "vmess") {
    const out2 = {
      type: "vmess",
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || "",
      security: node.cipher || "auto",
      alter_id: node.aid || 0
    };
    if (node.tls) {
      out2.tls = { enabled: true, server_name: node.sni || node.host };
    }
    if (node.network === "ws") {
      out2.transport = {
        type: "ws",
        path: node.path || "/",
        ...node.hostHeader ? { headers: { Host: node.hostHeader } } : {}
      };
    }
    return out2;
  }
  if (node.scheme === "trojan") {
    return {
      type: "trojan",
      tag,
      server: node.host,
      server_port: node.port,
      password: node.password || "",
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure)
      }
    };
  }
  if (node.scheme === "hysteria2") {
    const out2 = {
      type: "hysteria2",
      tag,
      server: node.host,
      server_port: node.port,
      password: node.password || "",
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure)
      }
    };
    if (node.obfs) {
      out2.obfs = { type: node.obfs, password: node.obfsPassword || "" };
    }
    return out2;
  }
  if (node.scheme === "tuic") {
    return {
      type: "tuic",
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || "",
      password: node.password || "",
      congestion_control: node.congestionControl || "bbr",
      udp_relay_mode: node.udpRelayMode || "native",
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure),
        alpn: (node.alpn || "h3").split(",").map((s) => s.trim()).filter(Boolean)
      }
    };
  }
  if (node.scheme === "wireguard") {
    const out2 = {
      type: "wireguard",
      tag,
      server: node.host,
      server_port: node.port,
      local_address: (node.address || "10.66.66.2/32").split(",").map((s) => s.trim()).filter(Boolean),
      private_key: node.password || "",
      peer_public_key: node.publicKey || "",
      mtu: node.mtu || 1280
    };
    if (node.presharedKey) out2.pre_shared_key = node.presharedKey;
    return out2;
  }
  if (node.scheme === "socks") {
    const out2 = {
      type: "socks",
      tag,
      server: node.host,
      server_port: node.port,
      version: "5"
    };
    if (node.username) out2.username = node.username;
    if (node.password) out2.password = node.password;
    return out2;
  }
  const out = {
    type: "http",
    tag,
    server: node.host,
    server_port: node.port
  };
  if (node.username) out.username = node.username;
  if (node.password) out.password = node.password;
  if (node.tls) out.tls = { enabled: true, server_name: node.sni || node.host };
  return out;
}

// server/serverProbe.ts
import fs2 from "node:fs";
import net from "node:net";
import os2 from "node:os";
var prevCpuInfo = os2.cpus();
function sampleHostCpuPercent() {
  const current = os2.cpus();
  let idleDiff = 0;
  let totalDiff = 0;
  for (let i = 0; i < Math.min(current.length, prevCpuInfo.length); i++) {
    const prev = prevCpuInfo[i].times;
    const curr = current[i].times;
    const prevTotal = prev.user + prev.nice + prev.sys + prev.idle + prev.irq;
    const currTotal = curr.user + curr.nice + curr.sys + curr.idle + curr.irq;
    idleDiff += curr.idle - prev.idle;
    totalDiff += currTotal - prevTotal;
  }
  prevCpuInfo = current;
  if (totalDiff <= 0) {
    const load = os2.loadavg()[0] || 0;
    return Math.min(100, Math.max(0, Number((load / Math.max(1, current.length) * 100).toFixed(1))));
  }
  const usage = (totalDiff - idleDiff) / totalDiff * 100;
  return Math.min(100, Math.max(0, Number(usage.toFixed(1))));
}
function getLocalHostMetrics(dataDir) {
  const totalMem = os2.totalmem();
  const freeMem = os2.freemem();
  const usedMem = Math.max(0, totalMem - freeMem);
  const load = os2.loadavg();
  let diskPercent = null;
  if (typeof fs2.statfsSync === "function") {
    try {
      const st = fs2.statfsSync(dataDir);
      const total = Number(st.blocks) * Number(st.bsize);
      const avail = Number(st.bavail) * Number(st.bsize);
      if (total > 0) {
        diskPercent = Number(Math.max(0, Math.min(100, (total - avail) / total * 100)).toFixed(1));
      }
    } catch {
      diskPercent = null;
    }
  }
  return {
    cpuPercent: sampleHostCpuPercent(),
    ramPercent: Number((usedMem / Math.max(1, totalMem) * 100).toFixed(1)),
    ramUsedBytes: usedMem,
    ramTotalBytes: totalMem,
    diskPercent,
    loadAvg1m: Number((load[0] || 0).toFixed(2)),
    loadAvg5m: Number((load[1] || 0).toFixed(2)),
    uptimeSeconds: Math.floor(os2.uptime())
  };
}
function isPlaceholderHost(address) {
  const host = address.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "example.com" || host.endsWith(".example.com") || host === "example.org" || host.endsWith(".example.org") || host === "example.net" || host.endsWith(".example.net") || host.endsWith(".invalid")) {
    return true;
  }
  return false;
}
function isBlockedMetadataUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return true;
    const h = parsed.hostname.toLowerCase();
    if (h === "169.254.169.254" || h === "metadata.google.internal" || h === "metadata.goog") {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}
function isLocalAddress(address) {
  const host = address.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const selfName = os2.hostname().toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || Boolean(selfName) && host === selfName;
}
function probeTcpPort(host, port, timeoutMs = 2500) {
  const cleanHost = host.trim().replace(/^\[|\]$/g, "");
  if (!cleanHost || !Number.isFinite(port) || port < 1 || port > 65535) {
    return Promise.resolve({ reachable: false, latencyMs: null, error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0430\u0434\u0440\u0435\u0441 \u0438\u043B\u0438 \u043F\u043E\u0440\u0442" });
  }
  if (isPlaceholderHost(cleanHost)) {
    return Promise.resolve({
      reachable: false,
      latencyMs: null,
      error: "\u0423\u043A\u0430\u0437\u0430\u043D \u0442\u0435\u0441\u0442\u043E\u0432\u044B\u0439 \u0434\u043E\u043C\u0435\u043D example.com \u2014 \u0437\u0430\u043C\u0435\u043D\u0438\u0442\u0435 \u043D\u0430 IP/\u0434\u043E\u043C\u0435\u043D \u0432\u0430\u0448\u0435\u0433\u043E VPS"
    });
  }
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => {
      finish({ reachable: true, latencyMs: Math.max(1, Date.now() - start) });
    });
    socket.once("timeout", () => {
      finish({ reachable: false, latencyMs: null, error: `\u0422\u0430\u0439\u043C\u0430\u0443\u0442 TCP (${timeoutMs} \u043C\u0441)` });
    });
    socket.once("error", (err) => {
      finish({ reachable: false, latencyMs: null, error: err.message || "TCP \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D" });
    });
    try {
      socket.connect(Math.floor(port), cleanHost);
    } catch (err) {
      finish({
        reachable: false,
        latencyMs: null,
        error: err instanceof Error ? err.message : "\u041E\u0448\u0438\u0431\u043A\u0430 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u0438\u044F"
      });
    }
  });
}
function finitePercentOrNull(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  if (value < 0 || value > 100) return null;
  return Number(value.toFixed(1));
}
async function probeRemoteAgent(endpointUrl, bearerToken, timeoutMs = 3500) {
  const cleanBase = endpointUrl.trim().replace(/\/+$/, "");
  if (!cleanBase) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: "Endpoint \u0430\u0433\u0435\u043D\u0442\u0430 \u043D\u0435 \u0443\u043A\u0430\u0437\u0430\u043D"
    };
  }
  if (isBlockedMetadataUrl(cleanBase)) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: "\u041D\u0435\u0434\u043E\u043F\u0443\u0441\u0442\u0438\u043C\u044B\u0439 URL \u0430\u0433\u0435\u043D\u0442\u0430"
    };
  }
  let parsedHost = "";
  try {
    parsedHost = new URL(cleanBase).hostname;
  } catch {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 URL \u0430\u0433\u0435\u043D\u0442\u0430"
    };
  }
  if (isPlaceholderHost(parsedHost)) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: "\u0422\u0435\u0441\u0442\u043E\u0432\u044B\u0439 endpoint example.com \u2014 \u0443\u043A\u0430\u0436\u0438\u0442\u0435 \u0440\u0435\u0430\u043B\u044C\u043D\u044B\u0439 URL \u0430\u0433\u0435\u043D\u0442\u0430 VPS"
    };
  }
  const targetUrl = cleanBase.endsWith("/health") ? cleanBase : `${cleanBase}/health`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = Date.now();
  try {
    const headers = { Accept: "application/json" };
    if (bearerToken && bearerToken.trim() && !bearerToken.includes("placeholder")) {
      headers.Authorization = `Bearer ${bearerToken.trim()}`;
    }
    const res = await fetch(targetUrl, {
      method: "GET",
      headers,
      signal: controller.signal
    });
    const latencyMs = Math.max(1, Date.now() - start);
    if (!res.ok) {
      return {
        ok: false,
        cpuPercent: null,
        ramPercent: null,
        diskPercent: null,
        xrayRunning: null,
        latencyMs,
        error: `\u0410\u0433\u0435\u043D\u0442 \u043E\u0442\u0432\u0435\u0442\u0438\u043B HTTP ${res.status}`
      };
    }
    const data = await res.json();
    const cpuPercent = finitePercentOrNull(data.cpuPercent) ?? finitePercentOrNull(data.cpu_percent) ?? finitePercentOrNull(data.cpu);
    const ramPercent = finitePercentOrNull(data.ramPercent) ?? finitePercentOrNull(data.ram_percent) ?? finitePercentOrNull(data.memoryPercent) ?? finitePercentOrNull(data.ram);
    const diskPercent = finitePercentOrNull(data.diskPercent) ?? finitePercentOrNull(data.disk_percent) ?? finitePercentOrNull(data.disk);
    const xrayRunning = typeof data.xrayRunning === "boolean" ? data.xrayRunning : typeof data.xray_running === "boolean" ? data.xray_running : null;
    return {
      ok: true,
      cpuPercent,
      ramPercent,
      diskPercent,
      xrayRunning,
      latencyMs
    };
  } catch (err) {
    const msg = err instanceof Error && err.name === "AbortError" ? `\u0422\u0430\u0439\u043C\u0430\u0443\u0442 \u0430\u0433\u0435\u043D\u0442\u0430 (${timeoutMs} \u043C\u0441)` : err instanceof Error ? err.message : "\u041E\u0448\u0438\u0431\u043A\u0430 \u0437\u0430\u043F\u0440\u043E\u0441\u0430 \u043A \u0430\u0433\u0435\u043D\u0442\u0443";
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: msg
    };
  } finally {
    clearTimeout(timer);
  }
}

// server/store.ts
var IS_SERVERLESS = process.env.NETLIFY === "true" || process.env.SERVERLESS === "true" || Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);
function resolveDataDir(env = process.env) {
  const custom = env.PANEL_DATA_DIR?.trim() || env.DATA_DIR?.trim();
  if (custom) return path2.resolve(custom);
  const serverless = env.NETLIFY === "true" || env.SERVERLESS === "true" || Boolean(env.AWS_LAMBDA_FUNCTION_NAME);
  if (serverless) {
    return path2.join(os3.tmpdir(), "vpn-panel-data");
  }
  return path2.resolve(process.cwd(), "data");
}
var DATA_DIR = resolveDataDir();
var DB_FILE = path2.join(DATA_DIR, "panel-db.json");
var SESSIONS_FILE = path2.join(DATA_DIR, "sessions.json");
var XRAY_CONFIG_PATH = path2.resolve(process.env.XRAY_CONFIG_PATH || path2.join(DATA_DIR, "xray", "config.json"));
var XRAY_BACKUP_DIR = path2.resolve(process.env.XRAY_BACKUP_DIR || path2.join(DATA_DIR, "xray", "backups"));
var XRAY_LOG_PATH = path2.resolve(process.env.XRAY_LOG_PATH || path2.join(DATA_DIR, "xray", "access.log"));
var SESSION_TTL_MS = 1e3 * 60 * 60 * 24 * 7;
var RATE_LIMIT_WINDOW_MS = 1e3 * 60 * 15;
var RATE_LIMIT_MAX_ATTEMPTS = 5;
var failedLoginAttempts = /* @__PURE__ */ new Map();
var sessions = [];
var dbState = null;
var lastDbMtimeMs = 0;
var lastDbSize = 0;
var persistHook = null;
function ensureDirs() {
  fs3.mkdirSync(DATA_DIR, { recursive: true });
  fs3.mkdirSync(path2.dirname(XRAY_CONFIG_PATH), { recursive: true });
  fs3.mkdirSync(XRAY_BACKUP_DIR, { recursive: true });
  fs3.mkdirSync(path2.dirname(XRAY_LOG_PATH), { recursive: true });
}
function atomicWriteJson(targetPath, data) {
  ensureDirs();
  const dir = path2.dirname(targetPath);
  const tmpPath = path2.join(dir, `.${path2.basename(targetPath)}.${crypto3.randomBytes(4).toString("hex")}.tmp`);
  const payload = JSON.stringify(data, null, 2);
  const fd = fs3.openSync(tmpPath, "w", 384);
  try {
    fs3.writeFileSync(fd, payload, "utf8");
    fs3.fsyncSync(fd);
  } finally {
    fs3.closeSync(fd);
  }
  fs3.renameSync(tmpPath, targetPath);
  try {
    const dirFd = fs3.openSync(dir, "r");
    try {
      fs3.fsyncSync(dirFd);
    } finally {
      fs3.closeSync(dirFd);
    }
  } catch {
  }
}
function recordDbFileStat() {
  try {
    const stat = fs3.statSync(DB_FILE);
    lastDbMtimeMs = stat.mtimeMs;
    lastDbSize = stat.size;
  } catch {
    lastDbMtimeMs = 0;
    lastDbSize = 0;
  }
}
function getPaths() {
  return {
    dataDir: DATA_DIR,
    configPath: XRAY_CONFIG_PATH,
    backupDir: XRAY_BACKUP_DIR,
    logPath: XRAY_LOG_PATH
  };
}
function buildSubscriptionRecord(user, existing) {
  return {
    id: existing?.id || crypto3.randomUUID(),
    userId: user.id,
    tokenHash: sha256Hex(user.subToken),
    tokenPreview: `${user.subToken.slice(0, 6)}\u2022\u2022\u2022\u2022${user.subToken.slice(-4)}`,
    revoked: existing?.revoked ?? false,
    lastFetchedAt: existing?.lastFetchedAt ?? null,
    lastUserAgent: existing?.lastUserAgent ?? null,
    fetchCount: existing?.fetchCount ?? 0,
    rotatedAt: existing?.rotatedAt ?? null,
    devices: Array.isArray(existing?.devices) ? existing.devices : []
  };
}
function serverToPanelSettings(srv, base) {
  return {
    ...base,
    serverAddress: srv.address,
    port: srv.port,
    sni: srv.sni,
    serverNames: srv.serverNames,
    dest: srv.dest,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    privateKey: decryptSecret(srv.privateKeyEncrypted),
    shortIds: srv.shortIds,
    statsApiPort: srv.statsApiPort
  };
}
function serverToSsOptions(srv) {
  return {
    enabled: Boolean(srv.ssEnabled),
    port: srv.ssPort || 8388,
    cipher: srv.ssCipher || "2022-blake3-aes-256-gcm",
    serverKey: srv.ssServerKeyEncrypted ? decryptSecret(srv.ssServerKeyEncrypted) : ""
  };
}
function serverToVmessOptions(srv) {
  return {
    enabled: Boolean(srv.vmessEnabled),
    port: srv.vmessPort || 10086,
    network: srv.vmessNetwork === "tcp" ? "tcp" : "ws",
    security: srv.vmessSecurity || "auto",
    path: srv.vmessPath || "/vmess",
    host: srv.vmessHost || srv.sni || "",
    tls: Boolean(srv.vmessTls)
  };
}
function serverToTrojanOptions(srv) {
  return {
    enabled: Boolean(srv.trojanEnabled),
    port: srv.trojanPort || 8444,
    sni: srv.trojanSni || srv.sni || "",
    allowInsecure: Boolean(srv.trojanAllowInsecure)
  };
}
function serverToSubTarget(srv) {
  let externalNode;
  if (srv.nodeMode === "external" && srv.externalUriEncrypted) {
    try {
      const rawUri = decryptSecret(srv.externalUriEncrypted);
      const parsed = parseNodeUri(rawUri);
      if (!("error" in parsed)) {
        externalNode = parsed;
      }
    } catch {
      externalNode = void 0;
    }
  }
  return {
    id: srv.id,
    name: srv.name,
    country: srv.country,
    address: srv.address,
    port: srv.port,
    sni: srv.sni,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    shortIds: srv.shortIds,
    nodeMode: srv.nodeMode || "managed",
    externalNode,
    ssEnabled: Boolean(srv.ssEnabled),
    ssPort: srv.ssPort || 8388,
    ssCipher: srv.ssCipher || "2022-blake3-aes-256-gcm",
    ssServerKey: srv.ssServerKeyEncrypted ? decryptSecret(srv.ssServerKeyEncrypted) : "",
    hy2Enabled: Boolean(srv.hy2Enabled),
    hy2Port: srv.hy2Port || 8443,
    hy2Sni: srv.hy2Sni || srv.sni,
    hy2Insecure: Boolean(srv.hy2Insecure),
    hy2ObfsPassword: srv.hy2ObfsPasswordEncrypted ? decryptSecret(srv.hy2ObfsPasswordEncrypted) : "",
    vmessEnabled: Boolean(srv.vmessEnabled),
    vmessPort: srv.vmessPort || 10086,
    vmessNetwork: srv.vmessNetwork === "tcp" ? "tcp" : "ws",
    vmessSecurity: srv.vmessSecurity || "auto",
    vmessPath: srv.vmessPath || "/vmess",
    vmessHost: srv.vmessHost || srv.sni || "",
    vmessTls: Boolean(srv.vmessTls),
    trojanEnabled: Boolean(srv.trojanEnabled),
    trojanPort: srv.trojanPort || 8444,
    trojanSni: srv.trojanSni || srv.sni || "",
    trojanAllowInsecure: Boolean(srv.trojanAllowInsecure)
  };
}
function createInitialState() {
  const now = /* @__PURE__ */ new Date();
  const nowIso = now.toISOString();
  const keypair = generateRealityKeypair();
  const shortId = generateShortId(8);
  const settings = {
    serverAddress: "",
    port: 443,
    sni: "www.microsoft.com",
    serverNames: ["www.microsoft.com"],
    dest: "www.microsoft.com:443",
    fingerprint: "chrome",
    flow: "xtls-rprx-vision",
    networkType: "tcp",
    publicKey: keypair.publicKey,
    privateKey: keypair.privateKey,
    shortIds: [shortId],
    statsApiPort: 10085,
    statsIntervalSeconds: Number(process.env.STATS_INTERVAL_SECONDS || 180),
    panelPublicUrl: process.env.PANEL_PUBLIC_URL?.trim() || "",
    xrayLogLevel: "warning",
    subProfileTitle: "Xray Reality VPN",
    subUpdateIntervalHours: 6,
    subSupportUrl: "",
    subWebPageUrl: "",
    subAnnounceText: "",
    happRoutingPreset: "balanced-ru",
    happEnableFragment: true,
    hideUnreachableInSub: false,
    subRemarkTemplate: "",
    routing: defaultRoutingSettings(),
    warp: defaultWarpSettings()
  };
  const ownerAdmin = {
    id: "adm-owner",
    username: process.env.ADMIN_USERNAME?.trim() || "admin",
    passwordHash: null,
    passwordSalt: null,
    role: "owner",
    enabled: true,
    mustChangePassword: false,
    canManageAllUsers: true,
    permissions: defaultAdminPermissions("owner"),
    maxUsers: null,
    maxTotalTrafficGb: null,
    allowedServerIds: [],
    allowedProtocols: [...ALL_PROTOCOLS],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastLoginAt: null
  };
  return {
    schemaVersion: 5,
    admin: {
      username: ownerAdmin.username,
      passwordHash: null,
      passwordSalt: null,
      updatedAt: null
    },
    admins: [ownerAdmin],
    servers: [],
    subSources: [],
    squads: [],
    plans: [],
    invites: [],
    webhooks: [],
    webhookDeliveries: [],
    announcements: [],
    subProfiles: [],
    settings: {
      ...settings,
      branding: {
        accentPreset: "mint",
        logoGlyph: "V",
        footerText: "",
        showStatusLink: true
      },
      maintenanceMode: false,
      maintenanceMessage: "",
      automation: {
        expiringWarningDays: 7,
        trafficAlertPercent: 85,
        autoDisableUnreachableNodes: false,
        lastRunAt: null
      },
      welcomeMessageTemplate: "\u041F\u0440\u0438\u0432\u0435\u0442, {name}! \u0422\u0432\u043E\u0439 VPN \u0433\u043E\u0442\u043E\u0432.\n\u0422\u0430\u0440\u0438\u0444: {limit} \xB7 \u0434\u043E {expires}\n\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430: {sub_url}\n\u041E\u0442\u043A\u0440\u044B\u0442\u044C \u0432 Happ: {happ_url}"
    },
    users: [],
    userServerTraffic: {},
    subscriptions: [],
    appliedConfigJson: "",
    appliedConfigByServer: {},
    lastAppliedAt: null,
    lastAppliedByServer: {},
    statsLastSyncedAt: nowIso,
    backups: [],
    fullBackups: [],
    audits: [
      {
        id: crypto3.randomUUID(),
        timestamp: nowIso,
        actor: "system",
        actorAdminId: null,
        actorRole: "system",
        action: "panel.initialized",
        target: "xray-panel",
        objectType: "system",
        objectId: "bootstrap",
        detail: "Clean database initialized without demo servers or clients",
        ip: "127.0.0.1",
        outcome: "success"
      }
    ],
    trafficSeries: [],
    logs: []
  };
}
function migrateLegacyDb(state) {
  let dirty = false;
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  if (!Array.isArray(state.admins) || state.admins.length === 0) {
    state.admins = [
      {
        id: "adm-owner",
        username: state.admin?.username || process.env.ADMIN_USERNAME?.trim() || "admin",
        passwordHash: state.admin?.passwordHash || null,
        passwordSalt: state.admin?.passwordSalt || null,
        role: "owner",
        enabled: true,
        mustChangePassword: false,
        canManageAllUsers: true,
        permissions: defaultAdminPermissions("owner"),
        maxUsers: null,
        maxTotalTrafficGb: null,
        allowedServerIds: [],
        allowedProtocols: [...ALL_PROTOCOLS],
        createdAt: state.admin?.updatedAt || nowIso,
        updatedAt: nowIso,
        lastLoginAt: null
      }
    ];
    dirty = true;
  }
  for (const adm of state.admins) {
    if (!adm.permissions) {
      adm.permissions = defaultAdminPermissions(adm.role);
      dirty = true;
    } else {
      const defaults = defaultAdminPermissions(adm.role);
      for (const key of Object.keys(defaults)) {
        if (typeof adm.permissions[key] !== "boolean") {
          adm.permissions[key] = defaults[key];
          dirty = true;
        }
      }
    }
    if (adm.role === "owner" && adm.allowedProtocols.length < ALL_PROTOCOLS.length) {
      adm.allowedProtocols = [...ALL_PROTOCOLS];
      dirty = true;
    }
  }
  const owner = state.admins.find((a) => a.role === "owner") || state.admins[0];
  if (!Array.isArray(state.servers)) {
    state.servers = [];
    dirty = true;
  } else if (state.servers.length > 0) {
    for (const srv of state.servers) {
      if (srv.privateKeyEncrypted && !srv.privateKeyEncrypted.startsWith("enc:v1:")) {
        srv.privateKeyEncrypted = encryptSecret(srv.privateKeyEncrypted);
        dirty = true;
      }
      if (srv.credentialsEncrypted && !srv.credentialsEncrypted.startsWith("enc:v1:")) {
        srv.credentialsEncrypted = encryptSecret(srv.credentialsEncrypted);
        dirty = true;
      }
      if (srv.ssEnabled === void 0) {
        srv.ssEnabled = true;
        dirty = true;
      }
      if (!srv.ssPort) {
        srv.ssPort = 8388;
        dirty = true;
      }
      if (!srv.ssCipher) {
        srv.ssCipher = "2022-blake3-aes-256-gcm";
        dirty = true;
      }
      if (!srv.ssServerKeyEncrypted) {
        srv.ssServerKeyEncrypted = encryptSecret(generateShadowsocks2022Key(srv.ssCipher));
        dirty = true;
      }
      if (srv.hy2Enabled === void 0) {
        srv.hy2Enabled = true;
        dirty = true;
      }
      if (!srv.hy2Port) {
        srv.hy2Port = 8443;
        dirty = true;
      }
      if (!srv.hy2Sni) {
        srv.hy2Sni = srv.sni || "www.microsoft.com";
        dirty = true;
      }
      if (srv.hy2Insecure === void 0) {
        srv.hy2Insecure = false;
        dirty = true;
      }
      if (!srv.hy2ObfsPasswordEncrypted) {
        srv.hy2ObfsPasswordEncrypted = encryptSecret(generateHysteriaPassword(18));
        dirty = true;
      }
      if (srv.vmessEnabled === void 0) {
        srv.vmessEnabled = false;
        dirty = true;
      }
      if (!srv.vmessPort) {
        srv.vmessPort = 10086;
        dirty = true;
      }
      if (!srv.vmessNetwork) {
        srv.vmessNetwork = "ws";
        dirty = true;
      }
      if (!srv.vmessSecurity) {
        srv.vmessSecurity = "auto";
        dirty = true;
      }
      if (!srv.vmessPath) {
        srv.vmessPath = "/vmess";
        dirty = true;
      }
      if (srv.vmessHost === void 0) {
        srv.vmessHost = srv.sni || "";
        dirty = true;
      }
      if (srv.vmessTls === void 0) {
        srv.vmessTls = false;
        dirty = true;
      }
      if (srv.trojanEnabled === void 0) {
        srv.trojanEnabled = false;
        dirty = true;
      }
      if (!srv.trojanPort) {
        srv.trojanPort = 8444;
        dirty = true;
      }
      if (srv.trojanSni === void 0) {
        srv.trojanSni = srv.sni || "";
        dirty = true;
      }
      if (srv.trojanAllowInsecure === void 0) {
        srv.trojanAllowInsecure = false;
        dirty = true;
      }
      if (!srv.shareTrojanPassword) {
        srv.shareTrojanPassword = generateTrojanPassword(20);
        dirty = true;
      }
      if (!srv.shareToken) {
        srv.shareToken = crypto3.randomBytes(18).toString("base64url");
        dirty = true;
      }
      if (srv.shareEnabled === void 0) {
        srv.shareEnabled = true;
        dirty = true;
      }
      if (!srv.shareUuid) {
        srv.shareUuid = crypto3.randomUUID();
        dirty = true;
      }
      if (!srv.shareSsPassword) {
        srv.shareSsPassword = generateShadowsocks2022Key(srv.ssCipher || "2022-blake3-aes-256-gcm");
        dirty = true;
      }
      if (!srv.shareHy2Password) {
        srv.shareHy2Password = generateHysteriaPassword(18);
        dirty = true;
      }
      if (!srv.metricsSource) {
        srv.metricsSource = srv.isPrimary ? "local_host" : "unavailable";
        if (!srv.isPrimary && isPlaceholderHost(srv.address)) {
          srv.cpuPercent = null;
          srv.ramPercent = null;
          srv.diskPercent = null;
        }
        dirty = true;
      }
      if (srv.latencyMs === void 0) {
        srv.latencyMs = null;
        dirty = true;
      }
      if (srv.lastProbeError === void 0) {
        srv.lastProbeError = null;
        dirty = true;
      }
      if (srv.diskPercent === void 0) {
        srv.diskPercent = null;
        dirty = true;
      }
      if (srv.tlsCertExpiresAt === void 0) {
        srv.tlsCertExpiresAt = new Date(Date.now() + (srv.isPrimary ? 64 : 45) * 86400 * 1e3).toISOString();
        dirty = true;
      }
      if (srv.realityKeyRotatedAt === void 0) {
        srv.realityKeyRotatedAt = nowIso;
        dirty = true;
      }
      if (srv.realityKeyExpiresAt === void 0) {
        srv.realityKeyExpiresAt = new Date(Date.now() + (srv.isPrimary ? 72 : 58) * 86400 * 1e3).toISOString();
        dirty = true;
      }
    }
  }
  if (!state.settings.subProfileTitle) {
    state.settings.subProfileTitle = "Xray Reality VPN";
    dirty = true;
  }
  if (!state.settings.subUpdateIntervalHours) {
    state.settings.subUpdateIntervalHours = 6;
    dirty = true;
  }
  if (state.settings.subSupportUrl === void 0) {
    state.settings.subSupportUrl = "";
    dirty = true;
  }
  if (state.settings.subWebPageUrl === void 0) {
    state.settings.subWebPageUrl = "";
    dirty = true;
  }
  if (state.settings.subAnnounceText === void 0) {
    state.settings.subAnnounceText = "";
    dirty = true;
  }
  if (!state.settings.happRoutingPreset) {
    state.settings.happRoutingPreset = "balanced-ru";
    dirty = true;
  }
  if (state.settings.happEnableFragment === void 0) {
    state.settings.happEnableFragment = true;
    dirty = true;
  }
  if (state.settings.hideUnreachableInSub === void 0) {
    state.settings.hideUnreachableInSub = false;
    dirty = true;
  }
  if (state.settings.subRemarkTemplate === void 0) {
    state.settings.subRemarkTemplate = "";
    dirty = true;
  }
  if (!state.settings.routing) {
    state.settings.routing = defaultRoutingSettings();
    dirty = true;
  }
  if (!state.settings.warp) {
    state.settings.warp = defaultWarpSettings();
    dirty = true;
  }
  if (!Array.isArray(state.subSources)) {
    state.subSources = [];
    dirty = true;
  }
  if (!Array.isArray(state.squads)) {
    state.squads = [];
    dirty = true;
  }
  if (!Array.isArray(state.plans)) {
    state.plans = [];
    dirty = true;
  }
  if (!Array.isArray(state.invites)) {
    state.invites = [];
    dirty = true;
  }
  if (!Array.isArray(state.webhooks)) {
    state.webhooks = [];
    dirty = true;
  }
  if (!Array.isArray(state.webhookDeliveries)) {
    state.webhookDeliveries = [];
    dirty = true;
  }
  if (!Array.isArray(state.announcements)) {
    state.announcements = [];
    dirty = true;
  }
  if (!Array.isArray(state.subProfiles)) {
    state.subProfiles = [];
    dirty = true;
  }
  if (!state.settings.branding) {
    state.settings.branding = {
      accentPreset: "mint",
      logoGlyph: "V",
      footerText: "",
      showStatusLink: true
    };
    dirty = true;
  }
  if (state.settings.maintenanceMode === void 0) {
    state.settings.maintenanceMode = false;
    dirty = true;
  }
  if (state.settings.maintenanceMessage === void 0) {
    state.settings.maintenanceMessage = "";
    dirty = true;
  }
  if (!state.settings.automation) {
    state.settings.automation = {
      expiringWarningDays: 7,
      trafficAlertPercent: 85,
      autoDisableUnreachableNodes: false,
      lastRunAt: null
    };
    dirty = true;
  }
  if (state.settings.welcomeMessageTemplate === void 0) {
    state.settings.welcomeMessageTemplate = "\u041F\u0440\u0438\u0432\u0435\u0442, {name}! \u0422\u0432\u043E\u0439 VPN \u0433\u043E\u0442\u043E\u0432.\n\u0422\u0430\u0440\u0438\u0444: {limit} \xB7 \u0434\u043E {expires}\n\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430: {sub_url}\n\u041E\u0442\u043A\u0440\u044B\u0442\u044C \u0432 Happ: {happ_url}";
    dirty = true;
  }
  const primaryServer = state.servers.find((s) => s.isPrimary) || state.servers[0];
  for (const user of state.users) {
    if (!user.ownerAdminId) {
      user.ownerAdminId = owner.id;
      dirty = true;
    }
    if (!Array.isArray(user.allowedServerIds)) {
      user.allowedServerIds = primaryServer ? [primaryServer.id] : [];
      dirty = true;
    }
    if (!user.protocol) {
      user.protocol = "vless-reality";
      dirty = true;
    }
    if (!user.ssPassword) {
      user.ssPassword = generateShadowsocks2022Key("2022-blake3-aes-256-gcm");
      dirty = true;
    }
    if (!user.hy2Password) {
      user.hy2Password = generateHysteriaPassword(18);
      dirty = true;
    }
    if (!user.trojanPassword) {
      user.trojanPassword = generateTrojanPassword(20);
      dirty = true;
    }
    if (!user.trafficResetStrategy) {
      user.trafficResetStrategy = "no_reset";
      dirty = true;
    }
    if (user.lastTrafficResetAt === void 0) {
      user.lastTrafficResetAt = null;
      dirty = true;
    }
    if (!Array.isArray(user.squadIds)) {
      user.squadIds = [];
      dirty = true;
    }
    if (user.maxDevices === void 0) {
      user.maxDevices = null;
      dirty = true;
    }
    if (user.onHold === void 0) {
      user.onHold = false;
      dirty = true;
    }
    if (user.onHoldDays === void 0) {
      user.onHoldDays = null;
      dirty = true;
    }
  }
  if (!state.userServerTraffic || typeof state.userServerTraffic !== "object") {
    state.userServerTraffic = {};
    if (primaryServer) {
      for (const user of state.users) {
        const sid = user.allowedServerIds[0] || primaryServer.id;
        state.userServerTraffic[`${user.id}:${sid}`] = {
          uploadBytes: user.uploadBytes,
          downloadBytes: user.downloadBytes,
          updatedAt: nowIso
        };
      }
    }
    dirty = true;
  }
  if (!Array.isArray(state.subscriptions)) {
    state.subscriptions = [];
    dirty = true;
  }
  for (const user of state.users) {
    if (!state.subscriptions.some((s) => s.userId === user.id)) {
      state.subscriptions.push(buildSubscriptionRecord(user));
      dirty = true;
    }
  }
  for (const sub of state.subscriptions) {
    if (!Array.isArray(sub.devices)) {
      sub.devices = [];
      dirty = true;
    }
  }
  if (!state.appliedConfigByServer || typeof state.appliedConfigByServer !== "object") {
    state.appliedConfigByServer = {};
    if (primaryServer && state.appliedConfigJson) {
      state.appliedConfigByServer[primaryServer.id] = state.appliedConfigJson;
    }
    dirty = true;
  }
  if (!state.lastAppliedByServer || typeof state.lastAppliedByServer !== "object") {
    state.lastAppliedByServer = {};
    if (primaryServer && state.lastAppliedAt) {
      state.lastAppliedByServer[primaryServer.id] = state.lastAppliedAt;
    }
    dirty = true;
  }
  if (!Array.isArray(state.fullBackups)) {
    state.fullBackups = [];
    dirty = true;
  }
  if (state.schemaVersion !== 6) {
    state.schemaVersion = 6;
    dirty = true;
  }
  return dirty;
}
function loadDb() {
  ensureDirs();
  if (dbState) {
    if (fs3.existsSync(DB_FILE)) {
      try {
        const stat = fs3.statSync(DB_FILE);
        if (stat.mtimeMs !== lastDbMtimeMs || stat.size !== lastDbSize) {
          const parsed = JSON.parse(fs3.readFileSync(DB_FILE, "utf8"));
          const migrated = migrateLegacyDb(parsed);
          dbState = parsed;
          lastDbMtimeMs = stat.mtimeMs;
          lastDbSize = stat.size;
          if (migrated) saveDb();
          loadSessions();
        }
      } catch {
      }
    }
    return dbState;
  }
  if (fs3.existsSync(DB_FILE)) {
    try {
      const parsed = JSON.parse(fs3.readFileSync(DB_FILE, "utf8"));
      const migrated = migrateLegacyDb(parsed);
      dbState = parsed;
      recordDbFileStat();
      if (migrated) saveDb();
    } catch {
      try {
        const backupPath = path2.join(DATA_DIR, `panel-db.corrupt.${Date.now()}.json`);
        fs3.copyFileSync(DB_FILE, backupPath);
      } catch {
      }
      dbState = createInitialState();
      saveDb();
    }
  } else {
    dbState = createInitialState();
    saveDb();
    fs3.writeFileSync(XRAY_CONFIG_PATH, dbState.appliedConfigJson || "{}", { mode: 384 });
    if (dbState.backups.length > 0 && dbState.backups[0]) {
      fs3.writeFileSync(
        path2.join(XRAY_BACKUP_DIR, `${dbState.backups[0].id}.json`),
        dbState.backups[0].configJson,
        { mode: 384 }
      );
    }
  }
  loadSessions();
  return dbState;
}
function saveDb() {
  if (!dbState) return;
  atomicWriteJson(DB_FILE, dbState);
  recordDbFileStat();
  if (persistHook) {
    try {
      persistHook("panel-db.json", JSON.stringify(dbState, null, 2));
    } catch {
    }
  }
}
function replaceDbStateForRestore(restored, preserve) {
  const cloned = JSON.parse(JSON.stringify(restored));
  cloned.fullBackups = preserve.fullBackups;
  migrateLegacyDb(cloned);
  dbState = cloned;
  saveDb();
  return cloned;
}
function loadSessions() {
  if (fs3.existsSync(SESSIONS_FILE)) {
    try {
      const parsed = JSON.parse(fs3.readFileSync(SESSIONS_FILE, "utf8"));
      const now = Date.now();
      const db = loadDb();
      const validAdminById = new Map(db.admins.filter((a) => a.enabled).map((a) => [a.id, a]));
      const beforeLen = Array.isArray(parsed) ? parsed.length : 0;
      sessions = Array.isArray(parsed) ? parsed.filter(
        (s) => typeof s.tokenHash === "string" && typeof s.expiresAt === "number" && s.expiresAt > now && typeof s.adminId === "string" && validAdminById.has(s.adminId)
      ).map((s) => {
        const admin = validAdminById.get(s.adminId);
        return {
          tokenHash: s.tokenHash,
          adminId: admin.id,
          username: admin.username,
          role: admin.role,
          createdAt: s.createdAt || now,
          expiresAt: s.expiresAt,
          ip: s.ip || "unknown"
        };
      }) : [];
      if (sessions.length !== beforeLen) {
        saveSessions();
      }
    } catch {
      sessions = [];
    }
  }
}
function saveSessions() {
  atomicWriteJson(SESSIONS_FILE, sessions);
  if (persistHook) {
    try {
      persistHook("sessions.json", JSON.stringify(sessions, null, 2));
    } catch {
    }
  }
}
function hashPassword(password, saltHex) {
  const salt = saltHex || crypto3.randomBytes(16).toString("hex");
  const derived = crypto3.scryptSync(password, salt, 64).toString("hex");
  return { hash: derived, salt };
}
function verifyPassword(password, storedHash, storedSalt) {
  const derived = crypto3.scryptSync(password, storedSalt, 64);
  const expected = Buffer.from(storedHash, "hex");
  if (derived.length !== expected.length) return false;
  return crypto3.timingSafeEqual(derived, expected);
}
function isEnvPasswordConfigured() {
  return Boolean(process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.trim().length > 0);
}
function getOwnerAdmin() {
  const db = loadDb();
  return db.admins.find((a) => a.role === "owner") || db.admins[0];
}
function getAdminById(id) {
  const db = loadDb();
  return db.admins.find((a) => a.id === id);
}
function getAdminByUsername(username) {
  const db = loadDb();
  const target = username.trim().toLowerCase();
  return db.admins.find((a) => a.username.toLowerCase() === target);
}
function getAdminUsername() {
  const owner = getOwnerAdmin();
  return process.env.ADMIN_USERNAME?.trim() || owner.username || "admin";
}
function needsAdminSetup() {
  if (isEnvPasswordConfigured()) return false;
  const owner = getOwnerAdmin();
  return !owner.passwordHash || !owner.passwordSalt;
}
function authenticateAdmin(usernameInput, password) {
  const db = loadDb();
  const owner = getOwnerAdmin();
  const targetName = usernameInput?.trim() || owner.username;
  const envPass = process.env.ADMIN_PASSWORD?.trim();
  if (envPass && targetName.toLowerCase() === (process.env.ADMIN_USERNAME?.trim() || owner.username).toLowerCase()) {
    if (!owner.enabled) return null;
    const a = crypto3.createHash("sha256").update(password).digest();
    const b = crypto3.createHash("sha256").update(envPass).digest();
    if (crypto3.timingSafeEqual(a, b)) {
      return owner;
    }
    return null;
  }
  const candidate = db.admins.find((a) => a.username.toLowerCase() === targetName.toLowerCase());
  if (!candidate || !candidate.enabled || !candidate.passwordHash || !candidate.passwordSalt) {
    return null;
  }
  if (!verifyPassword(password, candidate.passwordHash, candidate.passwordSalt)) {
    return null;
  }
  return candidate;
}
function toSafeAdmin(admin) {
  const db = loadDb();
  const owned = db.users.filter((u) => u.ownerAdminId === admin.id);
  const totalTrafficBytes = owned.reduce((acc, u) => acc + u.uploadBytes + u.downloadBytes, 0);
  const basePerms = defaultAdminPermissions(admin.role);
  const perms = admin.role === "owner" ? basePerms : {
    ...basePerms,
    ...admin.permissions || {}
  };
  return {
    id: admin.id,
    username: admin.username,
    role: admin.role,
    enabled: admin.enabled,
    mustChangePassword: admin.mustChangePassword,
    canManageAllUsers: admin.role === "owner" ? true : admin.canManageAllUsers,
    permissions: perms,
    limits: {
      maxUsers: admin.role === "owner" ? null : admin.maxUsers,
      maxTotalTrafficGb: admin.role === "owner" ? null : admin.maxTotalTrafficGb,
      allowedServerIds: admin.role === "owner" ? db.servers.map((s) => s.id) : admin.allowedServerIds,
      allowedProtocols: admin.role === "owner" ? [...ALL_PROTOCOLS] : admin.allowedProtocols
    },
    createdAt: admin.createdAt,
    updatedAt: admin.updatedAt,
    lastLoginAt: admin.lastLoginAt,
    userCount: owned.length,
    totalTrafficBytes
  };
}
function getServerShareClient(srv) {
  const safeName = srv.name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || srv.id;
  return {
    id: `share-${srv.id}`,
    name: `node-${safeName}`,
    uuid: srv.shareUuid,
    subToken: srv.shareToken,
    enabled: Boolean(srv.enabled && srv.shareEnabled),
    trafficLimitGb: null,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: null,
    notes: `Auto share subscription client for server ${srv.name}`,
    ownerAdminId: "system",
    allowedServerIds: [srv.id],
    protocol: "vless-reality",
    ssPassword: srv.shareSsPassword,
    hy2Password: srv.shareHy2Password,
    trojanPassword: srv.shareTrojanPassword || "",
    maxDevices: null,
    onHold: false,
    onHoldDays: null,
    createdAt: srv.createdAt,
    updatedAt: srv.updatedAt,
    lastSeenAt: null,
    disabledReason: null
  };
}
function rotateServerShareCredentials(srv) {
  srv.shareToken = crypto3.randomBytes(18).toString("base64url");
  srv.shareUuid = crypto3.randomUUID();
  srv.shareSsPassword = generateShadowsocks2022Key(srv.ssCipher || "2022-blake3-aes-256-gcm");
  srv.shareHy2Password = generateHysteriaPassword(18);
  srv.shareTrojanPassword = generateTrojanPassword(20);
  srv.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  return srv;
}
function toSafeServer(srv, baseUrl = "") {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  const activeUserCount = db.users.filter(
    (u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now)
  ).length;
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const sharePreview = srv.shareToken ? `${srv.shareToken.slice(0, 6)}\u2022\u2022\u2022\u2022${srv.shareToken.slice(-4)}` : "";
  return {
    id: srv.id,
    name: srv.name,
    address: srv.address,
    country: srv.country,
    port: srv.port,
    endpointUrl: srv.endpointUrl,
    hasCredentials: Boolean(srv.credentialsEncrypted),
    sni: srv.sni,
    serverNames: srv.serverNames,
    dest: srv.dest,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    hasPrivateKey: Boolean(srv.privateKeyEncrypted),
    privateKeyPreview: maskSecret(srv.privateKeyEncrypted),
    shortIds: srv.shortIds,
    statsApiPort: srv.statsApiPort,
    maxUsers: srv.maxUsers,
    maxMonthlyTrafficGb: srv.maxMonthlyTrafficGb,
    monthlyUsedBytes: srv.monthlyUsedBytes,
    enabled: srv.enabled,
    isPrimary: srv.isPrimary,
    healthStatus: srv.healthStatus,
    xrayRunning: srv.xrayRunning,
    configValid: srv.configValid,
    cpuPercent: typeof srv.cpuPercent === "number" && Number.isFinite(srv.cpuPercent) ? srv.cpuPercent : null,
    ramPercent: typeof srv.ramPercent === "number" && Number.isFinite(srv.ramPercent) ? srv.ramPercent : null,
    metricsSource: srv.metricsSource || (srv.isPrimary ? "local_host" : "unavailable"),
    latencyMs: typeof srv.latencyMs === "number" && Number.isFinite(srv.latencyMs) ? srv.latencyMs : null,
    lastProbeError: srv.lastProbeError ?? null,
    lastCheckedAt: srv.lastCheckedAt,
    lastSyncedAt: srv.lastSyncedAt,
    activeUserCount,
    nodeMode: srv.nodeMode || "managed",
    externalProtocol: srv.externalProtocol ?? null,
    externalCipher: srv.externalCipher ?? null,
    sourceSubId: srv.sourceSubId ?? null,
    tags: Array.isArray(srv.tags) ? srv.tags : [],
    ssEnabled: Boolean(srv.ssEnabled),
    ssPort: srv.ssPort || 8388,
    ssCipher: srv.ssCipher || "2022-blake3-aes-256-gcm",
    hasSsServerKey: Boolean(srv.ssServerKeyEncrypted),
    hy2Enabled: Boolean(srv.hy2Enabled),
    hy2Port: srv.hy2Port || 8443,
    hy2Sni: srv.hy2Sni || srv.sni,
    hy2Insecure: Boolean(srv.hy2Insecure),
    hasHy2ObfsPassword: Boolean(srv.hy2ObfsPasswordEncrypted),
    vmessEnabled: Boolean(srv.vmessEnabled),
    vmessPort: srv.vmessPort || 10086,
    vmessNetwork: srv.vmessNetwork === "tcp" ? "tcp" : "ws",
    vmessSecurity: srv.vmessSecurity || "auto",
    vmessPath: srv.vmessPath || "/vmess",
    vmessHost: srv.vmessHost || srv.sni || "",
    vmessTls: Boolean(srv.vmessTls),
    trojanEnabled: Boolean(srv.trojanEnabled),
    trojanPort: srv.trojanPort || 8444,
    trojanSni: srv.trojanSni || srv.sni || "",
    trojanAllowInsecure: Boolean(srv.trojanAllowInsecure),
    shareEnabled: srv.shareEnabled !== false,
    shareTokenPreview: sharePreview,
    subscriptionUrl: cleanBase && srv.shareToken ? `${cleanBase}/api/sub/server/${srv.shareToken}` : `/api/sub/server/${srv.shareToken}`,
    subPageUrl: cleanBase && srv.shareToken ? `${cleanBase}/sub/server/${srv.shareToken}` : `/sub/server/${srv.shareToken}`,
    diskPercent: typeof srv.diskPercent === "number" && Number.isFinite(srv.diskPercent) ? srv.diskPercent : null,
    tlsCertExpiresAt: srv.tlsCertExpiresAt ?? null,
    realityKeyRotatedAt: srv.realityKeyRotatedAt ?? null,
    realityKeyExpiresAt: srv.realityKeyExpiresAt ?? null,
    createdAt: srv.createdAt,
    updatedAt: srv.updatedAt
  };
}
function getOrCreateSubscription(user) {
  const db = loadDb();
  let sub = db.subscriptions.find((s) => s.userId === user.id);
  if (!sub) {
    sub = buildSubscriptionRecord(user);
    db.subscriptions.push(sub);
    saveDb();
  }
  return sub;
}
function toSubscriptionInfo(sub, user, baseUrl) {
  const db = loadDb();
  const owner = db.admins.find((a) => a.id === user.ownerAdminId);
  const serverCount = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id)
  ).length;
  return {
    id: sub.id,
    userId: user.id,
    userName: user.name,
    ownerAdminId: user.ownerAdminId,
    ownerUsername: owner?.username || "admin",
    userStatus: !user.enabled ? isUserOverLimit(user) ? "over_limit" : isUserExpired(user) ? "expired" : "disabled" : isUserOverLimit(user) ? "over_limit" : isUserExpired(user) ? "expired" : "active",
    serverCount,
    maxDevices: user.maxDevices ?? null,
    deviceCount: Array.isArray(sub.devices) ? sub.devices.length : 0,
    devices: Array.isArray(sub.devices) ? [...sub.devices].sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt)) : [],
    tokenPreview: sub.tokenPreview,
    subscriptionUrl: `${baseUrl.replace(/\/+$/, "")}/api/sub/${user.subToken}`,
    revoked: sub.revoked,
    lastFetchedAt: sub.lastFetchedAt,
    lastUserAgent: sub.lastUserAgent,
    fetchCount: sub.fetchCount,
    rotatedAt: sub.rotatedAt
  };
}
function rotateUserSubscriptionToken(user) {
  const db = loadDb();
  user.subToken = crypto3.randomBytes(18).toString("base64url");
  user.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  const idx = db.subscriptions.findIndex((s) => s.userId === user.id);
  const nextSub = {
    id: idx >= 0 ? db.subscriptions[idx].id : crypto3.randomUUID(),
    userId: user.id,
    tokenHash: sha256Hex(user.subToken),
    tokenPreview: `${user.subToken.slice(0, 6)}\u2022\u2022\u2022\u2022${user.subToken.slice(-4)}`,
    revoked: false,
    lastFetchedAt: null,
    lastUserAgent: null,
    fetchCount: 0,
    rotatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    devices: []
  };
  if (idx >= 0) db.subscriptions[idx] = nextSub;
  else db.subscriptions.push(nextSub);
  saveDb();
  return nextSub;
}
function revokeUserSubscriptionToken(user) {
  const db = loadDb();
  const sub = getOrCreateSubscription(user);
  sub.revoked = true;
  sub.rotatedAt = (/* @__PURE__ */ new Date()).toISOString();
  sub.devices = [];
  user.subToken = crypto3.randomBytes(18).toString("base64url");
  sub.tokenHash = sha256Hex(user.subToken);
  sub.tokenPreview = "Revoked";
  user.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  return sub;
}
function removeSubscriptionDevice(user, deviceId) {
  const sub = getOrCreateSubscription(user);
  if (!Array.isArray(sub.devices)) sub.devices = [];
  const before = sub.devices.length;
  sub.devices = sub.devices.filter((d) => d.id !== deviceId);
  const removed = sub.devices.length < before;
  if (removed) saveDb();
  return { removed, sub };
}
function resetSubscriptionDevices(user) {
  const sub = getOrCreateSubscription(user);
  const clearedCount = Array.isArray(sub.devices) ? sub.devices.length : 0;
  sub.devices = [];
  saveDb();
  return { clearedCount, sub };
}
function checkLoginRateLimit(ip) {
  const now = Date.now();
  const attempts = (failedLoginAttempts.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  failedLoginAttempts.set(ip, attempts);
  if (attempts.length >= RATE_LIMIT_MAX_ATTEMPTS) {
    const oldest = attempts[0];
    const retryAfterSeconds = Math.max(1, Math.ceil((RATE_LIMIT_WINDOW_MS - (now - oldest)) / 1e3));
    return { allowed: false, retryAfterSeconds };
  }
  return { allowed: true, retryAfterSeconds: 0 };
}
function recordFailedLogin(ip) {
  const now = Date.now();
  const attempts = (failedLoginAttempts.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  attempts.push(now);
  failedLoginAttempts.set(ip, attempts);
}
function clearFailedLogins(ip) {
  failedLoginAttempts.delete(ip);
}
function createSession(admin, ip) {
  const token = crypto3.randomBytes(32).toString("base64url");
  const tokenHash = sha256Hex(token);
  const now = Date.now();
  sessions = sessions.filter((s) => s.expiresAt > now);
  sessions.push({
    tokenHash,
    adminId: admin.id,
    username: admin.username,
    role: admin.role,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    ip
  });
  admin.lastLoginAt = new Date(now).toISOString();
  saveDb();
  saveSessions();
  return { token, maxAgeSeconds: Math.floor(SESSION_TTL_MS / 1e3) };
}
function verifySession(token) {
  if (!token) return null;
  const tokenHash = sha256Hex(token);
  const now = Date.now();
  const found = sessions.find((s) => s.tokenHash === tokenHash && s.expiresAt > now);
  if (!found) return null;
  const admin = getAdminById(found.adminId);
  if (!admin || !admin.enabled) return null;
  return found;
}
function revokeSession(token) {
  if (!token) return;
  const tokenHash = sha256Hex(token);
  sessions = sessions.filter((s) => s.tokenHash !== tokenHash);
  saveSessions();
}
function revokeAllSessionsForAdmin(adminId, exceptToken) {
  const exceptHash = exceptToken ? sha256Hex(exceptToken) : null;
  sessions = sessions.filter((s) => s.adminId !== adminId || exceptHash !== null && s.tokenHash === exceptHash);
  saveSessions();
}
function listSessionsForAdmin(adminId, currentToken) {
  const now = Date.now();
  const currentHash = currentToken ? sha256Hex(currentToken) : null;
  return sessions.filter((s) => s.adminId === adminId && s.expiresAt > now).sort((a, b) => b.createdAt - a.createdAt).map((s) => ({
    id: s.tokenHash.slice(0, 12),
    ip: s.ip || "unknown",
    createdAt: new Date(s.createdAt).toISOString(),
    expiresAt: new Date(s.expiresAt).toISOString(),
    current: currentHash !== null && s.tokenHash === currentHash
  }));
}
function revokeSessionById(adminId, sessionId) {
  if (!sessionId || sessionId.length < 8) return false;
  const before = sessions.length;
  sessions = sessions.filter(
    (s) => !(s.adminId === adminId && s.tokenHash.slice(0, 12) === sessionId)
  );
  if (sessions.length !== before) {
    saveSessions();
    return true;
  }
  return false;
}
function toSafeSubSource(src) {
  return {
    id: src.id,
    name: src.name,
    urlPreview: src.urlPreview,
    enabled: src.enabled,
    nodeCount: src.nodeCount,
    lastDuplicatesRemoved: src.lastDuplicatesRemoved || 0,
    lastError: src.lastError ?? null,
    lastSyncedAt: src.lastSyncedAt ?? null,
    createdAt: src.createdAt,
    updatedAt: src.updatedAt
  };
}
function toSafeWebhook(rule) {
  return {
    id: rule.id,
    name: rule.name,
    kind: rule.kind,
    urlPreview: rule.urlPreview,
    telegramChatId: rule.telegramChatId || "",
    hasSecret: Boolean(rule.secretEncrypted),
    events: Array.isArray(rule.events) ? rule.events : [],
    enabled: Boolean(rule.enabled),
    lastStatus: rule.lastStatus ?? null,
    lastSentAt: rule.lastSentAt ?? null,
    lastError: rule.lastError ?? null,
    createdAt: rule.createdAt,
    updatedAt: rule.updatedAt
  };
}
function addAudit(entry) {
  const db = loadDb();
  db.audits.unshift({
    id: crypto3.randomUUID(),
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    ...entry,
    detail: redactSecrets(entry.detail)
  });
  if (db.audits.length > 1e3) {
    db.audits = db.audits.slice(0, 1e3);
  }
  saveDb();
}
function appendLog(level, source, message) {
  const db = loadDb();
  db.logs.push({
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    level,
    source: redactSecrets(source),
    message: redactSecrets(message)
  });
  if (db.logs.length > 1e3) {
    db.logs = db.logs.slice(db.logs.length - 1e3);
  }
  saveDb();
}
function writeBackupFile(backup) {
  ensureDirs();
  const safeId = backup.id.replace(/[^a-zA-Z0-9_-]/g, "");
  const target = path2.resolve(XRAY_BACKUP_DIR, `${safeId}.json`);
  if (!target.startsWith(XRAY_BACKUP_DIR + path2.sep)) {
    throw new Error("Invalid backup path");
  }
  fs3.writeFileSync(target, backup.configJson, { mode: 384 });
}
function writeAppliedConfigFile(configJson) {
  ensureDirs();
  const tmpPath = `${XRAY_CONFIG_PATH}.tmp`;
  fs3.writeFileSync(tmpPath, configJson, { mode: 384 });
  fs3.renameSync(tmpPath, XRAY_CONFIG_PATH);
}
async function runServerHealthCheck(server) {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  if (server.nodeMode === "external") {
    server.configValid = Boolean(server.externalUriEncrypted);
    server.lastCheckedAt = now.toISOString();
    if (!server.enabled) {
      server.xrayRunning = false;
      server.healthStatus = "unreachable";
      server.latencyMs = null;
      server.lastProbeError = "\u0423\u0437\u0435\u043B \u0432\u044B\u043A\u043B\u044E\u0447\u0435\u043D \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u043E\u043C";
    } else {
      const tcp = await probeTcpPort(server.address, server.port);
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = tcp.latencyMs;
      if (tcp.reachable) {
        server.metricsSource = "tcp_only";
        server.xrayRunning = true;
        server.lastProbeError = null;
        server.healthStatus = server.configValid ? "healthy" : "degraded";
      } else {
        server.metricsSource = "unavailable";
        server.xrayRunning = false;
        server.lastProbeError = tcp.error || "\u041F\u043E\u0440\u0442 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D";
        server.healthStatus = "unreachable";
      }
    }
    server.updatedAt = now.toISOString();
    saveDb();
    return server;
  }
  const eligibleUsers = db.users.filter(
    (u) => u.allowedServerIds.includes(server.id) && isUserEligibleForConfig(u, now)
  );
  const configUsers = server.shareEnabled ? [...eligibleUsers, getServerShareClient(server)] : eligibleUsers;
  const cfg = buildXrayConfig(
    configUsers,
    serverToPanelSettings(server, db.settings),
    now,
    serverToSsOptions(server),
    serverToVmessOptions(server),
    serverToTrojanOptions(server)
  );
  const validation = validateXrayConfig(cfg);
  server.configValid = validation.valid;
  server.lastCheckedAt = now.toISOString();
  if (!server.enabled) {
    server.xrayRunning = false;
    server.healthStatus = "unreachable";
    server.latencyMs = null;
    server.lastProbeError = "\u0421\u0435\u0440\u0432\u0435\u0440 \u0432\u044B\u043A\u043B\u044E\u0447\u0435\u043D \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u043E\u043C";
    server.updatedAt = now.toISOString();
    saveDb();
    return server;
  }
  const overMonthly = server.maxMonthlyTrafficGb !== null && server.monthlyUsedBytes >= server.maxMonthlyTrafficGb * 1024 ** 3;
  if (server.endpointUrl && server.endpointUrl.trim()) {
    const token = server.credentialsEncrypted ? decryptSecret(server.credentialsEncrypted) : "";
    const [agent, tcp] = await Promise.all([
      probeRemoteAgent(server.endpointUrl, token),
      probeTcpPort(server.address, server.port)
    ]);
    if (agent.ok) {
      server.metricsSource = "remote_agent";
      server.cpuPercent = agent.cpuPercent;
      server.ramPercent = agent.ramPercent;
      server.diskPercent = agent.diskPercent;
      server.latencyMs = tcp.reachable ? tcp.latencyMs : agent.latencyMs;
      server.xrayRunning = agent.xrayRunning ?? tcp.reachable;
      server.lastProbeError = tcp.reachable ? null : tcp.error || null;
      const highLoad = server.cpuPercent !== null && server.cpuPercent > 85 || server.ramPercent !== null && server.ramPercent > 90 || server.diskPercent !== null && server.diskPercent > 85;
      server.healthStatus = !validation.valid || !server.xrayRunning || overMonthly || highLoad ? "degraded" : "healthy";
    } else if (tcp.reachable) {
      server.metricsSource = "tcp_only";
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = tcp.latencyMs;
      server.xrayRunning = true;
      server.lastProbeError = agent.error || null;
      server.healthStatus = !validation.valid || overMonthly ? "degraded" : "healthy";
    } else {
      server.metricsSource = "unavailable";
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = null;
      server.xrayRunning = false;
      server.lastProbeError = agent.error || tcp.error || "\u0421\u0435\u0440\u0432\u0435\u0440 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D";
      server.healthStatus = "unreachable";
    }
  } else if (server.isPrimary || isLocalAddress(server.address)) {
    const local = getLocalHostMetrics(DATA_DIR);
    server.metricsSource = "local_host";
    server.cpuPercent = local.cpuPercent;
    server.ramPercent = local.ramPercent;
    server.diskPercent = local.diskPercent;
    if (!isPlaceholderHost(server.address)) {
      const tcp = await probeTcpPort(server.address, server.port);
      server.latencyMs = tcp.latencyMs;
      server.xrayRunning = tcp.reachable;
      server.lastProbeError = tcp.reachable ? null : tcp.error || null;
    } else {
      server.latencyMs = null;
      server.xrayRunning = false;
      server.lastProbeError = "\u0417\u0430\u043C\u0435\u043D\u0438\u0442\u0435 example.com \u043D\u0430 IP/\u0434\u043E\u043C\u0435\u043D \u0432\u0430\u0448\u0435\u0433\u043E VPS \u0434\u043B\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438 \u043F\u043E\u0440\u0442\u0430";
    }
    const highLoad = server.cpuPercent > 85 || server.ramPercent > 90 || server.diskPercent !== null && server.diskPercent > 85;
    server.healthStatus = !validation.valid || overMonthly || highLoad ? "degraded" : "healthy";
  } else {
    const tcp = await probeTcpPort(server.address, server.port);
    server.cpuPercent = null;
    server.ramPercent = null;
    server.diskPercent = null;
    server.latencyMs = tcp.latencyMs;
    if (tcp.reachable) {
      server.metricsSource = "tcp_only";
      server.xrayRunning = true;
      server.lastProbeError = null;
      server.healthStatus = !validation.valid || overMonthly ? "degraded" : "healthy";
    } else {
      server.metricsSource = "unavailable";
      server.xrayRunning = false;
      server.lastProbeError = tcp.error || "\u041F\u043E\u0440\u0442 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D";
      server.healthStatus = isPlaceholderHost(server.address) ? "unknown" : "unreachable";
    }
  }
  server.updatedAt = now.toISOString();
  saveDb();
  return server;
}
function syncConfigForServer(server, actor, actorAdminId, actorRole, ip) {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  const nowIso = now.toISOString();
  if (server.nodeMode === "external") {
    const valid = Boolean(server.externalUriEncrypted);
    server.configValid = valid;
    server.lastSyncedAt = nowIso;
    server.updatedAt = nowIso;
    saveDb();
    return {
      ok: valid,
      error: valid ? void 0 : "\u041E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442 \u0441\u0441\u044B\u043B\u043A\u0430 \u0432\u043D\u0435\u0448\u043D\u0435\u0433\u043E \u0443\u0437\u043B\u0430",
      validation: {
        valid,
        mode: "schema",
        output: valid ? "\u0412\u043D\u0435\u0448\u043D\u0438\u0439 \u0443\u0437\u0435\u043B \u0433\u043E\u0442\u043E\u0432 \u0438 \u043F\u0435\u0440\u0435\u0434\u0430\u0451\u0442\u0441\u044F \u0432 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0443 \u0431\u0435\u0437 \u0433\u0435\u043D\u0435\u0440\u0430\u0446\u0438\u0438 Xray-\u043A\u043E\u043D\u0444\u0438\u0433\u0430." : "\u0421\u0441\u044B\u043B\u043A\u0430 \u0432\u043D\u0435\u0448\u043D\u0435\u0433\u043E \u0443\u0437\u043B\u0430 \u043F\u043E\u0432\u0440\u0435\u0436\u0434\u0435\u043D\u0430 \u0438\u043B\u0438 \u043E\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u0435\u0442.",
        errors: valid ? [] : ["Missing externalUriEncrypted"]
      }
    };
  }
  const eligibleUsers = db.users.filter(
    (u) => u.allowedServerIds.includes(server.id) && isUserEligibleForConfig(u, now)
  );
  const configUsers = server.shareEnabled ? [...eligibleUsers, getServerShareClient(server)] : eligibleUsers;
  const cfg = buildXrayConfig(
    configUsers,
    serverToPanelSettings(server, db.settings),
    now,
    serverToSsOptions(server),
    serverToVmessOptions(server),
    serverToTrojanOptions(server)
  );
  const nextJson = JSON.stringify(cfg, null, 2);
  const validation = validateXrayConfig(cfg);
  if (!validation.valid) {
    server.configValid = false;
    server.healthStatus = "degraded";
    saveDb();
    appendLog("error", `sync:${server.name}`, `Validation failed: ${validation.errors.join("; ")}`);
    addAudit({
      actor,
      actorAdminId,
      actorRole,
      action: "server.sync_failed",
      target: server.name,
      objectType: "server",
      objectId: server.id,
      detail: validation.errors.join("; "),
      ip,
      outcome: "failure"
    });
    return { ok: false, error: "Config validation failed; previous config preserved.", validation };
  }
  const prevJson = db.appliedConfigByServer[server.id] || (server.isPrimary ? db.appliedConfigJson : null);
  let backupId;
  if (prevJson) {
    backupId = `bak-${server.id}-${Date.now()}`;
    const backup = {
      id: backupId,
      serverId: server.id,
      serverName: server.name,
      createdAt: nowIso,
      reason: `Pre-sync backup for ${server.name} (${eligibleUsers.length} active)`,
      includedUsers: eligibleUsers.length,
      sha256: sha256Hex(prevJson),
      validationMode: validation.mode,
      configJson: prevJson
    };
    db.backups.unshift(backup);
    if (db.backups.length > 40) db.backups = db.backups.slice(0, 40);
    writeBackupFile(backup);
  }
  db.appliedConfigByServer[server.id] = nextJson;
  db.lastAppliedByServer[server.id] = nowIso;
  if (server.isPrimary) {
    db.appliedConfigJson = nextJson;
    db.lastAppliedAt = nowIso;
    writeAppliedConfigFile(nextJson);
  }
  server.lastSyncedAt = nowIso;
  server.configValid = true;
  if (server.enabled) server.healthStatus = "healthy";
  server.updatedAt = nowIso;
  saveDb();
  appendLog(
    "info",
    `sync:${server.name}`,
    `Synced validated config (${eligibleUsers.length} active user(s), sha256: ${sha256Hex(nextJson).slice(0, 12)})`
  );
  addAudit({
    actor,
    actorAdminId,
    actorRole,
    action: "server.config_synced",
    target: server.name,
    objectType: "server",
    objectId: server.id,
    detail: `Validated (${validation.mode}) and synced with ${eligibleUsers.length} active client(s)`,
    ip,
    outcome: "success"
  });
  return { ok: true, validation, backupId };
}
function runTrafficSyncAndEnforcement(actor = "scheduler", ip = "127.0.0.1") {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  const nowIso = now.toISOString();
  const disabledUsers = [];
  for (const user of db.users) {
    if (!user.enabled) continue;
    if (isUserOverLimit(user)) {
      user.enabled = false;
      user.disabledReason = "Traffic limit exceeded";
      user.updatedAt = nowIso;
      disabledUsers.push({ id: user.id, name: user.name, reason: user.disabledReason });
      appendLog("warning", "policy", `Auto-disabled user ${user.name}: traffic limit exceeded`);
      addAudit({
        actor,
        actorAdminId: null,
        actorRole: "system",
        action: "user.auto_disabled",
        target: user.name,
        objectType: "user",
        objectId: user.id,
        detail: "Exceeded configured traffic limit",
        ip,
        outcome: "warning"
      });
    } else if (isUserExpired(user, now)) {
      user.enabled = false;
      user.disabledReason = "Account expired";
      user.updatedAt = nowIso;
      disabledUsers.push({ id: user.id, name: user.name, reason: user.disabledReason });
      appendLog("warning", "policy", `Auto-disabled user ${user.name}: expiry date reached`);
      addAudit({
        actor,
        actorAdminId: null,
        actorRole: "system",
        action: "user.auto_disabled",
        target: user.name,
        objectType: "user",
        objectId: user.id,
        detail: "Reached configured expiry date",
        ip,
        outcome: "warning"
      });
    }
  }
  const resetUsers = applyScheduledTrafficResets(now, ip);
  const localMetrics = getLocalHostMetrics(DATA_DIR);
  for (const srv of db.servers) {
    if (srv.isPrimary || isLocalAddress(srv.address)) {
      srv.cpuPercent = localMetrics.cpuPercent;
      srv.ramPercent = localMetrics.ramPercent;
      srv.diskPercent = localMetrics.diskPercent;
      srv.metricsSource = "local_host";
    }
  }
  const activeCount = db.users.filter((u) => u.enabled && !isUserExpired(u, now) && !isUserOverLimit(u)).length;
  db.statsLastSyncedAt = nowIso;
  appendLog(
    "info",
    "stats",
    `Policy check & host metrics updated (${activeCount} active, ${disabledUsers.length} auto-disabled, ${resetUsers.length} reset, host CPU ${localMetrics.cpuPercent}%, RAM ${localMetrics.ramPercent}%)`
  );
  saveDb();
  return {
    syncedAt: nowIso,
    disabledUsers,
    resetUsers,
    totalDeltaBytes: 0
  };
}
function applyScheduledTrafficResets(now = /* @__PURE__ */ new Date(), ip = "127.0.0.1") {
  const db = loadDb();
  const nowIso = now.toISOString();
  const resetNames = [];
  for (const user of db.users) {
    if (!shouldResetUserTraffic(user, now)) continue;
    user.uploadBytes = 0;
    user.downloadBytes = 0;
    user.lastTrafficResetAt = nowIso;
    user.updatedAt = nowIso;
    if (!user.enabled && (user.disabledReason === "over_limit" || user.disabledReason === "Traffic limit exceeded") && !isUserExpired(user, now)) {
      user.enabled = true;
      user.disabledReason = null;
    }
    resetNames.push(user.name);
    addAudit({
      actor: "system",
      actorAdminId: null,
      actorRole: "system",
      action: "user.traffic_auto_reset",
      target: user.name,
      objectType: "user",
      objectId: user.id,
      detail: `Cycle reset (${user.trafficResetStrategy})`,
      ip,
      outcome: "success"
    });
  }
  if (resetNames.length > 0) {
    saveDb();
  }
  return resetNames;
}
var INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function generateInviteCode(prefix = "VPN") {
  const cleanPrefix = prefix.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8) || "VPN";
  const pick = (len) => {
    const bytes = crypto3.randomBytes(len);
    let out = "";
    for (let i = 0; i < len; i++) {
      out += INVITE_ALPHABET[bytes[i] % INVITE_ALPHABET.length];
    }
    return out;
  };
  return `${cleanPrefix}-${pick(4)}-${pick(4)}`;
}
function isInviteRedeemable(invite, now = /* @__PURE__ */ new Date()) {
  if (!invite.enabled) return { ok: false, reason: "disabled" };
  if (invite.usedCount >= invite.maxUses) return { ok: false, reason: "exhausted" };
  if (invite.expiresAt) {
    const expMs = Date.parse(invite.expiresAt.length === 10 ? `${invite.expiresAt}T23:59:59Z` : invite.expiresAt);
    if (!Number.isNaN(expMs) && expMs < now.getTime()) {
      return { ok: false, reason: "expired" };
    }
  }
  return { ok: true };
}
function applyRenameTransform(original, opts) {
  let next = String(original || "");
  if (opts.find) {
    next = next.split(opts.find).join(opts.replace ?? "");
  }
  if (opts.trimSpaces !== false) {
    next = next.replace(/\s+/g, " ").trim();
  }
  if (opts.prefix) {
    next = `${opts.prefix}${next}`;
  }
  if (opts.suffix) {
    next = `${next}${opts.suffix}`;
  }
  if (opts.trimSpaces !== false) {
    next = next.replace(/\s+/g, " ").trim();
  }
  if (!next) {
    next = String(original || "Node").trim().slice(0, 64) || "Node";
  }
  return next.slice(0, 64);
}

// server/deviceLimit.ts
import crypto4 from "node:crypto";
function cleanText(raw, maxLen) {
  return String(raw || "").replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
}
function detectClientName(uaRaw) {
  const ua = uaRaw.toLowerCase();
  if (ua.includes("happ")) return "Happ";
  if (ua.includes("v2rayng")) return "v2rayNG";
  if (ua.includes("v2rayn")) return "v2rayN";
  if (ua.includes("shadowrocket")) return "Shadowrocket";
  if (ua.includes("streisand")) return "Streisand";
  if (ua.includes("hiddify")) return "Hiddify";
  if (ua.includes("flclash")) return "FlClash";
  if (ua.includes("clash") || ua.includes("mihomo") || ua.includes("stash")) return "Clash";
  if (ua.includes("sing-box") || ua.includes("sfa") || ua.includes("sfi") || ua.includes("sfm")) return "sing-box";
  if (ua.includes("v2box")) return "V2Box";
  if (ua.includes("nekobox") || ua.includes("nekoray")) return "NekoBox";
  if (ua.includes("mozilla")) return "\u0411\u0440\u0430\u0443\u0437\u0435\u0440";
  return uaRaw.split("/")[0]?.slice(0, 18) || "\u041A\u043B\u0438\u0435\u043D\u0442";
}
function detectOs(uaRaw, osHeader) {
  const headerClean = cleanText(osHeader, 32);
  if (headerClean) return headerClean;
  const ua = uaRaw.toLowerCase();
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ios")) return "iOS";
  if (ua.includes("android")) return "Android";
  if (ua.includes("windows")) return "Windows";
  if (ua.includes("mac os") || ua.includes("macos") || ua.includes("macintosh")) return "macOS";
  if (ua.includes("linux")) return "Linux";
  return "\u041D\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043D\u043E";
}
function resolveDeviceIdentity(req) {
  const rawHwid = cleanText(req.hwidHeader, 128) || cleanText(req.deviceIdHeader, 128) || cleanText(req.queryDeviceId, 128);
  const userAgent = cleanText(req.userAgent, 180) || "Unknown client";
  const ip = cleanText(req.ip, 64) || "0.0.0.0";
  const os6 = detectOs(userAgent, cleanText(req.deviceOsHeader, 32));
  const model = cleanText(req.deviceModelHeader, 48);
  const clientName = detectClientName(userAgent);
  const label = model ? `${clientName} \xB7 ${model}` : os6 !== "\u041D\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043D\u043E" ? `${clientName} \xB7 ${os6}` : clientName;
  if (rawHwid) {
    const hash2 = crypto4.createHash("sha256").update(`hwid:${rawHwid}`).digest("hex").slice(0, 16);
    return { id: `h_${hash2}`, label, os: os6, userAgent, ip, source: "hwid" };
  }
  const hash = crypto4.createHash("sha256").update(`fp:${ip}|${userAgent.toLowerCase()}`).digest("hex").slice(0, 16);
  return { id: `f_${hash}`, label, os: os6, userAgent, ip, source: "fingerprint" };
}
function registerSubscriptionDevice(devices, identity, maxDevices, nowIso = (/* @__PURE__ */ new Date()).toISOString()) {
  const normalizedLimit = typeof maxDevices === "number" && Number.isFinite(maxDevices) && maxDevices > 0 ? Math.floor(maxDevices) : null;
  const existing = devices.find((d) => d.id === identity.id);
  if (existing) {
    existing.label = identity.label;
    existing.os = identity.os;
    existing.userAgent = identity.userAgent;
    existing.ip = identity.ip;
    existing.lastSeenAt = nowIso;
    existing.fetchCount = (existing.fetchCount || 0) + 1;
    return {
      allowed: true,
      device: existing,
      isNew: false,
      currentCount: devices.length,
      maxDevices: normalizedLimit
    };
  }
  if (normalizedLimit !== null && devices.length >= normalizedLimit) {
    return {
      allowed: false,
      reason: "device_limit_reached",
      isNew: true,
      currentCount: devices.length,
      maxDevices: normalizedLimit
    };
  }
  const nextDevice = {
    id: identity.id,
    label: identity.label,
    os: identity.os,
    userAgent: identity.userAgent,
    ip: identity.ip,
    source: identity.source,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    fetchCount: 1
  };
  devices.push(nextDevice);
  if (normalizedLimit === null && devices.length > 50) {
    devices.sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
    devices.length = 50;
  }
  return {
    allowed: true,
    device: nextDevice,
    isNew: true,
    currentCount: devices.length,
    maxDevices: normalizedLimit
  };
}

// server/backups.ts
import crypto5 from "node:crypto";
import fs4 from "node:fs";
import os4 from "node:os";
import path3 from "node:path";
import { execFileSync as execFileSync2 } from "node:child_process";
function getBackupConfig() {
  const isServerless = process.env.NETLIFY === "true" || process.env.SERVERLESS === "true" || Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);
  const baseDataDir = process.env.DATA_DIR?.trim() || (isServerless ? path3.join(os4.tmpdir(), "vpn-panel-data") : path3.join(process.cwd(), "data"));
  const dir = path3.resolve(process.env.BACKUP_DIR?.trim() || path3.join(baseDataDir, "backups"));
  const retentionRaw = Number(process.env.BACKUP_RETENTION_COUNT || 14);
  const retentionCount = Number.isFinite(retentionRaw) && retentionRaw >= 1 ? Math.floor(retentionRaw) : 14;
  const scheduleRaw = Number(process.env.BACKUP_SCHEDULE_HOURS || 24);
  const scheduleHours = Number.isFinite(scheduleRaw) && scheduleRaw >= 1 ? Math.floor(scheduleRaw) : 24;
  const remoteRaw = (process.env.BACKUP_REMOTE_TYPE || "none").trim().toLowerCase();
  const remoteTarget = remoteRaw === "s3" ? "s3" : remoteRaw === "sftp" ? "sftp" : "none";
  const s3Configured = Boolean(
    process.env.BACKUP_S3_ENDPOINT?.trim() && process.env.BACKUP_S3_BUCKET?.trim() && process.env.BACKUP_S3_ACCESS_KEY?.trim() && process.env.BACKUP_S3_SECRET_KEY?.trim()
  );
  const sftpConfigured = Boolean(
    process.env.BACKUP_SFTP_HOST?.trim() && process.env.BACKUP_SFTP_USER?.trim() && process.env.BACKUP_SFTP_KEY_PATH?.trim()
  );
  return {
    dir,
    retentionCount,
    scheduleHours,
    remoteTarget,
    remoteConfigured: remoteTarget === "s3" ? s3Configured : remoteTarget === "sftp" ? sftpConfigured : false,
    encryptionConfigured: isBackupEncryptionEnvConfigured(),
    encryptionSource: getBackupKeySource()
  };
}
function ensureBackupDir(dir = getBackupConfig().dir) {
  fs4.mkdirSync(dir, { recursive: true, mode: 448 });
  return dir;
}
function resolveSafeBackupPath(fileName, dir = getBackupConfig().dir) {
  const base = path3.basename(fileName);
  if (!base || base !== fileName || !/^[a-zA-Z0-9._-]+\.enc$/.test(base)) {
    throw new Error("Invalid backup filename.");
  }
  const resolvedDir = path3.resolve(dir);
  const resolvedTarget = path3.resolve(resolvedDir, base);
  if (!resolvedTarget.startsWith(`${resolvedDir}${path3.sep}`)) {
    throw new Error("Backup path outside allowed directory.");
  }
  return resolvedTarget;
}
function createEncryptedBackupArchive(params) {
  const cfg = getBackupConfig();
  const dir = ensureBackupDir(params.backupDir || cfg.dir);
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const stamp = nowIso.replace(/[:.]/g, "-");
  const id = `bk-${Date.now()}-${crypto5.randomBytes(3).toString("hex")}`;
  const fileName = `xray-backup-${stamp}-${crypto5.randomBytes(2).toString("hex")}.enc`;
  const filePath = resolveSafeBackupPath(fileName, dir);
  const payload = {
    manifest: {
      version: 1,
      createdAt: nowIso,
      trigger: params.trigger,
      serverIds: Object.keys(params.serverConfigs),
      serverConfigCount: Object.keys(params.serverConfigs).length,
      dbSchemaVersion: Number(params.dbSnapshot.schemaVersion || 4)
    },
    db: params.dbSnapshot,
    configs: params.serverConfigs
  };
  const envelope = encryptBackupPayload(JSON.stringify(payload), params.encryptionKeyOverride);
  const buf = Buffer.from(envelope, "utf8");
  const tmpPath = path3.join(dir, `.${fileName}.tmp`);
  fs4.writeFileSync(tmpPath, buf, { mode: 384 });
  fs4.renameSync(tmpPath, filePath);
  const record = {
    id,
    createdAt: nowIso,
    trigger: params.trigger,
    fileName,
    sizeBytes: buf.byteLength,
    sha256: sha256Hex(envelope),
    encrypted: true,
    includesDb: true,
    serverConfigCount: Object.keys(params.serverConfigs).length,
    remoteTarget: cfg.remoteTarget,
    remoteStatus: "local_only",
    remoteError: null,
    status: "ok",
    errorMessage: null
  };
  return { record, filePath };
}
function rotateBackups(records, retentionCount = getBackupConfig().retentionCount, backupDir = getBackupConfig().dir) {
  const limit = Math.max(1, Math.floor(retentionCount));
  const sorted = [...records].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  const kept = sorted.slice(0, limit);
  const deleted = sorted.slice(limit);
  for (const old of deleted) {
    try {
      const target = resolveSafeBackupPath(old.fileName, backupDir);
      if (fs4.existsSync(target)) fs4.unlinkSync(target);
    } catch {
    }
  }
  return { kept, deleted };
}
function decryptAndValidateBackup(params) {
  const errors = [];
  let validationMode = "schema";
  let rawEnvelope;
  try {
    rawEnvelope = fs4.readFileSync(params.filePath, "utf8");
  } catch {
    return { valid: false, errors: ["Backup archive file could not be read."], validationMode };
  }
  if (params.expectedSha256 && sha256Hex(rawEnvelope) !== params.expectedSha256) {
    return {
      valid: false,
      errors: ["Backup checksum mismatch (archive may be corrupted or modified)."],
      validationMode
    };
  }
  let parsed;
  try {
    const plaintext = decryptBackupPayload(rawEnvelope, params.encryptionKeyOverride);
    parsed = JSON.parse(plaintext);
  } catch {
    return {
      valid: false,
      errors: ["Failed to decrypt backup archive. Check BACKUP_ENCRYPTION_KEY / ENCRYPTION_KEY."],
      validationMode
    };
  }
  if (!parsed?.manifest || !parsed?.db || typeof parsed.db !== "object" || !parsed?.configs) {
    return { valid: false, errors: ["Backup archive manifest or database snapshot is missing."], validationMode };
  }
  if (!Array.isArray(parsed.db.users)) {
    errors.push("Database snapshot is missing the users collection.");
  }
  for (const [serverId, cfgJson] of Object.entries(parsed.configs)) {
    try {
      const cfgObj = JSON.parse(cfgJson);
      const res = validateXrayConfig(cfgObj);
      validationMode = res.mode;
      if (!res.valid) {
        errors.push(`Server ${serverId} config invalid: ${res.errors.join("; ")}`);
      }
    } catch {
      errors.push(`Server ${serverId} config is not valid JSON.`);
    }
  }
  return { valid: errors.length === 0, archive: errors.length === 0 ? parsed : void 0, errors, validationMode };
}
function hmacSha256(key, data) {
  return crypto5.createHmac("sha256", key).update(data, "utf8").digest();
}
async function uploadToS3Compatible(filePath, fileName) {
  const endpointRaw = process.env.BACKUP_S3_ENDPOINT?.trim() || "";
  const bucket = process.env.BACKUP_S3_BUCKET?.trim() || "";
  const region = process.env.BACKUP_S3_REGION?.trim() || "auto";
  const prefix = (process.env.BACKUP_S3_PREFIX || "xray-panel-backups").replace(/^\/+|\/+$/g, "");
  const accessKey = process.env.BACKUP_S3_ACCESS_KEY?.trim() || "";
  const secretKey = process.env.BACKUP_S3_SECRET_KEY?.trim() || "";
  if (!endpointRaw || !bucket || !accessKey || !secretKey) {
    return { status: "local_only", error: null };
  }
  try {
    const endpoint = new URL(endpointRaw);
    const objectKey = prefix ? `${prefix}/${fileName}` : fileName;
    const pathName = `${endpoint.pathname.replace(/\/+$/, "")}/${bucket}/${objectKey}`.replace(/\/{2,}/g, "/");
    const url = `${endpoint.origin}${pathName}`;
    const body = fs4.readFileSync(filePath);
    const payloadHash = crypto5.createHash("sha256").update(body).digest("hex");
    const now = /* @__PURE__ */ new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const host = endpoint.host;
    const canonicalHeaders = `host:${host}
x-amz-content-sha256:${payloadHash}
x-amz-date:${amzDate}
`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = ["PUT", pathName, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      credentialScope,
      crypto5.createHash("sha256").update(canonicalRequest, "utf8").digest("hex")
    ].join("\n");
    const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, region);
    const kService = hmacSha256(kRegion, "s3");
    const kSigning = hmacSha256(kService, "aws4_request");
    const signature = crypto5.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");
    const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    const res = await fetch(url, {
      method: "PUT",
      headers: {
        Host: host,
        "x-amz-date": amzDate,
        "x-amz-content-sha256": payloadHash,
        Authorization: authHeader,
        "Content-Type": "application/octet-stream"
      },
      body,
      signal: AbortSignal.timeout(2e4)
    });
    if (!res.ok) {
      return { status: "failed", error: redactSecrets(`S3 upload returned HTTP ${res.status}`) };
    }
    return { status: "uploaded", error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "S3 upload failed";
    return { status: "failed", error: redactSecrets(msg).slice(0, 180) };
  }
}
function uploadViaSftp(filePath, fileName) {
  const host = process.env.BACKUP_SFTP_HOST?.trim() || "";
  const port = String(Number(process.env.BACKUP_SFTP_PORT || 22));
  const user = process.env.BACKUP_SFTP_USER?.trim() || "";
  const keyPath = process.env.BACKUP_SFTP_KEY_PATH?.trim() || "";
  const remoteDir = (process.env.BACKUP_SFTP_REMOTE_DIR || "/backups/xray-panel").replace(/\/+$/, "");
  if (!host || !user || !keyPath) {
    return { status: "local_only", error: null };
  }
  const batchFile = path3.join(os4.tmpdir(), `xray-sftp-${crypto5.randomBytes(6).toString("hex")}.batch`);
  try {
    const remotePath = `${remoteDir}/${path3.basename(fileName)}`;
    fs4.writeFileSync(batchFile, `put ${filePath} ${remotePath}
`, { mode: 384 });
    execFileSync2(
      "sftp",
      ["-i", keyPath, "-P", port, "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes", "-b", batchFile, `${user}@${host}`],
      { timeout: 25e3, stdio: ["ignore", "pipe", "pipe"] }
    );
    return { status: "uploaded", error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "SFTP upload failed";
    return { status: "failed", error: redactSecrets(msg).slice(0, 180) };
  } finally {
    try {
      if (fs4.existsSync(batchFile)) fs4.unlinkSync(batchFile);
    } catch {
    }
  }
}
async function uploadBackupToRemoteTarget(filePath, fileName) {
  const cfg = getBackupConfig();
  if (cfg.remoteTarget === "s3") {
    const r = await uploadToS3Compatible(filePath, fileName);
    return { target: "s3", status: r.status, error: r.error };
  }
  if (cfg.remoteTarget === "sftp") {
    const r = uploadViaSftp(filePath, fileName);
    return { target: "sftp", status: r.status, error: r.error };
  }
  return { target: "none", status: "local_only", error: null };
}

// server/policies.ts
var GIB2 = 1024 * 1024 * 1024;
function hasAdminPermission(actor, permission) {
  if (actor.role === "owner") return true;
  return Boolean(actor.permissions?.[permission]);
}
function canAdminAccessUser(actor, user) {
  if (actor.role === "owner" || actor.canManageAllUsers) return true;
  return user.ownerAdminId === actor.id;
}
function canAdminAccessServer(actor, serverId) {
  if (actor.role === "owner") return true;
  return actor.limits.allowedServerIds.includes(serverId);
}
function checkAdminLimitsForUserCreate(actor, ownedUsers, payload, serverById, activeCountByServer) {
  if (actor.role !== "owner") {
    if (actor.limits.maxUsers !== null && ownedUsers.length >= actor.limits.maxUsers) {
      return {
        allowed: false,
        error: `Admin user limit reached (${ownedUsers.length}/${actor.limits.maxUsers}). Contact the owner to raise your quota.`
      };
    }
    if (!actor.limits.allowedProtocols.includes(payload.protocol)) {
      return {
        allowed: false,
        error: `Protocol "${payload.protocol}" is not permitted for your account. Allowed: ${actor.limits.allowedProtocols.join(", ")}.`
      };
    }
    for (const sid of payload.allowedServerIds) {
      if (!actor.limits.allowedServerIds.includes(sid)) {
        const srv = serverById.get(sid);
        return {
          allowed: false,
          error: `You do not have permission to assign server "${srv?.name || sid}".`
        };
      }
    }
    if (actor.limits.maxTotalTrafficGb !== null) {
      const existingAllocatedGb = ownedUsers.reduce((sum, u) => {
        if (u.trafficLimitGb !== null && u.trafficLimitGb > 0) return sum + u.trafficLimitGb;
        return sum + (u.uploadBytes + u.downloadBytes) / GIB2;
      }, 0);
      if (payload.trafficLimitGb === null) {
        return {
          allowed: false,
          error: `Your account has a total traffic quota of ${actor.limits.maxTotalTrafficGb} GB, so you must assign a finite traffic limit to new users.`
        };
      }
      if (existingAllocatedGb + payload.trafficLimitGb > actor.limits.maxTotalTrafficGb) {
        return {
          allowed: false,
          error: `Traffic quota exceeded: existing ${existingAllocatedGb.toFixed(1)} GB + requested ${payload.trafficLimitGb} GB > limit ${actor.limits.maxTotalTrafficGb} GB.`
        };
      }
    }
  }
  for (const sid of payload.allowedServerIds) {
    const srv = serverById.get(sid);
    if (!srv) {
      return { allowed: false, error: `Selected server "${sid}" does not exist.` };
    }
    if (srv.maxUsers !== null) {
      const current = activeCountByServer.get(sid) || 0;
      if (current >= srv.maxUsers) {
        return {
          allowed: false,
          error: `Server "${srv.name}" is at user capacity (${current}/${srv.maxUsers}).`
        };
      }
    }
  }
  return { allowed: true };
}
function checkAdminLimitsForUserUpdate(actor, ownedUsers, targetUser, patch, serverById, activeCountByServer) {
  if (!canAdminAccessUser(actor, targetUser)) {
    return { allowed: false, error: "You do not have permission to modify this user." };
  }
  if (actor.role !== "owner") {
    if (patch.protocol && !actor.limits.allowedProtocols.includes(patch.protocol)) {
      return {
        allowed: false,
        error: `Protocol "${patch.protocol}" is not permitted for your account.`
      };
    }
    if (patch.allowedServerIds) {
      for (const sid of patch.allowedServerIds) {
        if (!actor.limits.allowedServerIds.includes(sid)) {
          const srv = serverById.get(sid);
          return {
            allowed: false,
            error: `You do not have permission to assign server "${srv?.name || sid}".`
          };
        }
      }
    }
    if (patch.trafficLimitGb !== void 0 && actor.limits.maxTotalTrafficGb !== null) {
      if (patch.trafficLimitGb === null) {
        return {
          allowed: false,
          error: `Unlimited traffic is not allowed under your ${actor.limits.maxTotalTrafficGb} GB admin quota.`
        };
      }
      const otherUsersGb = ownedUsers.filter((u) => u.id !== targetUser.id).reduce((sum, u) => {
        if (u.trafficLimitGb !== null && u.trafficLimitGb > 0) return sum + u.trafficLimitGb;
        return sum + (u.uploadBytes + u.downloadBytes) / GIB2;
      }, 0);
      if (otherUsersGb + patch.trafficLimitGb > actor.limits.maxTotalTrafficGb) {
        return {
          allowed: false,
          error: `Traffic quota exceeded: ${otherUsersGb.toFixed(1)} GB allocated + ${patch.trafficLimitGb} GB > ${actor.limits.maxTotalTrafficGb} GB.`
        };
      }
    }
  }
  if (patch.allowedServerIds) {
    for (const sid of patch.allowedServerIds) {
      const srv = serverById.get(sid);
      if (!srv) {
        return { allowed: false, error: `Selected server "${sid}" does not exist.` };
      }
      const alreadyAssigned = targetUser.allowedServerIds.includes(sid);
      if (!alreadyAssigned && srv.maxUsers !== null) {
        const current = activeCountByServer.get(sid) || 0;
        if (current >= srv.maxUsers) {
          return {
            allowed: false,
            error: `Server "${srv.name}" is at user capacity (${current}/${srv.maxUsers}).`
          };
        }
      }
    }
  }
  return { allowed: true };
}

// server/subAggregator.ts
import dns from "node:dns/promises";
import net2 from "node:net";
import crypto6 from "node:crypto";
var MAX_RESPONSE_BYTES = 1024 * 1024;
var FETCH_TIMEOUT_MS = 8e3;
var MAX_NODES_PER_SOURCE = 250;
function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}
function isPrivateOrReservedIp(ip) {
  const clean = ip.trim().toLowerCase();
  if (net2.isIPv4(clean)) return isPrivateOrReservedIpv4(clean);
  if (net2.isIPv6(clean)) {
    if (clean === "::1" || clean === "::") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd")) return true;
    if (clean.startsWith("fe80:")) return true;
    if (clean.startsWith("::ffff:")) {
      return isPrivateOrReservedIpv4(clean.slice("::ffff:".length));
    }
    return false;
  }
  return true;
}
async function validateSubscriptionUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 URL \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "\u0420\u0430\u0437\u0440\u0435\u0448\u0435\u043D\u044B \u0442\u043E\u043B\u044C\u043A\u043E http:// \u0438 https:// \u0441\u0441\u044B\u043B\u043A\u0438." };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, error: "\u041B\u043E\u043A\u0430\u043B\u044C\u043D\u044B\u0435 \u0430\u0434\u0440\u0435\u0441\u0430 \u0437\u0430\u043F\u0440\u0435\u0449\u0435\u043D\u044B." };
  }
  if (net2.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, error: "\u041F\u0440\u0438\u0432\u0430\u0442\u043D\u044B\u0435 \u0438 \u0441\u0438\u0441\u0442\u0435\u043C\u043D\u044B\u0435 IP-\u0430\u0434\u0440\u0435\u0441\u0430 \u0437\u0430\u043F\u0440\u0435\u0449\u0435\u043D\u044B." };
    }
    return { ok: true, url: parsed };
  }
  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length) {
      return { ok: false, error: "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0437\u0440\u0435\u0448\u0438\u0442\u044C \u0434\u043E\u043C\u0435\u043D \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { ok: false, error: "\u0414\u043E\u043C\u0435\u043D \u0443\u043A\u0430\u0437\u044B\u0432\u0430\u0435\u0442 \u043D\u0430 \u043F\u0440\u0438\u0432\u0430\u0442\u043D\u044B\u0439 \u0438\u043B\u0438 \u0437\u0430\u043F\u0440\u0435\u0449\u0451\u043D\u043D\u044B\u0439 IP-\u0430\u0434\u0440\u0435\u0441." };
      }
    }
  } catch {
    return { ok: false, error: "\u0414\u043E\u043C\u0435\u043D \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D (\u043E\u0448\u0438\u0431\u043A\u0430 DNS)." };
  }
  return { ok: true, url: parsed };
}
function decodeSubscriptionBody(rawBody) {
  const trimmed = rawBody.trim();
  if (!trimmed) return "";
  if (/(?:^|\n)\s*(?:ss|vless|vmess|trojan|hysteria2|hy2|tuic|wireguard|wg|socks5?|https?):\/\//i.test(trimmed)) {
    return trimmed;
  }
  const compact = trimmed.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (/^[A-Za-z0-9+/=]+$/.test(compact) && compact.length >= 16) {
    const padded = compact.length % 4 === 0 ? compact : compact + "=".repeat(4 - compact.length % 4);
    const decoded = Buffer.from(padded, "base64").toString("utf8").trim();
    if (/(?:ss|vless|vmess|trojan|hysteria2|hy2|tuic|wireguard|wg|socks5?|https?):\/\//i.test(decoded)) {
      return decoded;
    }
  }
  return trimmed;
}
function computeNodeFingerprint(node) {
  const cred = node.uuid || node.password || node.username || "";
  const payload = `${node.protocol}|${node.host.toLowerCase()}|${node.port}|${node.cipher || ""}|${cred}`;
  return crypto6.createHash("sha256").update(payload).digest("hex").slice(0, 20);
}
function deduplicateNodes(nodes) {
  const seen = /* @__PURE__ */ new Set();
  const unique = [];
  let duplicatesRemoved = 0;
  for (const node of nodes) {
    const fp = computeNodeFingerprint(node);
    if (seen.has(fp)) {
      duplicatesRemoved++;
      continue;
    }
    seen.add(fp);
    unique.push(node);
    if (unique.length >= MAX_NODES_PER_SOURCE) break;
  }
  return { unique, duplicatesRemoved };
}
async function fetchAndParseSubscriptionUrl(rawUrl) {
  const check = await validateSubscriptionUrl(rawUrl);
  if (!check.ok) {
    return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: check.error };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    let currentUrl = check.url.toString();
    let res = null;
    for (let hop = 0; hop <= 3; hop++) {
      res = await fetch(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "Happ/1.0 (VPN Panel Aggregator)",
          Accept: "text/plain,*/*"
        }
      });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (!loc || hop === 3) {
          return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: "\u0421\u043B\u0438\u0448\u043A\u043E\u043C \u043C\u043D\u043E\u0433\u043E \u043F\u0435\u0440\u0435\u043D\u0430\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u0439 \u043F\u0440\u0438 \u0437\u0430\u0433\u0440\u0443\u0437\u043A\u0435 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." };
        }
        const nextUrl = new URL(loc, currentUrl).toString();
        const hopCheck = await validateSubscriptionUrl(nextUrl);
        if (!hopCheck.ok) {
          return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: hopCheck.error };
        }
        currentUrl = hopCheck.url.toString();
        continue;
      }
      break;
    }
    if (!res || !res.ok) {
      return {
        nodes: [],
        totalLines: 0,
        duplicatesRemoved: 0,
        parseErrors: 0,
        error: `\u0421\u0435\u0440\u0432\u0435\u0440 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u0432\u0435\u0440\u043D\u0443\u043B HTTP ${res?.status ?? "\u043E\u0448\u0438\u0431\u043A\u0430"}.`
      };
    }
    const lenHeader = Number(res.headers.get("content-length") || "0");
    if (lenHeader > MAX_RESPONSE_BYTES) {
      return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: "\u0424\u0430\u0439\u043B \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u0441\u043B\u0438\u0448\u043A\u043E\u043C \u0431\u043E\u043B\u044C\u0448\u043E\u0439 (\u043C\u0430\u043A\u0441. 1 \u041C\u0411)." };
    }
    const buf = await res.arrayBuffer();
    if (buf.byteLength > MAX_RESPONSE_BYTES) {
      return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: "\u0424\u0430\u0439\u043B \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u0441\u043B\u0438\u0448\u043A\u043E\u043C \u0431\u043E\u043B\u044C\u0448\u043E\u0439 (\u043C\u0430\u043A\u0441. 1 \u041C\u0411)." };
    }
    const rawBody = Buffer.from(buf).toString("utf8");
    const decodedText = decodeSubscriptionBody(rawBody);
    const lines = decodedText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#") && !l.trim().startsWith("//"));
    const { parsed, errors } = parseManyNodeUris(decodedText);
    const { unique, duplicatesRemoved } = deduplicateNodes(parsed);
    if (unique.length === 0) {
      return {
        nodes: [],
        totalLines: lines.length,
        duplicatesRemoved,
        parseErrors: errors.length,
        error: "\u041F\u043E \u0441\u0441\u044B\u043B\u043A\u0435 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u043E \u043D\u0438 \u043E\u0434\u043D\u043E\u0433\u043E \u043F\u043E\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u0435\u043C\u043E\u0433\u043E \u0443\u0437\u043B\u0430."
      };
    }
    return {
      nodes: unique,
      totalLines: lines.length,
      duplicatesRemoved,
      parseErrors: errors.length
    };
  } catch (err) {
    const msg = err instanceof Error && err.name === "AbortError" ? "\u0422\u0430\u0439\u043C\u0430\u0443\u0442 \u0437\u0430\u0433\u0440\u0443\u0437\u043A\u0438 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 (8 \u0441\u0435\u043A)." : err instanceof Error ? err.message : "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0437\u0430\u0433\u0440\u0443\u0437\u0438\u0442\u044C \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0443.";
    return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: msg };
  } finally {
    clearTimeout(timer);
  }
}

// server/subscriptions.ts
function countryToFlag(code) {
  const cc = (code || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return "";
  return String.fromCodePoint(...[...cc].map((ch) => 127397 + ch.charCodeAt(0)));
}
function formatRemarkTemplate(template, ctx) {
  const rawTpl = (template || "").trim();
  const country = (ctx.srv.country || "").trim().toUpperCase();
  const flag = countryToFlag(country);
  if (!rawTpl) {
    const countryPrefix = country ? `[${country}] ` : "";
    const protoSuffix = ctx.proto ? ` [${ctx.proto}]` : "";
    return `${countryPrefix}${ctx.srv.name}${protoSuffix} - ${ctx.user.name}`;
  }
  const used = (ctx.user.uploadBytes || 0) + (ctx.user.downloadBytes || 0);
  const limitBytes = ctx.user.trafficLimitGb ? ctx.user.trafficLimitGb * 1024 ** 3 : 0;
  const leftText = limitBytes > 0 ? formatBytes(Math.max(0, limitBytes - used)) : "\u221E";
  const usedText = formatBytes(used);
  const limitText = ctx.user.trafficLimitGb ? `${ctx.user.trafficLimitGb} GB` : "\u221E";
  let daysText = "\u221E";
  let expireText = "\u221E";
  if (ctx.user.onHold) {
    daysText = "hold";
    expireText = "hold";
  } else if (ctx.user.expiresAt) {
    expireText = ctx.user.expiresAt;
    const ms = Date.parse(`${ctx.user.expiresAt}T23:59:59Z`) - Date.now();
    if (!Number.isNaN(ms)) {
      daysText = String(Math.max(0, Math.ceil(ms / 864e5)));
    }
  }
  const result = rawTpl.replace(/\{FLAG\}/gi, flag).replace(/\{COUNTRY\}/gi, country).replace(/\{NAME\}/gi, ctx.srv.name).replace(/\{PROTO\}/gi, ctx.proto).replace(/\{USER\}/gi, ctx.user.name).replace(/\{LEFT\}/gi, leftText).replace(/\{USED\}/gi, usedText).replace(/\{LIMIT\}/gi, limitText).replace(/\{DAYS\}/gi, daysText).replace(/\{EXPIRE\}/gi, expireText).replace(/\s{2,}/g, " ").replace(/^[\s·|-]+|[\s·|-]+$/g, "").trim();
  return result || `${ctx.srv.name} - ${ctx.user.name}`;
}
function buildServerTag(user, srv, suffix = "", remarkTemplate) {
  return formatRemarkTemplate(remarkTemplate, { user, srv, proto: suffix });
}
function externalProtoLabel(srv) {
  const proto = srv.externalNode?.protocol || "shadowsocks";
  switch (proto) {
    case "vless-reality":
      return "VLESS";
    case "vmess":
      return "VMess";
    case "trojan":
      return "Trojan";
    case "shadowsocks":
      return srv.externalNode?.cipher?.startsWith("2022-") ? "SS-2022" : "SS";
    case "hysteria2":
      return "Hy2";
    case "tuic":
      return "TUIC";
    case "wireguard":
      return "WG";
    case "socks":
      return "SOCKS5";
    case "http":
      return "HTTP";
    default:
      return String(proto).toUpperCase();
  }
}
function isExternalServer(srv) {
  return srv.nodeMode === "external" && Boolean(srv.externalNode);
}
function buildUserVlessLinks(user, servers, remarkTemplate) {
  return servers.filter((srv) => !isExternalServer(srv)).map((srv) => ({
    serverId: srv.id,
    serverName: srv.name,
    country: srv.country,
    link: buildVlessLink(
      { name: buildServerTag(user, srv, "VLESS", remarkTemplate), uuid: user.uuid },
      {
        serverAddress: srv.address,
        port: srv.port,
        sni: srv.sni,
        fingerprint: srv.fingerprint,
        flow: srv.flow,
        networkType: srv.networkType,
        publicKey: srv.publicKey,
        shortIds: srv.shortIds
      }
    )
  }));
}
function buildUserShadowsocksLinks(user, servers, remarkTemplate) {
  const out = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === "shadowsocks") {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: "shadowsocks",
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name
          )
        });
      }
      continue;
    }
    if (!user.ssPassword || !srv.ssEnabled || srv.ssPort <= 0) continue;
    const cipher = srv.ssCipher || "2022-blake3-aes-256-gcm";
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: "shadowsocks",
      link: buildShadowsocksLink({
        tag: buildServerTag(user, srv, cipher.startsWith("2022-") ? "SS-2022" : "SS", remarkTemplate),
        serverAddress: srv.address,
        port: srv.ssPort,
        cipher,
        serverKey: srv.ssServerKey || "",
        userKey: user.ssPassword
      })
    });
  }
  return out;
}
function buildUserHysteria2Links(user, servers, remarkTemplate) {
  const out = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === "hysteria2") {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: "hysteria2",
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, "Hy2", remarkTemplate) : srv.name
          )
        });
      }
      continue;
    }
    if (!user.hy2Password || !srv.hy2Enabled || srv.hy2Port <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: "hysteria2",
      link: buildHysteria2Link({
        tag: buildServerTag(user, srv, "Hy2", remarkTemplate),
        serverAddress: srv.address,
        port: srv.hy2Port,
        password: `${user.name}:${user.hy2Password}`,
        sni: srv.hy2Sni || srv.sni,
        insecure: srv.hy2Insecure,
        obfsPassword: srv.hy2ObfsPassword || void 0
      })
    });
  }
  return out;
}
function buildUserVmessLinks(user, servers, remarkTemplate) {
  const out = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === "vmess") {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: "vmess",
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, "VMess", remarkTemplate) : srv.name
          )
        });
      }
      continue;
    }
    if (!srv.vmessEnabled || (srv.vmessPort || 0) <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: "vmess",
      link: buildVmessLink({
        tag: buildServerTag(user, srv, "VMess", remarkTemplate),
        serverAddress: srv.address,
        port: srv.vmessPort || 10086,
        uuid: user.uuid,
        security: srv.vmessSecurity || "auto",
        network: srv.vmessNetwork || "ws",
        path: srv.vmessPath || "/vmess",
        host: srv.vmessHost || srv.sni,
        tls: Boolean(srv.vmessTls),
        sni: srv.vmessHost || srv.sni
      })
    });
  }
  return out;
}
function buildUserTrojanLinks(user, servers, remarkTemplate) {
  const out = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === "trojan") {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: "trojan",
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, "Trojan", remarkTemplate) : srv.name
          )
        });
      }
      continue;
    }
    if (!user.trojanPassword || !srv.trojanEnabled || (srv.trojanPort || 0) <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: "trojan",
      link: buildTrojanLink({
        tag: buildServerTag(user, srv, "Trojan", remarkTemplate),
        serverAddress: srv.address,
        port: srv.trojanPort || 8444,
        password: user.trojanPassword || "",
        sni: srv.trojanSni || srv.sni,
        allowInsecure: Boolean(srv.trojanAllowInsecure)
      })
    });
  }
  return out;
}
function buildAllProtocolLinks(user, servers, remarkTemplate) {
  const managed = servers.filter((s) => !isExternalServer(s));
  const external = servers.filter((s) => isExternalServer(s));
  const vless = buildUserVlessLinks(user, managed, remarkTemplate).map((item) => ({
    ...item,
    protocol: "vless-reality"
  }));
  const vmess = buildUserVmessLinks(user, managed, remarkTemplate);
  const trojan = buildUserTrojanLinks(user, managed, remarkTemplate);
  const ss = buildUserShadowsocksLinks(user, managed, remarkTemplate);
  const hy2 = buildUserHysteria2Links(user, managed, remarkTemplate);
  const extItems = external.map((srv) => ({
    serverId: srv.id,
    serverName: srv.name,
    country: srv.country,
    protocol: srv.externalNode.protocol,
    link: formatExternalNodeUri(
      srv.externalNode,
      remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name
    )
  }));
  return [...vless, ...vmess, ...trojan, ...ss, ...hy2, ...extItems];
}
function buildLinesBase64(lines) {
  return Buffer.from(lines.join("\n") + (lines.length ? "\n" : ""), "utf8").toString("base64");
}
function buildHappRoutingProfile(preset = "balanced-ru") {
  if (preset === "global-proxy") {
    return {
      Name: "Global-Proxy",
      GlobalProxy: "true",
      RemoteDNSType: "DoH",
      RemoteDNSDomain: "https://1.1.1.1/dns-query",
      RemoteDNSIP: "1.1.1.1",
      DomesticDNSType: "DoH",
      DomesticDNSDomain: "https://77.88.8.8/dns-query",
      DomesticDNSIP: "77.88.8.8",
      DomainStrategy: "IPIfNonMatch",
      RouteOrder: "block-proxy-direct",
      DirectSites: [],
      DirectIp: ["geoip:private"],
      ProxySites: [],
      ProxyIp: [],
      BlockSites: ["geosite:category-ads-all"],
      BlockIp: [],
      FakeDNS: "false"
    };
  }
  if (preset === "privacy-strict") {
    return {
      Name: "Privacy-Strict",
      GlobalProxy: "true",
      RemoteDNSType: "DoH",
      RemoteDNSDomain: "https://dns.quad9.net/dns-query",
      RemoteDNSIP: "9.9.9.9",
      DomesticDNSType: "DoH",
      DomesticDNSDomain: "https://77.88.8.8/dns-query",
      DomesticDNSIP: "77.88.8.8",
      DomainStrategy: "IPIfNonMatch",
      RouteOrder: "block-direct-proxy",
      DirectSites: ["geosite:private"],
      DirectIp: ["geoip:private"],
      ProxySites: [],
      ProxyIp: [],
      BlockSites: ["geosite:category-ads-all", "geosite:win-spy", "domain:bittorrent.com"],
      BlockIp: [],
      FakeDNS: "false"
    };
  }
  return {
    Name: "Smart-RU-Direct",
    GlobalProxy: "true",
    RemoteDNSType: "DoH",
    RemoteDNSDomain: "https://1.1.1.1/dns-query",
    RemoteDNSIP: "1.1.1.1",
    DomesticDNSType: "DoH",
    DomesticDNSDomain: "https://77.88.8.8/dns-query",
    DomesticDNSIP: "77.88.8.8",
    DomainStrategy: "IPIfNonMatch",
    RouteOrder: "block-direct-proxy",
    DirectSites: ["geosite:category-ru", "geosite:private", "domain:.ru", "domain:.su", "domain:.\u0440\u0444"],
    DirectIp: ["geoip:ru", "geoip:private"],
    ProxySites: ["geosite:youtube", "geosite:telegram", "geosite:openai", "geosite:google"],
    ProxyIp: [],
    BlockSites: ["geosite:category-ads-all"],
    BlockIp: [],
    FakeDNS: "false"
  };
}
function buildHappRoutingDeepLink(preset = "balanced-ru") {
  const json = JSON.stringify(buildHappRoutingProfile(preset));
  const b64 = Buffer.from(json, "utf8").toString("base64");
  return `happ://routing/onadd/${b64}`;
}
function buildHappAddDeepLink(subscriptionUrl) {
  return `happ://add/${subscriptionUrl}`;
}
function b64Utf8(value) {
  return Buffer.from(value, "utf8").toString("base64");
}
function buildHappHeaders(meta) {
  const safeTitle = (meta.profileTitle || "Xray Panel").trim().slice(0, 25);
  const routingB64 = Buffer.from(JSON.stringify(buildHappRoutingProfile(meta.routingPreset)), "utf8").toString("base64");
  const headers = {
    "Profile-Title": `base64:${b64Utf8(safeTitle)}`,
    "Profile-Update-Interval": String(Math.max(1, Math.min(168, Math.round(meta.updateIntervalHours || 6)))),
    "Subscription-Userinfo": `upload=${Math.max(0, Math.round(meta.uploadBytes))}; download=${Math.max(0, Math.round(meta.downloadBytes))}; total=${Math.max(0, Math.round(meta.totalBytes))}; expire=${Math.max(0, Math.round(meta.expireEpoch))}`,
    "Happ-Routing": `happ://routing/onadd/${routingB64}`
  };
  if (meta.webPageUrl) headers["Profile-Web-Page-Url"] = meta.webPageUrl;
  if (meta.supportUrl) headers["Support-Url"] = meta.supportUrl;
  if (meta.announceText) headers["Announce"] = `base64:${b64Utf8(meta.announceText.slice(0, 240))}`;
  return headers;
}
function buildHappSubscriptionBody(user, servers, meta) {
  const safeTitle = (meta.profileTitle || "Xray Panel").trim().slice(0, 25);
  const routingB64 = Buffer.from(JSON.stringify(buildHappRoutingProfile(meta.routingPreset)), "utf8").toString("base64");
  const directives = [
    `#profile-title: base64:${b64Utf8(safeTitle)}`,
    `#profile-update-interval: ${Math.max(1, Math.min(168, Math.round(meta.updateIntervalHours || 6)))}`,
    `#subscription-userinfo: upload=${Math.max(0, Math.round(meta.uploadBytes))}; download=${Math.max(0, Math.round(meta.downloadBytes))}; total=${Math.max(0, Math.round(meta.totalBytes))}; expire=${Math.max(0, Math.round(meta.expireEpoch))}`,
    `#routing: happ://routing/onadd/${routingB64}`
  ];
  if (meta.webPageUrl) directives.push(`#profile-web-page-url: ${meta.webPageUrl}`);
  if (meta.supportUrl) directives.push(`#support-url: ${meta.supportUrl}`);
  if (meta.announceText) directives.push(`#announce: base64:${b64Utf8(meta.announceText.slice(0, 240))}`);
  if (meta.enableFragment) directives.push("#enable-fragment: true");
  const links = buildAllProtocolLinks(user, servers, meta.remarkTemplate).map((item) => item.link);
  return [...directives, "", ...links, ""].join("\n");
}
function yamlStr(value) {
  return JSON.stringify(value);
}
function buildClashYaml(user, servers, remarkTemplate) {
  const proxyNames = [];
  const proxyEntries = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      const extName = remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name;
      const obj = parsedNodeToClashProxy(srv.externalNode, extName);
      proxyNames.push(extName);
      const lines = [];
      for (const [k, v] of Object.entries(obj)) {
        if (v === void 0) continue;
        const prefix = lines.length === 0 ? "  - " : "    ";
        if (v && typeof v === "object" && !Array.isArray(v)) {
          lines.push(`${prefix}${k}:`);
          for (const [sk, sv] of Object.entries(v)) {
            if (sv && typeof sv === "object" && !Array.isArray(sv)) {
              lines.push(`      ${sk}:`);
              for (const [tk, tv] of Object.entries(sv)) {
                lines.push(`        ${tk}: ${typeof tv === "string" ? yamlStr(tv) : String(tv)}`);
              }
            } else {
              lines.push(`      ${sk}: ${typeof sv === "string" ? yamlStr(sv) : JSON.stringify(sv)}`);
            }
          }
        } else {
          lines.push(`${prefix}${k}: ${typeof v === "string" ? yamlStr(v) : JSON.stringify(v)}`);
        }
      }
      proxyEntries.push(lines.join("\n"));
      continue;
    }
    const vlessName = buildServerTag(user, srv, "VLESS", remarkTemplate);
    proxyNames.push(vlessName);
    const vlessLines = [
      `  - name: ${yamlStr(vlessName)}`,
      `    type: vless`,
      `    server: ${yamlStr(srv.address)}`,
      `    port: ${srv.port}`,
      `    uuid: ${yamlStr(user.uuid)}`,
      `    network: ${yamlStr(srv.networkType)}`,
      `    tls: true`,
      `    udp: true`,
      `    servername: ${yamlStr(srv.sni)}`,
      `    client-fingerprint: ${yamlStr(srv.fingerprint)}`
    ];
    if (srv.flow && srv.networkType === "tcp") {
      vlessLines.push(`    flow: ${yamlStr(srv.flow)}`);
    }
    vlessLines.push(`    reality-opts:`);
    vlessLines.push(`      public-key: ${yamlStr(srv.publicKey)}`);
    vlessLines.push(`      short-id: ${yamlStr(srv.shortIds[0] || "")}`);
    proxyEntries.push(vlessLines.join("\n"));
    if (srv.vmessEnabled && (srv.vmessPort || 0) > 0) {
      const vmessName = buildServerTag(user, srv, "VMess", remarkTemplate);
      const net4 = srv.vmessNetwork === "tcp" ? "tcp" : "ws";
      proxyNames.push(vmessName);
      const vmLines = [
        `  - name: ${yamlStr(vmessName)}`,
        `    type: vmess`,
        `    server: ${yamlStr(srv.address)}`,
        `    port: ${srv.vmessPort}`,
        `    uuid: ${yamlStr(user.uuid)}`,
        `    alterId: 0`,
        `    cipher: ${yamlStr(srv.vmessSecurity || "auto")}`,
        `    udp: true`,
        `    tls: ${srv.vmessTls ? "true" : "false"}`,
        `    network: ${yamlStr(net4)}`
      ];
      if (srv.vmessTls && (srv.vmessHost || srv.sni)) {
        vmLines.push(`    servername: ${yamlStr(srv.vmessHost || srv.sni)}`);
      }
      if (net4 === "ws") {
        vmLines.push(`    ws-opts:`);
        vmLines.push(`      path: ${yamlStr(srv.vmessPath || "/vmess")}`);
        if (srv.vmessHost || srv.sni) {
          vmLines.push(`      headers:`);
          vmLines.push(`        Host: ${yamlStr(srv.vmessHost || srv.sni)}`);
        }
      }
      proxyEntries.push(vmLines.join("\n"));
    }
    if (srv.ssEnabled && srv.ssPort > 0 && user.ssPassword) {
      const ssName = buildServerTag(user, srv, "SS-2022", remarkTemplate);
      proxyNames.push(ssName);
      const cipher = srv.ssCipher || "2022-blake3-aes-256-gcm";
      const password = cipher.startsWith("2022-") && srv.ssServerKey ? `${srv.ssServerKey}:${user.ssPassword}` : user.ssPassword;
      proxyEntries.push(
        [
          `  - name: ${yamlStr(ssName)}`,
          `    type: ss`,
          `    server: ${yamlStr(srv.address)}`,
          `    port: ${srv.ssPort}`,
          `    cipher: ${yamlStr(cipher)}`,
          `    password: ${yamlStr(password)}`,
          `    udp: true`
        ].join("\n")
      );
    }
    if (srv.trojanEnabled && (srv.trojanPort || 0) > 0 && user.trojanPassword) {
      const trojanName = buildServerTag(user, srv, "Trojan", remarkTemplate);
      proxyNames.push(trojanName);
      proxyEntries.push(
        [
          `  - name: ${yamlStr(trojanName)}`,
          `    type: trojan`,
          `    server: ${yamlStr(srv.address)}`,
          `    port: ${srv.trojanPort}`,
          `    password: ${yamlStr(user.trojanPassword)}`,
          `    sni: ${yamlStr(srv.trojanSni || srv.sni)}`,
          `    skip-cert-verify: ${srv.trojanAllowInsecure ? "true" : "false"}`,
          `    udp: true`
        ].join("\n")
      );
    }
    if (srv.hy2Enabled && srv.hy2Port > 0 && user.hy2Password) {
      const hy2Name = buildServerTag(user, srv, "Hy2", remarkTemplate);
      proxyNames.push(hy2Name);
      const hy2Lines = [
        `  - name: ${yamlStr(hy2Name)}`,
        `    type: hysteria2`,
        `    server: ${yamlStr(srv.address)}`,
        `    port: ${srv.hy2Port}`,
        `    password: ${yamlStr(`${user.name}:${user.hy2Password}`)}`,
        `    sni: ${yamlStr(srv.hy2Sni || srv.sni)}`,
        `    skip-cert-verify: ${srv.hy2Insecure ? "true" : "false"}`
      ];
      if (srv.hy2ObfsPassword) {
        hy2Lines.push(`    obfs: salamander`);
        hy2Lines.push(`    obfs-password: ${yamlStr(srv.hy2ObfsPassword)}`);
      }
      proxyEntries.push(hy2Lines.join("\n"));
    }
  }
  const groupMembers = proxyNames.map((n) => `      - ${yamlStr(n)}`).join("\n");
  return [
    "port: 7890",
    "socks-port: 7891",
    "allow-lan: false",
    "mode: rule",
    "log-level: info",
    "",
    "proxies:",
    proxyEntries.length ? proxyEntries.join("\n") : "  []",
    "",
    "proxy-groups:",
    '  - name: "Auto-Select"',
    "    type: url-test",
    '    url: "https://www.gstatic.com/generate_204"',
    "    interval: 300",
    "    proxies:",
    groupMembers || "      - DIRECT",
    '  - name: "VPN"',
    "    type: select",
    "    proxies:",
    '      - "Auto-Select"',
    groupMembers || "      - DIRECT",
    "      - DIRECT",
    "",
    "rules:",
    "  - GEOIP,LAN,DIRECT,no-resolve",
    "  - MATCH,VPN",
    ""
  ].join("\n");
}
function buildSingboxJson(user, servers, remarkTemplate) {
  const tags = [];
  const outbounds = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      const extTag = remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name;
      tags.push(extTag);
      outbounds.push(parsedNodeToSingboxOutbound(srv.externalNode, extTag));
      continue;
    }
    const vlessTag = buildServerTag(user, srv, "VLESS", remarkTemplate);
    tags.push(vlessTag);
    const vlessOut = {
      type: "vless",
      tag: vlessTag,
      server: srv.address,
      server_port: srv.port,
      uuid: user.uuid,
      tls: {
        enabled: true,
        server_name: srv.sni,
        utls: {
          enabled: true,
          fingerprint: srv.fingerprint
        },
        reality: {
          enabled: true,
          public_key: srv.publicKey,
          short_id: srv.shortIds[0] || ""
        }
      }
    };
    if (srv.flow && srv.networkType === "tcp") {
      vlessOut.flow = srv.flow;
    }
    outbounds.push(vlessOut);
    if (srv.vmessEnabled && (srv.vmessPort || 0) > 0) {
      const vmessTag = buildServerTag(user, srv, "VMess", remarkTemplate);
      const net4 = srv.vmessNetwork === "tcp" ? "tcp" : "ws";
      tags.push(vmessTag);
      const vmOut = {
        type: "vmess",
        tag: vmessTag,
        server: srv.address,
        server_port: srv.vmessPort,
        uuid: user.uuid,
        security: srv.vmessSecurity || "auto",
        alter_id: 0
      };
      if (srv.vmessTls) {
        vmOut.tls = {
          enabled: true,
          server_name: srv.vmessHost || srv.sni
        };
      }
      if (net4 === "ws") {
        const transport = {
          type: "ws",
          path: srv.vmessPath || "/vmess"
        };
        if (srv.vmessHost || srv.sni) {
          transport.headers = { Host: srv.vmessHost || srv.sni };
        }
        vmOut.transport = transport;
      }
      outbounds.push(vmOut);
    }
    if (srv.ssEnabled && srv.ssPort > 0 && user.ssPassword) {
      const ssTag = buildServerTag(user, srv, "SS-2022", remarkTemplate);
      tags.push(ssTag);
      const cipher = srv.ssCipher || "2022-blake3-aes-256-gcm";
      outbounds.push({
        type: "shadowsocks",
        tag: ssTag,
        server: srv.address,
        server_port: srv.ssPort,
        method: cipher,
        password: cipher.startsWith("2022-") && srv.ssServerKey ? `${srv.ssServerKey}:${user.ssPassword}` : user.ssPassword
      });
    }
    if (srv.trojanEnabled && (srv.trojanPort || 0) > 0 && user.trojanPassword) {
      const trojanTag = buildServerTag(user, srv, "Trojan", remarkTemplate);
      tags.push(trojanTag);
      outbounds.push({
        type: "trojan",
        tag: trojanTag,
        server: srv.address,
        server_port: srv.trojanPort,
        password: user.trojanPassword,
        tls: {
          enabled: true,
          server_name: srv.trojanSni || srv.sni,
          insecure: Boolean(srv.trojanAllowInsecure)
        }
      });
    }
    if (srv.hy2Enabled && srv.hy2Port > 0 && user.hy2Password) {
      const hy2Tag = buildServerTag(user, srv, "Hy2", remarkTemplate);
      tags.push(hy2Tag);
      const hy2Out = {
        type: "hysteria2",
        tag: hy2Tag,
        server: srv.address,
        server_port: srv.hy2Port,
        password: `${user.name}:${user.hy2Password}`,
        tls: {
          enabled: true,
          server_name: srv.hy2Sni || srv.sni,
          insecure: Boolean(srv.hy2Insecure)
        }
      };
      if (srv.hy2ObfsPassword) {
        hy2Out.obfs = {
          type: "salamander",
          password: srv.hy2ObfsPassword
        };
      }
      outbounds.push(hy2Out);
    }
  }
  const config = {
    log: { level: "warn" },
    outbounds: [
      {
        type: "selector",
        tag: "proxy",
        outbounds: tags.length > 0 ? ["auto", ...tags, "direct"] : ["direct"]
      },
      {
        type: "urltest",
        tag: "auto",
        outbounds: tags.length > 0 ? tags : ["direct"],
        url: "https://www.gstatic.com/generate_204",
        interval: "5m"
      },
      ...outbounds,
      { type: "direct", tag: "direct" },
      { type: "block", tag: "block" }
    ],
    route: {
      rules: [{ ip_is_private: true, outbound: "direct" }],
      final: "proxy"
    }
  };
  return JSON.stringify(config, null, 2);
}

// server/v15Mega.ts
import crypto7 from "node:crypto";
import net3 from "node:net";
var ACCENT_PALETTES = {
  mint: { label: "\u041C\u044F\u0442\u0430", accent: "#5EE6C1", ink: "#04221A", orb: "rgba(94, 230, 193, .24)" },
  cyan: { label: "\u041D\u0435\u043E\u043D", accent: "#38BDF8", ink: "#041C2B", orb: "rgba(56, 189, 248, .24)" },
  violet: { label: "\u0410\u043C\u0435\u0442\u0438\u0441\u0442", accent: "#A78BFA", ink: "#180E33", orb: "rgba(167, 139, 250, .24)" },
  amber: { label: "\u042F\u043D\u0442\u0430\u0440\u044C", accent: "#FBBF24", ink: "#291B02", orb: "rgba(251, 191, 36, .22)" },
  rose: { label: "\u041A\u043E\u0440\u0430\u043B\u043B", accent: "#FB7185", ink: "#2B0710", orb: "rgba(251, 113, 133, .22)" }
};
function escapeHtmlSafe(raw) {
  return String(raw).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
var COUNTRY_RULES = [
  { code: "DE", flag: "\u{1F1E9}\u{1F1EA}", label: "\u0413\u0435\u0440\u043C\u0430\u043D\u0438\u044F", patterns: [/🇩🇪/, /\b(de|deu|germany|deutschland|frankfurt|berlin|munich|nuremberg|falkenstein)\b/i] },
  { code: "NL", flag: "\u{1F1F3}\u{1F1F1}", label: "\u041D\u0438\u0434\u0435\u0440\u043B\u0430\u043D\u0434\u044B", patterns: [/🇳🇱/, /\b(nl|nld|netherlands|holland|amsterdam|rotterdam|dronten)\b/i] },
  { code: "FI", flag: "\u{1F1EB}\u{1F1EE}", label: "\u0424\u0438\u043D\u043B\u044F\u043D\u0434\u0438\u044F", patterns: [/🇫🇮/, /\b(fi|fin|finland|helsinki|tuusula)\b/i] },
  { code: "SE", flag: "\u{1F1F8}\u{1F1EA}", label: "\u0428\u0432\u0435\u0446\u0438\u044F", patterns: [/🇸🇪/, /\b(se|swe|sweden|stockholm|malmo|gothenburg)\b/i] },
  { code: "US", flag: "\u{1F1FA}\u{1F1F8}", label: "\u0421\u0428\u0410", patterns: [/🇺🇸/, /\b(us|usa|united states|america|new york|nyc|los angeles|dallas|miami|chicago|seattle|ashburn|atlanta|san jose)\b/i] },
  { code: "GB", flag: "\u{1F1EC}\u{1F1E7}", label: "\u0412\u0435\u043B\u0438\u043A\u043E\u0431\u0440\u0438\u0442\u0430\u043D\u0438\u044F", patterns: [/🇬🇧/, /\b(gb|uk|britain|england|london|manchester)\b/i] },
  { code: "FR", flag: "\u{1F1EB}\u{1F1F7}", label: "\u0424\u0440\u0430\u043D\u0446\u0438\u044F", patterns: [/🇫🇷/, /\b(fr|fra|france|paris|marseille|strasbourg|gravelines)\b/i] },
  { code: "PL", flag: "\u{1F1F5}\u{1F1F1}", label: "\u041F\u043E\u043B\u044C\u0448\u0430", patterns: [/🇵🇱/, /\b(pl|pol|poland|warsaw|krakow|gdansk)\b/i] },
  { code: "TR", flag: "\u{1F1F9}\u{1F1F7}", label: "\u0422\u0443\u0440\u0446\u0438\u044F", patterns: [/🇹🇷/, /\b(tr|tur|turkey|turkiye|istanbul|ankara|izmir)\b/i] },
  { code: "RU", flag: "\u{1F1F7}\u{1F1FA}", label: "\u0420\u043E\u0441\u0441\u0438\u044F", patterns: [/🇷🇺/, /\b(ru|rus|russia|moscow|spb|petersburg|novosibirsk|kazan)\b/i] },
  { code: "KZ", flag: "\u{1F1F0}\u{1F1FF}", label: "\u041A\u0430\u0437\u0430\u0445\u0441\u0442\u0430\u043D", patterns: [/🇰🇿/, /\b(kz|kaz|kazakhstan|almaty|astana)\b/i] },
  { code: "EE", flag: "\u{1F1EA}\u{1F1EA}", label: "\u042D\u0441\u0442\u043E\u043D\u0438\u044F", patterns: [/🇪🇪/, /\b(ee|est|estonia|tallinn)\b/i] },
  { code: "LV", flag: "\u{1F1F1}\u{1F1FB}", label: "\u041B\u0430\u0442\u0432\u0438\u044F", patterns: [/🇱🇻/, /\b(lv|lva|latvia|riga)\b/i] },
  { code: "LT", flag: "\u{1F1F1}\u{1F1F9}", label: "\u041B\u0438\u0442\u0432\u0430", patterns: [/🇱🇹/, /\b(lt|ltu|lithuania|vilnius|siauliai)\b/i] },
  { code: "CH", flag: "\u{1F1E8}\u{1F1ED}", label: "\u0428\u0432\u0435\u0439\u0446\u0430\u0440\u0438\u044F", patterns: [/🇨🇭/, /\b(ch|che|switzerland|zurich|geneva)\b/i] },
  { code: "AT", flag: "\u{1F1E6}\u{1F1F9}", label: "\u0410\u0432\u0441\u0442\u0440\u0438\u044F", patterns: [/🇦🇹/, /\b(at|aut|austria|vienna)\b/i] },
  { code: "IT", flag: "\u{1F1EE}\u{1F1F9}", label: "\u0418\u0442\u0430\u043B\u0438\u044F", patterns: [/🇮🇹/, /\b(it|ita|italy|milan|rome|turin)\b/i] },
  { code: "ES", flag: "\u{1F1EA}\u{1F1F8}", label: "\u0418\u0441\u043F\u0430\u043D\u0438\u044F", patterns: [/🇪🇸/, /\b(es|esp|spain|madrid|barcelona)\b/i] },
  { code: "NO", flag: "\u{1F1F3}\u{1F1F4}", label: "\u041D\u043E\u0440\u0432\u0435\u0433\u0438\u044F", patterns: [/🇳🇴/, /\b(no|nor|norway|oslo)\b/i] },
  { code: "CZ", flag: "\u{1F1E8}\u{1F1FF}", label: "\u0427\u0435\u0445\u0438\u044F", patterns: [/🇨🇿/, /\b(cz|cze|czech|prague)\b/i] },
  { code: "RO", flag: "\u{1F1F7}\u{1F1F4}", label: "\u0420\u0443\u043C\u044B\u043D\u0438\u044F", patterns: [/🇷🇴/, /\b(ro|rou|romania|bucharest)\b/i] },
  { code: "BG", flag: "\u{1F1E7}\u{1F1EC}", label: "\u0411\u043E\u043B\u0433\u0430\u0440\u0438\u044F", patterns: [/🇧🇬/, /\b(bg|bgr|bulgaria|sofia)\b/i] },
  { code: "UA", flag: "\u{1F1FA}\u{1F1E6}", label: "\u0423\u043A\u0440\u0430\u0438\u043D\u0430", patterns: [/🇺🇦/, /\b(ua|ukr|ukraine|kyiv|kiev)\b/i] },
  { code: "CA", flag: "\u{1F1E8}\u{1F1E6}", label: "\u041A\u0430\u043D\u0430\u0434\u0430", patterns: [/🇨🇦/, /\b(ca|can|canada|toronto|montreal|vancouver)\b/i] },
  { code: "JP", flag: "\u{1F1EF}\u{1F1F5}", label: "\u042F\u043F\u043E\u043D\u0438\u044F", patterns: [/🇯🇵/, /\b(jp|jpn|japan|tokyo|osaka)\b/i] },
  { code: "SG", flag: "\u{1F1F8}\u{1F1EC}", label: "\u0421\u0438\u043D\u0433\u0430\u043F\u0443\u0440", patterns: [/🇸🇬/, /\b(sg|sgp|singapore)\b/i] },
  { code: "HK", flag: "\u{1F1ED}\u{1F1F0}", label: "\u0413\u043E\u043D\u043A\u043E\u043D\u0433", patterns: [/🇭🇰/, /\b(hk|hkg|hong ?kong)\b/i] },
  { code: "KR", flag: "\u{1F1F0}\u{1F1F7}", label: "\u042E\u0436\u043D\u0430\u044F \u041A\u043E\u0440\u0435\u044F", patterns: [/🇰🇷/, /\b(kr|kor|korea|seoul)\b/i] },
  { code: "IN", flag: "\u{1F1EE}\u{1F1F3}", label: "\u0418\u043D\u0434\u0438\u044F", patterns: [/🇮🇳/, /\b(in|ind|india|mumbai|bangalore)\b/i] },
  { code: "AE", flag: "\u{1F1E6}\u{1F1EA}", label: "\u041E\u0410\u042D", patterns: [/🇦🇪/, /\b(ae|uae|dubai|abu dhabi)\b/i] },
  { code: "BR", flag: "\u{1F1E7}\u{1F1F7}", label: "\u0411\u0440\u0430\u0437\u0438\u043B\u0438\u044F", patterns: [/🇧🇷/, /\b(br|bra|brazil|sao paulo)\b/i] },
  { code: "AU", flag: "\u{1F1E6}\u{1F1FA}", label: "\u0410\u0432\u0441\u0442\u0440\u0430\u043B\u0438\u044F", patterns: [/🇦🇺/, /\b(au|aus|australia|sydney|melbourne)\b/i] },
  { code: "AM", flag: "\u{1F1E6}\u{1F1F2}", label: "\u0410\u0440\u043C\u0435\u043D\u0438\u044F", patterns: [/🇦🇲/, /\b(am|arm|armenia|yerevan)\b/i] },
  { code: "GE", flag: "\u{1F1EC}\u{1F1EA}", label: "\u0413\u0440\u0443\u0437\u0438\u044F", patterns: [/🇬🇪/, /\b(ge|geo|georgia|tbilisi)\b/i] },
  { code: "AZ", flag: "\u{1F1E6}\u{1F1FF}", label: "\u0410\u0437\u0435\u0440\u0431\u0430\u0439\u0434\u0436\u0430\u043D", patterns: [/🇦🇿/, /\b(az|aze|azerbaijan|baku)\b/i] }
];
function detectCountryFromName(text) {
  const input = String(text || "").trim();
  if (!input) return null;
  for (const rule of COUNTRY_RULES) {
    if (rule.patterns.some((rx) => rx.test(input))) {
      return { code: rule.code, flag: rule.flag, label: rule.label };
    }
  }
  return null;
}
function parseBulkUsersInput(rawText, defaults) {
  const lines = String(rawText || "").split(/\r?\n/);
  const rows = [];
  const errors = [];
  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const parts = trimmed.split(/[,;\t|]+/).map((p) => p.trim());
    const name = (parts[0] || "").replace(/[^\p{L}\p{N}._\- ]/gu, "").trim().slice(0, 40);
    if (!name || name.length < 2) {
      errors.push({ line: idx + 1, input: trimmed, error: "\u0418\u043C\u044F \u0434\u043E\u043B\u0436\u043D\u043E \u0441\u043E\u0434\u0435\u0440\u0436\u0430\u0442\u044C \u043C\u0438\u043D\u0438\u043C\u0443\u043C 2 \u0441\u0438\u043C\u0432\u043E\u043B\u0430." });
      return;
    }
    let trafficLimitGb = defaults.trafficLimitGb;
    if (parts[1] !== void 0 && parts[1] !== "") {
      if (/^(inf|unlimited|∞|0)$/i.test(parts[1])) {
        trafficLimitGb = null;
      } else {
        const num = Number(parts[1]);
        if (!Number.isFinite(num) || num < 0 || num > 1e5) {
          errors.push({ line: idx + 1, input: trimmed, error: `\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u043B\u0438\u043C\u0438\u0442 \u0413\u0411: ${parts[1]}` });
          return;
        }
        trafficLimitGb = num === 0 ? null : num;
      }
    }
    let durationDays = defaults.durationDays;
    if (parts[2] !== void 0 && parts[2] !== "") {
      if (/^(inf|forever|∞|0)$/i.test(parts[2])) {
        durationDays = null;
      } else {
        const days = Math.round(Number(parts[2]));
        if (!Number.isFinite(days) || days < 1 || days > 3650) {
          errors.push({ line: idx + 1, input: trimmed, error: `\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0441\u0440\u043E\u043A (\u0434\u043D\u0435\u0439): ${parts[2]}` });
          return;
        }
        durationDays = days;
      }
    }
    const notes = (parts[3] || "").slice(0, 140);
    rows.push({ line: idx + 1, name, trafficLimitGb, durationDays, notes });
  });
  return { rows, errors };
}
function isPrivateOrLocalIp(host) {
  const lower = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!lower) return true;
  if (lower === "localhost" || lower.endsWith(".local") || lower.endsWith(".internal")) return true;
  if (lower === "::1" || lower === "0.0.0.0" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
    return true;
  }
  if (net3.isIPv4(lower)) {
    const [a, b] = lower.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}
function validateWebhookUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 URL \u0432\u0435\u0431\u0445\u0443\u043A\u0430." };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: "\u0420\u0430\u0437\u0440\u0435\u0448\u0435\u043D\u044B \u0442\u043E\u043B\u044C\u043A\u043E https:// \u0438\u043B\u0438 http:// \u0430\u0434\u0440\u0435\u0441\u0430." };
  }
  if (isPrivateOrLocalIp(parsed.hostname)) {
    return { ok: false, error: "\u041B\u043E\u043A\u0430\u043B\u044C\u043D\u044B\u0435 \u0438 \u043F\u0440\u0438\u0432\u0430\u0442\u043D\u044B\u0435 \u0430\u0434\u0440\u0435\u0441\u0430 \u0437\u0430\u0431\u043B\u043E\u043A\u0438\u0440\u043E\u0432\u0430\u043D\u044B \u0432 \u0446\u0435\u043B\u044F\u0445 \u0431\u0435\u0437\u043E\u043F\u0430\u0441\u043D\u043E\u0441\u0442\u0438." };
  }
  return { ok: true, url: parsed };
}
function maskWebhookUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length === 0) return `${u.origin}/`;
    const masked = parts.map((p) => p.length > 10 ? `${p.slice(0, 4)}\u2022\u2022\u2022\u2022${p.slice(-3)}` : p);
    return `${u.origin}/${masked.join("/")}`;
  } catch {
    return "\u2022\u2022\u2022\u2022";
  }
}
function signWebhookBody(body, secret) {
  return crypto7.createHmac("sha256", secret).update(body, "utf8").digest("hex");
}
var EVENT_LABELS = {
  "user.created": "\u0421\u043E\u0437\u0434\u0430\u043D \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u044C",
  "user.expired": "\u0418\u0441\u0442\u0451\u043A \u0441\u0440\u043E\u043A \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u044F",
  "user.over_limit": "\u041F\u0440\u0435\u0432\u044B\u0448\u0435\u043D \u043B\u0438\u043C\u0438\u0442 \u0442\u0440\u0430\u0444\u0438\u043A\u0430",
  "invite.redeemed": "\u0410\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u043D \u043F\u0440\u043E\u043C\u043E\u043A\u043E\u0434",
  "server.down": "\u0421\u0435\u0440\u0432\u0435\u0440 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D",
  "server.recovered": "\u0421\u0435\u0440\u0432\u0435\u0440 \u0432\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u043B\u0435\u043D",
  "backup.created": "\u0421\u043E\u0437\u0434\u0430\u043D \u0431\u044D\u043A\u0430\u043F",
  "admin.login": "\u0412\u0445\u043E\u0434 \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u0430",
  "panel.digest": "\u0421\u0432\u043E\u0434\u043A\u0430 \u0441\u043E\u0441\u0442\u043E\u044F\u043D\u0438\u044F \u0441\u0435\u0442\u0438",
  "panel.test": "\u0422\u0435\u0441\u0442\u043E\u0432\u043E\u0435 \u0443\u0432\u0435\u0434\u043E\u043C\u043B\u0435\u043D\u0438\u0435"
};
function buildPanelDigestText(input) {
  const latencyPart = input.avgLatencyMs !== null ? `${input.avgLatencyMs} \u043C\u0441` : "\u2014";
  const healthPct = input.serversTotal > 0 ? Math.round(input.serversHealthy / input.serversTotal * 100) : 100;
  return [
    `${input.brandTitle} \u2014 \u043E\u043F\u0435\u0440\u0430\u0442\u0438\u0432\u043D\u0430\u044F \u0441\u0432\u043E\u0434\u043A\u0430`,
    `\u2022 \u041A\u043B\u0438\u0435\u043D\u0442\u044B: ${input.usersActive} \u0430\u043A\u0442\u0438\u0432. \u0438\u0437 ${input.usersTotal} (\u0438\u0441\u0442\u0435\u043A\u0430\u044E\u0442 \u22647 \u0434\u043D.: ${input.usersExpiringSoon}, \u043B\u0438\u043C\u0438\u0442: ${input.usersOverLimit})`,
    `\u2022 \u0422\u0440\u0430\u0444\u0438\u043A: ${input.trafficLabel}`,
    `\u2022 \u0423\u0437\u043B\u044B: ${input.serversHealthy}/${input.serversTotal} \u0436\u0438\u0432\u044B\u0445 (${healthPct}%), \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u043E: ${input.serversUnreachable}, \u0441\u0440. \u043F\u0438\u043D\u0433: ${latencyPart}`,
    `\u2022 \u0410\u043A\u0442\u0438\u0432\u043D\u044B\u0435 \u043F\u0440\u043E\u043C\u043E\u043A\u043E\u0434\u044B: ${input.invitesActive}`
  ].join("\n");
}
function getWebhookEventLabel(event) {
  return EVENT_LABELS[event] || event;
}
function buildWebhookPayload(rule, event, summary, details = {}) {
  const title = getWebhookEventLabel(event);
  const ts = (/* @__PURE__ */ new Date()).toISOString();
  if (rule.kind === "telegram") {
    const lines = [
      `<b>${escapeHtmlSafe(title)}</b>`,
      escapeHtmlSafe(summary),
      `<i>${escapeHtmlSafe(rule.name)} \xB7 ${escapeHtmlSafe(ts.slice(0, 19).replace("T", " "))} UTC</i>`
    ];
    return JSON.stringify({
      chat_id: rule.telegramChatId || void 0,
      text: lines.join("\n"),
      parse_mode: "HTML",
      disable_web_page_preview: true
    });
  }
  if (rule.kind === "discord") {
    return JSON.stringify({
      embeds: [
        {
          title,
          description: summary,
          color: event.includes("down") || event.includes("expired") || event.includes("limit") ? 16216437 : 6219457,
          footer: { text: rule.name },
          timestamp: ts
        }
      ]
    });
  }
  return JSON.stringify({
    event,
    title,
    summary,
    source: rule.name,
    timestamp: ts,
    data: details
  });
}
function applySubProfileFilter(servers, profile) {
  const protoSet = new Set((profile.protocols || []).map((p) => p.toLowerCase()));
  const countrySet = new Set((profile.countries || []).map((c) => c.toUpperCase()));
  const tagSet = new Set((profile.includeTags || []).map((t) => t.toLowerCase()));
  let out = servers.filter((s) => {
    if (profile.hideUnreachable && s.healthStatus === "unreachable") return false;
    if (protoSet.size > 0) {
      const p = (s.nodeMode === "external" ? s.externalProtocol || "other" : "vless-reality").toLowerCase();
      if (!protoSet.has(p)) return false;
    }
    if (countrySet.size > 0) {
      const c = (s.country || "").toUpperCase();
      if (!countrySet.has(c)) return false;
    }
    if (tagSet.size > 0) {
      const sTags = (s.tags || []).map((t) => t.toLowerCase());
      if (!sTags.some((t) => tagSet.has(t))) return false;
    }
    if (profile.maxLatencyMs && profile.maxLatencyMs > 0) {
      if (typeof s.latencyMs !== "number" || s.latencyMs > profile.maxLatencyMs) return false;
    }
    return true;
  });
  if (profile.sortByPing) {
    out = [...out].sort((a, b) => (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999));
  }
  if (profile.maxNodes && profile.maxNodes > 0) {
    out = out.slice(0, profile.maxNodes);
  }
  return out;
}
function renderPublicStatusPage(data) {
  const palette = ACCENT_PALETTES[data.accentPreset] || ACCENT_PALETTES.mint;
  const safeTitle = escapeHtmlSafe(data.brandTitle || "Xray Reality VPN");
  const safeLogo = escapeHtmlSafe((data.logoGlyph || "V").slice(0, 2));
  const safeFooter = escapeHtmlSafe(data.footerText || "\u041C\u043E\u043D\u0438\u0442\u043E\u0440\u0438\u043D\u0433 \u0443\u0437\u043B\u043E\u0432 \u0432 \u0440\u0435\u0430\u043B\u044C\u043D\u043E\u043C \u0432\u0440\u0435\u043C\u0435\u043D\u0438.");
  const safeSupport = data.supportUrl && /^https?:/i.test(data.supportUrl.trim()) ? escapeHtmlSafe(data.supportUrl.trim()) : "";
  const statusText = data.maintenanceMode ? "\u0422\u0435\u0445\u043D\u0438\u0447\u0435\u0441\u043A\u0438\u0435 \u0440\u0430\u0431\u043E\u0442\u044B" : data.totalNodes === 0 ? "\u0423\u0437\u043B\u044B \u043D\u0435 \u0434\u043E\u0431\u0430\u0432\u043B\u0435\u043D\u044B" : data.healthyNodes === data.totalNodes ? "\u0412\u0441\u0435 \u0441\u0438\u0441\u0442\u0435\u043C\u044B \u0440\u0430\u0431\u043E\u0442\u0430\u044E\u0442" : data.healthyNodes > 0 ? "\u0427\u0430\u0441\u0442\u0438\u0447\u043D\u0430\u044F \u0434\u043E\u0441\u0442\u0443\u043F\u043D\u043E\u0441\u0442\u044C" : "\u041F\u0440\u043E\u0431\u043B\u0435\u043C\u044B \u0441\u043E \u0441\u0432\u044F\u0437\u044C\u044E";
  const regionRows = data.regions.map((r) => {
    const pct = r.total > 0 ? Math.round(r.healthy / r.total * 100) : 0;
    const badge = r.healthy === r.total ? "\u0420\u0430\u0431\u043E\u0442\u0430\u0435\u0442" : r.healthy > 0 ? "\u0427\u0430\u0441\u0442\u0438\u0447\u043D\u043E" : "\u041D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u043E";
    return `<div class="region">
        <div>
          <div class="reg-name">${escapeHtmlSafe(r.country)}</div>
          <div class="reg-sub">${escapeHtmlSafe(`${r.healthy} \u0438\u0437 ${r.total} \u0443\u0437\u043B\u043E\u0432`)} ${r.avgLatencyMs !== null ? `\xB7 ${escapeHtmlSafe(String(r.avgLatencyMs))} \u043C\u0441` : ""}</div>
        </div>
        <div class="reg-right">
          <span class="chip ${r.healthy === r.total ? "on" : ""}">${badge}</span>
          <div class="mini-bar"><i style="width:${Math.max(r.total > 0 ? 4 : 0, pct)}%"></i></div>
        </div>
      </div>`;
  }).join("");
  const annRows = data.announcements.map(
    (a) => `<div class="ann">
        <div class="ann-head">
          <span class="ann-title">${escapeHtmlSafe(a.title)}</span>
          ${a.pinned ? '<span class="chip on">\u0412\u0430\u0436\u043D\u043E</span>' : ""}
        </div>
        <div class="ann-msg">${escapeHtmlSafe(a.message)}</div>
      </div>`
  ).join("");
  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${safeTitle} \u2014 \u0421\u0442\u0430\u0442\u0443\u0441 \u0441\u0435\u0442\u0438</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --orb: ${palette.orb};
      --ink: #EEF2F6;
      --ink-2: rgba(238,242,246,.64);
      --bg: #0C0F13;
      --glass: rgba(255,255,255,.08);
      --glass-strong: rgba(255,255,255,.14);
      --edge: rgba(255,255,255,.18);
      --shadow: 0 20px 50px rgba(0,0,0,.45);
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14,20,25,.64);
      --bg: #E7ECF1;
      --glass: rgba(255,255,255,.64);
      --glass-strong: rgba(255,255,255,.84);
      --edge: rgba(255,255,255,.88);
      --shadow: 0 18px 40px rgba(40,60,80,.14);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg); color: var(--ink); min-height: 100dvh;
      padding: 24px 16px 48px; -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(72px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; }
    .wrap { max-width: 680px; margin: 0 auto; display: grid; gap: 14px; }
    .glass {
      background: var(--glass); backdrop-filter: blur(28px) saturate(180%);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge); border-radius: 26px; padding: 20px; box-shadow: var(--shadow);
    }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
    }
    h1 { font-size: 20px; font-weight: 750; letter-spacing: -.02em; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; }
    .hero-pct { font-size: 36px; font-weight: 800; letter-spacing: -.03em; margin-top: 8px; font-variant-numeric: tabular-nums; }
    .chip {
      display: inline-flex; align-items: center; font-size: 12px; padding: 5px 11px; border-radius: 99px;
      border: 1px solid var(--edge); background: var(--glass-strong); color: var(--ink-2); cursor: pointer;
    }
    .chip.on { background: var(--accent); color: var(--accent-ink); border-color: transparent; font-weight: 700; }
    .maint {
      border-color: rgba(251,191,36,.45); background: rgba(251,191,36,.12);
      font-size: 13px; line-height: 1.5;
    }
    .region { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 0; }
    .region + .region { border-top: 1px solid rgba(255,255,255,.08); }
    .reg-name { font-size: 15px; font-weight: 650; }
    .reg-sub { font-size: 12px; color: var(--ink-2); margin-top: 2px; }
    .reg-right { display: grid; justify-items: end; gap: 6px; min-width: 110px; }
    .mini-bar { width: 96px; height: 6px; border-radius: 99px; background: rgba(255,255,255,.12); overflow: hidden; }
    .mini-bar > i { display: block; height: 100%; background: var(--accent); border-radius: 99px; }
    .ann { padding: 12px 0; }
    .ann + .ann { border-top: 1px solid rgba(255,255,255,.08); }
    .ann-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .ann-title { font-size: 14px; font-weight: 700; }
    .ann-msg { font-size: 13px; color: var(--ink-2); margin-top: 4px; line-height: 1.45; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); padding-top: 6px; }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="glass">
      <div class="head">
        <div class="brand">
          <div class="logo">${safeLogo}</div>
          <div>
            <h1>${safeTitle}</h1>
            <div class="sub">${escapeHtmlSafe(statusText)}</div>
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="chip" onclick="toggleAutoRefresh()" id="auto-btn">\u0410\u0432\u0442\u043E: 60\u0441</button>
          <button type="button" class="chip" onclick="toggleTheme()" id="theme-btn">\u0421\u0432\u0435\u0442\u043B\u0430\u044F</button>
        </div>
      </div>
      <div class="hero-pct">${escapeHtmlSafe(String(data.uptimePercent))}%</div>
      <div class="sub">\u0414\u043E\u0441\u0442\u0443\u043F\u043D\u043E \u0443\u0437\u043B\u043E\u0432: ${escapeHtmlSafe(`${data.healthyNodes} \u0438\u0437 ${data.totalNodes}`)} \xB7 \u043E\u0431\u043D\u043E\u0432\u043B\u0435\u043D\u043E ${escapeHtmlSafe(new Date(data.checkedAt).toLocaleString("ru-RU"))}</div>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:12px">
        <img src="/api/public/badge.svg" alt="\u0421\u0442\u0430\u0442\u0443\u0441" style="height:22px;border-radius:6px" />
        <a class="chip" href="/api/public/status" target="_blank" rel="noopener noreferrer" style="text-decoration:none">JSON API</a>
      </div>
    </div>

    ${data.maintenanceMode ? `<div class="glass maint"><strong>\u0412\u0435\u0434\u0443\u0442\u0441\u044F \u0442\u0435\u0445\u043D\u0438\u0447\u0435\u0441\u043A\u0438\u0435 \u0440\u0430\u0431\u043E\u0442\u044B</strong><div style="margin-top:4px">${escapeHtmlSafe(data.maintenanceMessage || "\u0421\u043A\u043E\u0440\u043E \u0432\u0441\u0451 \u0432\u0435\u0440\u043D\u0451\u0442\u0441\u044F \u0432 \u0448\u0442\u0430\u0442\u043D\u044B\u0439 \u0440\u0435\u0436\u0438\u043C.")}</div></div>` : ""}

    ${data.announcements.length > 0 ? `<div class="glass"><div style="font-size:15px;font-weight:700;margin-bottom:4px">\u041E\u0431\u044A\u044F\u0432\u043B\u0435\u043D\u0438\u044F</div>${annRows}</div>` : ""}

    <div class="glass">
      <div style="font-size:15px;font-weight:700;margin-bottom:6px">\u0421\u0442\u0430\u0442\u0443\u0441 \u043F\u043E \u0440\u0435\u0433\u0438\u043E\u043D\u0430\u043C</div>
      ${regionRows || '<div class="sub">\u0410\u043A\u0442\u0438\u0432\u043D\u044B\u0435 \u0440\u0435\u0433\u0438\u043E\u043D\u044B \u043F\u043E\u043A\u0430 \u043D\u0435 \u0434\u043E\u0431\u0430\u0432\u043B\u0435\u043D\u044B.</div>'}
    </div>

    <div class="foot">
      ${safeFooter}${safeSupport ? ` \xB7 <a href="${safeSupport}" target="_blank" rel="noopener noreferrer">\u041F\u043E\u0434\u0434\u0435\u0440\u0436\u043A\u0430</a>` : ""}
    </div>
  </div>
  <script>
    function toggleTheme() {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      document.getElementById('theme-btn').textContent = next === 'light' ? '\u0422\u0451\u043C\u043D\u0430\u044F' : '\u0421\u0432\u0435\u0442\u043B\u0430\u044F';
    }
    var autoOn = true;
    var leftSec = 60;
    try { autoOn = localStorage.getItem('status-auto-refresh') !== '0'; } catch (e) {}
    function paintAuto() {
      var btn = document.getElementById('auto-btn');
      if (!btn) return;
      btn.textContent = autoOn ? ('\u0410\u0432\u0442\u043E: ' + leftSec + '\u0441') : '\u0410\u0432\u0442\u043E: \u0432\u044B\u043A\u043B';
      btn.classList.toggle('on', autoOn);
    }
    function toggleAutoRefresh() {
      autoOn = !autoOn;
      leftSec = 60;
      try { localStorage.setItem('status-auto-refresh', autoOn ? '1' : '0'); } catch (e) {}
      paintAuto();
    }
    paintAuto();
    setInterval(function() {
      if (!autoOn) return;
      leftSec -= 1;
      if (leftSec <= 0) { window.location.reload(); return; }
      paintAuto();
    }, 1000);
  </script>
</body>
</html>`;
}
function renderStatusBadgeSvg(params) {
  const palette = ACCENT_PALETTES[params.accentPreset] || ACCENT_PALETTES.mint;
  const safeLabel = escapeHtmlSafe((params.label || "VPN").slice(0, 24));
  const safeValue = escapeHtmlSafe((params.value || "online").slice(0, 32));
  const valueBg = params.maintenanceMode || params.tone === "warn" ? "#F59E0B" : params.tone === "bad" ? "#EF4444" : palette.accent;
  const valueInk = params.maintenanceMode || params.tone === "warn" || params.tone === "bad" ? "#111827" : palette.ink;
  const labelW = Math.max(46, safeLabel.length * 7.4 + 18);
  const valueW = Math.max(58, safeValue.length * 7.1 + 18);
  const totalW = Math.round(labelW + valueW);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="24" role="img" aria-label="${safeLabel}: ${safeValue}">
  <title>${safeLabel}: ${safeValue}</title>
  <rect width="${totalW}" height="24" rx="7" fill="#0C0F13"/>
  <rect x="${Math.round(labelW)}" width="${Math.round(valueW)}" height="24" rx="7" fill="${valueBg}"/>
  <rect x="${Math.round(labelW)}" width="7" height="24" fill="${valueBg}"/>
  <g font-family="-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif" font-size="11.5" font-weight="700" text-anchor="middle">
    <text x="${Math.round(labelW / 2)}" y="16" fill="#EEF2F6">${safeLabel}</text>
    <text x="${Math.round(labelW + valueW / 2)}" y="16" fill="${valueInk}">${safeValue}</text>
  </g>
</svg>`;
}

// server/subPage.ts
function escapeHtml(raw) {
  return String(raw).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function renderPublicSubPage(data) {
  const usedBytes = data.uploadBytes + data.downloadBytes;
  const limitBytes = data.trafficLimitGb ? data.trafficLimitGb * 1024 ** 3 : 0;
  const pct = limitBytes > 0 ? Math.min(100, Math.round(usedBytes / limitBytes * 100)) : 0;
  const remainingBytes = Math.max(0, limitBytes - usedBytes);
  const subUrlB64 = Buffer.from(data.subscriptionUrl, "utf8").toString("base64");
  const v2rayUrl = `v2rayng://install-sub?url=${encodeURIComponent(data.subscriptionUrl)}&name=${encodeURIComponent(data.profileTitle)}`;
  const clashDeep = `clash://install-config?url=${encodeURIComponent(data.clashUrl)}&name=${encodeURIComponent(data.profileTitle)}`;
  const singboxDeep = `sing-box://import-remote-profile?url=${encodeURIComponent(data.singboxUrl)}#${encodeURIComponent(data.profileTitle)}`;
  const shadowrocketDeep = `shadowrocket://add/sub://${subUrlB64}?remarks=${encodeURIComponent(data.profileTitle)}`;
  const streisandDeep = `streisand://import/${data.subscriptionUrl}`;
  const isActive = !data.onHold && data.status === "active";
  const statusLabel = data.onHold ? `\u043E\u0436\u0438\u0434\u0430\u0435\u0442 \u0430\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u0438${data.onHoldDays ? ` (${data.onHoldDays} \u0434\u043D.)` : ""}` : data.status === "active" ? "\u0430\u043A\u0442\u0438\u0432\u0435\u043D" : data.status === "over_limit" ? "\u043B\u0438\u043C\u0438\u0442 \u0438\u0441\u0447\u0435\u0440\u043F\u0430\u043D" : data.status === "expired" ? "\u0441\u0440\u043E\u043A \u0438\u0441\u0442\u0451\u043A" : "\u043E\u0442\u043A\u043B\u044E\u0447\u0451\u043D";
  const protoLabel = (p) => {
    switch (p) {
      case "vless-reality":
        return "VLESS Reality";
      case "vmess":
        return "VMess";
      case "trojan":
        return "Trojan";
      case "shadowsocks":
        return "Shadowsocks";
      case "hysteria2":
        return "Hysteria2";
      case "tuic":
        return "TUIC v5";
      case "wireguard":
        return "WireGuard";
      case "socks":
        return "SOCKS5";
      case "http":
        return "HTTP/HTTPS";
      default:
        return p.toUpperCase();
    }
  };
  const safeLinkAttr = (href) => {
    const allowed = /^(https?:|happ:|v2rayng:|clash:|sing-box:|shadowrocket:|streisand:)/i;
    return allowed.test(href) ? escapeHtml(href) : "#";
  };
  const uniqueCountries = Array.from(
    new Set(data.links.map((item) => (item.country || "").trim()).filter(Boolean))
  ).slice(0, 12);
  const uniqueProtos = Array.from(
    new Set(data.links.map((item) => item.protocol).filter(Boolean))
  );
  const protoChipsHtml = uniqueProtos.length > 1 ? `<div class="chips" id="proto-tabs">
          <button type="button" class="chip on" data-proto="all" onclick="filterProto('all')">\u0412\u0441\u0435</button>
          ${uniqueProtos.map(
    (p) => `<button type="button" class="chip" data-proto="${escapeHtml(p)}" onclick="filterProto('${escapeHtml(p)}')">${escapeHtml(protoLabel(p))}</button>`
  ).join("")}
        </div>` : "";
  const countryChipsHtml = uniqueCountries.length > 1 ? `<div class="chips" id="country-tabs">
          <button type="button" class="chip on" data-country="all" onclick="filterCountry('all')">\u0412\u0441\u0435 \u0441\u0442\u0440\u0430\u043D\u044B</button>
          ${uniqueCountries.map(
    (c) => `<button type="button" class="chip" data-country="${escapeHtml(c)}" onclick="filterCountry('${escapeHtml(c)}')">${escapeHtml(c)}</button>`
  ).join("")}
        </div>` : "";
  const linksHtml = data.links.map(
    (item, idx) => `
      <div class="item" data-proto="${escapeHtml(item.protocol)}" data-country="${escapeHtml((item.country || "").trim())}" data-search="${escapeHtml(`${item.serverName} ${item.country || ""} ${item.protocol}`.toLowerCase())}">
        <div class="grow">
          <div class="link-meta">
            <span class="name">${escapeHtml(item.country ? `${item.country} \xB7 ` : "")}${escapeHtml(item.serverName)}</span>
            <span class="chip">${escapeHtml(protoLabel(item.protocol))}</span>
          </div>
          <div class="link-actions">
            <input type="text" readonly value="${escapeHtml(item.link)}" id="lnk-${idx}" aria-label="${escapeHtml(item.serverName)}" />
            <button type="button" class="chip on" onclick="copyEl('lnk-${idx}', this)">\u041A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u0442\u044C</button>
          </div>
        </div>
      </div>`
  ).join("");
  const allLinksText = data.links.map((item) => item.link).join("\n");
  let daysLeftLabel = "";
  if (!data.onHold && data.expiresAt) {
    const ms = Date.parse(`${data.expiresAt}T23:59:59Z`) - Date.now();
    if (!Number.isNaN(ms)) {
      const d = Math.ceil(ms / 864e5);
      daysLeftLabel = d > 0 ? `\u043E\u0441\u0442\u0430\u043B\u043E\u0441\u044C ${d} \u0434\u043D.` : "\u0438\u0441\u0442\u0451\u043A";
    }
  }
  const palette = ACCENT_PALETTES[data.accentPreset || "mint"] || ACCENT_PALETTES.mint;
  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${escapeHtml(data.profileTitle)} \u2014 ${escapeHtml(data.userName)}</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --ink: #EEF2F6;
      --ink-2: rgba(238, 242, 246, .62);
      --ink-3: rgba(238, 242, 246, .38);
      --bg: #0C0F13;
      --glass: rgba(255, 255, 255, .08);
      --glass-strong: rgba(255, 255, 255, .14);
      --edge: rgba(255, 255, 255, .18);
      --edge-soft: rgba(255, 255, 255, .08);
      --shine: rgba(255, 255, 255, .28);
      --orb: ${palette.orb};
      --shadow: 0 20px 50px rgba(0, 0, 0, .45);
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14, 20, 25, .62);
      --ink-3: rgba(14, 20, 25, .42);
      --bg: #E7ECF1;
      --glass: rgba(255, 255, 255, .56);
      --glass-strong: rgba(255, 255, 255, .78);
      --edge: rgba(255, 255, 255, .85);
      --edge-soft: rgba(14, 20, 25, .08);
      --shine: rgba(255, 255, 255, .95);
      --orb: rgba(94, 230, 193, .45);
      --shadow: 0 18px 40px rgba(40, 60, 80, .14);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg);
      color: var(--ink);
      min-height: 100dvh;
      padding: 20px 16px 48px;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(70px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; opacity: .75; }

    .wrap { max-width: 640px; margin: 0 auto; display: grid; gap: 14px; }
    .glass {
      background: var(--glass);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge);
      border-radius: 28px;
      box-shadow: inset 0 1px 0 var(--shine), inset 0 -1px 0 rgba(255,255,255,.06), var(--shadow);
      position: relative; overflow: hidden;
    }
    .glass::before {
      content: ""; position: absolute; inset: 0 0 auto 0; height: 46%;
      background: linear-gradient(180deg, var(--shine), transparent);
      opacity: .14; pointer-events: none;
    }
    .glass > * { position: relative; z-index: 1; }
    .card { padding: 18px; }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .head-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center; flex: none;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 20px color-mix(in srgb, var(--accent) 28%, transparent);
    }
    h1 { font-size: 20px; font-weight: 700; letter-spacing: -.02em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; }
    .status { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--ink-2); white-space: nowrap; }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px var(--accent); flex: none; }
    .dot.off { background: transparent; border: 1.5px solid var(--ink-3); box-shadow: none; }

    .meter { height: 8px; border-radius: 99px; background: rgba(255,255,255,.12); overflow: hidden; margin-top: 12px; }
    html[data-theme="light"] .meter { background: rgba(14,20,25,.1); }
    .meter > i { display: block; height: 100%; border-radius: 99px; background: var(--accent); width: ${Math.max(limitBytes > 0 ? 2 : 0, pct)}%; transform-origin: left center; animation: grow .9s cubic-bezier(.2,.8,.2,1) .1s both; }
    @keyframes grow { from { transform: scaleX(0); } to { transform: scaleX(1); } }

    .stats { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .stat { padding: 14px 16px; border-radius: 20px; }
    .stat-label { font-size: 12px; color: var(--ink-2); }
    .stat-val { font-size: 20px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .stat-hint { font-size: 11px; color: var(--ink-2); margin-top: 2px; }

    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .section-title { font-size: 16px; font-weight: 650; }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .btn-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; text-decoration: none;
      height: 44px; padding: 0 16px; border-radius: 16px; font-weight: 600; font-size: 14px;
      background: var(--glass-strong); color: var(--ink); border: 1px solid var(--edge);
      box-shadow: inset 0 1px 0 var(--shine); transition: transform .15s ease;
    }
    .btn:active { transform: scale(.97); }
    .btn.primary {
      background: var(--accent); color: var(--accent-ink); border-color: transparent;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 22px color-mix(in srgb, var(--accent) 28%, transparent);
    }
    .btn.hidden { display: none; }

    .qr-row { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; }
    .qr-row img { width: 148px; height: 148px; border-radius: 20px; background: #fff; padding: 8px; box-shadow: 0 10px 26px rgba(0,0,0,.22); }
    .url-box { flex: 1; min-width: 220px; display: grid; gap: 8px; }
    .link-actions { display: flex; gap: 8px; align-items: center; }
    input[type="text"] {
      flex: 1; min-width: 0; height: 42px; padding: 0 14px; border-radius: 14px;
      border: 1px solid var(--edge); background: rgba(255,255,255,.06); color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    }
    html[data-theme="light"] input[type="text"] { background: rgba(255,255,255,.65); }
    .chip {
      display: inline-flex; align-items: center; justify-content: center; border: 1px solid var(--edge);
      font-size: 12px; padding: 6px 12px; border-radius: 99px; background: var(--glass-strong);
      color: var(--ink-2); cursor: pointer; white-space: nowrap; font-family: inherit; text-decoration: none;
    }
    .chip.on { background: var(--accent); color: var(--accent-ink); border-color: transparent; font-weight: 600; }

    .list { padding: 4px 0; }
    .item { display: flex; gap: 12px; padding: 12px 0; }
    .item.hidden { display: none; }
    .item + .item { border-top: 1px solid var(--edge-soft); }
    .grow { flex: 1; min-width: 0; display: grid; gap: 8px; }
    .link-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .name { font-size: 14px; font-weight: 600; }

    .toast {
      position: fixed; top: max(14px, env(safe-area-inset-top)); left: 50%; transform: translate(-50%, -120%);
      padding: 10px 16px; border-radius: 18px; font-size: 13px; font-weight: 600;
      display: flex; align-items: center; gap: 8px; z-index: 50; opacity: 0;
      transition: transform .35s cubic-bezier(.2,.9,.2,1), opacity .25s ease;
    }
    .toast.show { transform: translate(-50%, 0); opacity: 1; }
    .check { width: 18px; height: 18px; border-radius: 50%; background: var(--accent); color: var(--accent-ink); display: grid; place-items: center; font-size: 11px; }
    .qr-zoom-btn { cursor: zoom-in; transition: transform .15s ease; }
    .qr-zoom-btn:active { transform: scale(.97); }
    .qr-modal {
      position: fixed; inset: 0; z-index: 90; background: rgba(4, 7, 11, .82);
      display: none; place-items: center; padding: 24px; backdrop-filter: blur(10px);
    }
    .qr-modal.show { display: grid; }
    .qr-modal-box { background: #fff; padding: 18px; border-radius: 26px; display: grid; gap: 10px; justify-items: center; max-width: 340px; width: 100%; }
    .qr-modal-box img { width: 100%; height: auto; display: block; border-radius: 14px; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); padding-top: 4px; }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
    @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
  </style>
</head>
<body>
  <div class="glass toast" id="toast"><span class="check">\u2713</span><span id="toast-text">\u0421\u043A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u043D\u043E</span></div>
  <div class="qr-modal" id="qr-modal" onclick="toggleQrModal(false)">
    <div class="qr-modal-box" onclick="event.stopPropagation()">
      <img src="${escapeHtml(data.qrDataUrl)}" alt="\u0423\u0432\u0435\u043B\u0438\u0447\u0435\u043D\u043D\u044B\u0439 QR \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438" />
      <button type="button" class="chip on" onclick="toggleQrModal(false)">\u0417\u0430\u043A\u0440\u044B\u0442\u044C</button>
    </div>
  </div>

  <div class="wrap">
    <div class="glass card">
      <div class="head">
        <div class="brand">
          <div class="logo">${escapeHtml((data.logoGlyph || "V").slice(0, 2))}</div>
          <div style="min-width:0">
            <h1>${escapeHtml(data.profileTitle)}</h1>
            <div class="sub">${escapeHtml(data.userName)}</div>
          </div>
        </div>
        <div class="head-right">
          <span class="status"><span class="dot ${isActive ? "" : "off"}"></span>${escapeHtml(statusLabel)}</span>
          <button type="button" class="chip" id="theme-btn" onclick="toggleTheme()" aria-label="\u0421\u043C\u0435\u043D\u0438\u0442\u044C \u0442\u0435\u043C\u0443">\u0422\u0435\u043C\u0430</button>
        </div>
      </div>
      ${limitBytes > 0 ? `<div class="meter"><i></i></div><div class="sub" style="margin-top:8px;font-variant-numeric:tabular-nums">\u0418\u0441\u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u043D\u043E ${escapeHtml(formatBytes(usedBytes))} \u0438\u0437 ${escapeHtml(String(data.trafficLimitGb))} \u0413\u0411 \xB7 \u043E\u0441\u0442\u0430\u043B\u043E\u0441\u044C ${escapeHtml(formatBytes(remainingBytes))}</div>` : ""}
    </div>

    ${data.maintenanceMode ? `<div class="glass card" style="font-size:13px;line-height:1.5;border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.12)"><strong>\u0422\u0435\u0445\u043D\u0438\u0447\u0435\u0441\u043A\u0438\u0435 \u0440\u0430\u0431\u043E\u0442\u044B</strong><div style="margin-top:3px">${escapeHtml(data.maintenanceMessage || "\u0421\u043A\u043E\u0440\u043E \u0440\u0430\u0431\u043E\u0442\u0430 \u0441\u0435\u0440\u0432\u0438\u0441\u043E\u0432 \u043F\u043E\u043B\u043D\u043E\u0441\u0442\u044C\u044E \u0432\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u0438\u0442\u0441\u044F.")}</div></div>` : ""}

    ${data.announceText ? `<div class="glass card" style="font-size:13px;line-height:1.5">${escapeHtml(data.announceText)}</div>` : ""}

    ${data.announcements && data.announcements.length > 0 ? data.announcements.map(
    (a) => `<div class="glass card" style="font-size:13px;line-height:1.5"><div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px"><strong>${escapeHtml(a.title)}</strong>${a.pinned ? '<span class="chip on">\u0412\u0430\u0436\u043D\u043E</span>' : ""}</div><div class="sub" style="margin-top:0;color:var(--ink)">${escapeHtml(a.message)}</div>${a.linkUrl && /^https?:/i.test(a.linkUrl) ? `<a class="chip" style="margin-top:8px" href="${safeLinkAttr(a.linkUrl)}" target="_blank" rel="noopener noreferrer">\u041F\u043E\u0434\u0440\u043E\u0431\u043D\u0435\u0435</a>` : ""}</div>`
  ).join("") : ""}

    <div class="stats">
      <div class="glass stat">
        <div class="stat-label">\u0422\u0440\u0430\u0444\u0438\u043A</div>
        <div class="stat-val">${escapeHtml(formatBytes(usedBytes))}</div>
      </div>
      <div class="glass stat">
        <div class="stat-label">\u041B\u0438\u043C\u0438\u0442</div>
        <div class="stat-val">${data.trafficLimitGb ? `${escapeHtml(String(data.trafficLimitGb))} \u0413\u0411` : "\u221E"}</div>
      </div>
      <div class="glass stat">
        <div class="stat-label">\u0414\u0435\u0439\u0441\u0442\u0432\u0443\u0435\u0442 \u0434\u043E</div>
        <div class="stat-val" style="font-size:17px">${escapeHtml(data.expiresAt || "\u0431\u0435\u0441\u0441\u0440\u043E\u0447\u043D\u043E")}</div>
        ${daysLeftLabel ? `<div class="stat-hint">${escapeHtml(daysLeftLabel)}</div>` : ""}
      </div>
      <div class="glass stat">
        <div class="stat-label">\u0423\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u0430</div>
        <div class="stat-val">${data.maxDevices ? `${escapeHtml(String(data.deviceCount ?? 0))} / ${escapeHtml(String(data.maxDevices))}` : `${escapeHtml(String(data.deviceCount ?? 0))} / \u221E`}</div>
        ${data.maxDevices ? `<div class="stat-hint">${(data.deviceCount ?? 0) >= data.maxDevices ? "\u043B\u0438\u043C\u0438\u0442 \u0437\u0430\u043F\u043E\u043B\u043D\u0435\u043D" : `\u0441\u0432\u043E\u0431\u043E\u0434\u043D\u043E ${data.maxDevices - (data.deviceCount ?? 0)}`}</div>` : ""}
      </div>
    </div>

    <div class="glass card">
      <div class="section-head" style="margin-bottom:8px">
        <div class="section-title">\u041F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u044C \u0432 \u043E\u0434\u0438\u043D \u0442\u0430\u043F</div>
        <span class="sub" id="os-detected"></span>
      </div>
      <div class="chips" id="os-tabs">
        <button type="button" class="chip on" data-os="all" onclick="filterOs('all')">\u0412\u0441\u0435</button>
        <button type="button" class="chip" data-os="ios" onclick="filterOs('ios')">iOS</button>
        <button type="button" class="chip" data-os="android" onclick="filterOs('android')">Android</button>
        <button type="button" class="chip" data-os="desktop" onclick="filterOs('desktop')">\u041F\u041A</button>
      </div>
      <div class="btn-grid" id="client-grid">
        <a class="btn primary" data-os="ios android desktop" href="${safeLinkAttr(data.happDeepLink)}">\u041E\u0442\u043A\u0440\u044B\u0442\u044C \u0432 Happ</a>
        <a class="btn" data-os="ios android desktop" href="${safeLinkAttr(data.happRoutingDeepLink)}">\u0420\u043E\u0443\u0442\u0438\u043D\u0433 Happ</a>
        <a class="btn" data-os="android desktop" href="${safeLinkAttr(v2rayUrl)}">v2rayNG / v2rayN</a>
        <a class="btn" data-os="desktop android" href="${safeLinkAttr(clashDeep)}">Clash / Mihomo</a>
        <a class="btn" data-os="ios android desktop" href="${safeLinkAttr(singboxDeep)}">sing-box</a>
        <a class="btn" data-os="ios" href="${safeLinkAttr(shadowrocketDeep)}">Shadowrocket</a>
        <a class="btn" data-os="ios" href="${safeLinkAttr(streisandDeep)}">Streisand</a>
      </div>
    </div>

    <div class="glass card">
      <div class="section-head">
        <div class="section-title">QR-\u043A\u043E\u0434 \u0438 \u0441\u0441\u044B\u043B\u043A\u0430 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <a class="chip" href="${safeLinkAttr(data.clashUrl)}" target="_blank" rel="noopener noreferrer">Clash YAML</a>
          <a class="chip" href="${safeLinkAttr(data.singboxUrl)}" target="_blank" rel="noopener noreferrer">sing-box JSON</a>
        </div>
      </div>
      <div class="qr-row">
        <img src="${escapeHtml(data.qrDataUrl)}" alt="QR \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438" class="qr-zoom-btn" onclick="toggleQrModal(true)" title="\u041D\u0430\u0436\u043C\u0438\u0442\u0435 \u0434\u043B\u044F \u0443\u0432\u0435\u043B\u0438\u0447\u0435\u043D\u0438\u044F" />
        <div class="url-box">
          <div class="link-actions">
            <input type="text" readonly value="${escapeHtml(data.subscriptionUrl)}" id="sub-url" />
            <button type="button" class="chip on" onclick="copyEl('sub-url', this)">\u041A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u0442\u044C</button>
          </div>
          <div class="sub" style="line-height:1.5">
            \u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430 \u0430\u0432\u0442\u043E\u043C\u0430\u0442\u0438\u0447\u0435\u0441\u043A\u0438 \u043E\u0431\u043D\u043E\u0432\u043B\u044F\u0435\u0442 \u0441\u0435\u0440\u0432\u0435\u0440\u044B \u0438 \u043A\u043B\u044E\u0447\u0438. \u041D\u0430\u0436\u043C\u0438\u0442\u0435 \u043D\u0430 QR, \u0447\u0442\u043E\u0431\u044B \u0443\u0432\u0435\u043B\u0438\u0447\u0438\u0442\u044C.
          </div>
        </div>
      </div>
    </div>

    <div class="glass card">
      <div class="section-head">
        <div class="section-title">\u041F\u0440\u044F\u043C\u044B\u0435 \u0441\u0441\u044B\u043B\u043A\u0438 (<span id="links-count">${data.links.length}</span>)</div>
        ${data.links.length > 0 ? `<div style="display:flex;gap:6px;flex-wrap:wrap"><button type="button" class="chip" onclick="downloadAllLinks()">TXT</button><button type="button" class="chip on" onclick="copyAllLinks(this)">\u041A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u0432\u0441\u0435</button></div>` : ""}
      </div>
      ${data.links.length > 0 ? `
      <div style="margin-bottom:10px">
        <input type="text" id="node-search" placeholder="\u041F\u043E\u0438\u0441\u043A \u0441\u0435\u0440\u0432\u0435\u0440\u0430 \u043F\u043E \u043D\u0430\u0437\u0432\u0430\u043D\u0438\u044E, \u0441\u0442\u0440\u0430\u043D\u0435 \u0438\u043B\u0438 \u043F\u0440\u043E\u0442\u043E\u043A\u043E\u043B\u0443\u2026" oninput="applyLinkFilters()" style="width:100%" />
      </div>
      ${protoChipsHtml}
      ${countryChipsHtml}` : ""}
      <div class="list" id="links-list">
        ${linksHtml || '<div class="sub">\u0410\u043A\u0442\u0438\u0432\u043D\u044B\u0435 \u0441\u0435\u0440\u0432\u0435\u0440\u044B \u043F\u043E\u043A\u0430 \u043D\u0435 \u043D\u0430\u0437\u043D\u0430\u0447\u0435\u043D\u044B.</div>'}
      </div>
      <textarea id="all-links-buf" style="position:fixed;left:-9999px;top:-9999px" readonly aria-hidden="true">${escapeHtml(allLinksText)}</textarea>
    </div>

    <div class="foot">
      ${data.footerText ? `${escapeHtml(data.footerText)} \xB7 ` : ""}
      ${data.showStatusLink !== false ? `<a href="/status" target="_blank" rel="noopener noreferrer">\u0421\u0442\u0430\u0442\u0443\u0441 \u0441\u0435\u0442\u0438</a>${data.supportUrl ? " \xB7 " : ""}` : ""}
      ${data.supportUrl ? `<a href="${safeLinkAttr(data.supportUrl)}" target="_blank" rel="noopener noreferrer">\u041F\u043E\u0434\u0434\u0435\u0440\u0436\u043A\u0430</a>` : !data.footerText && data.showStatusLink === false ? "\u041D\u0438\u043A\u043E\u043C\u0443 \u043D\u0435 \u043F\u0435\u0440\u0435\u0434\u0430\u0432\u0430\u0439\u0442\u0435 \u044D\u0442\u0443 \u0441\u0441\u044B\u043B\u043A\u0443 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." : ""}
    </div>
  </div>

  <script>
    var timer;
    function applyTheme(t) {
      document.documentElement.setAttribute('data-theme', t);
      var btn = document.getElementById('theme-btn');
      if (btn) btn.textContent = t === 'light' ? '\u0422\u0451\u043C\u043D\u0430\u044F' : '\u0421\u0432\u0435\u0442\u043B\u0430\u044F';
    }
    (function initTheme() {
      var saved = null;
      try { saved = localStorage.getItem('sub-theme'); } catch (e) {}
      if (!saved) {
        saved = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
      }
      applyTheme(saved);
    })();
    function toggleTheme() {
      var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(cur);
      try { localStorage.setItem('sub-theme', cur); } catch (e) {}
    }
    function showToast(msg) {
      var el = document.getElementById('toast');
      var txt = document.getElementById('toast-text');
      if (!el || !txt) return;
      txt.textContent = msg;
      el.classList.add('show');
      clearTimeout(timer);
      timer = setTimeout(function() { el.classList.remove('show'); }, 1800);
    }
    function copyRaw(text, btn) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).catch(function() {});
      } else {
        var ta = document.getElementById('all-links-buf');
        if (ta) { ta.value = text; ta.select(); document.execCommand('copy'); }
      }
      if (btn) {
        var old = btn.textContent;
        btn.textContent = '\u0413\u043E\u0442\u043E\u0432\u043E';
        setTimeout(function() { btn.textContent = old; }, 1400);
      }
      showToast('\u0421\u043A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u043D\u043E \u0432 \u0431\u0443\u0444\u0435\u0440');
    }
    function copyEl(id, btn) {
      var el = document.getElementById(id);
      if (!el) return;
      el.select();
      copyRaw(el.value, btn);
    }
    function copyAllLinks(btn) {
      var ta = document.getElementById('all-links-buf');
      if (!ta || !ta.value) return;
      copyRaw(ta.value, btn);
    }
    function filterOs(os) {
      var tabs = document.querySelectorAll('#os-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-os') === os);
      }
      var btns = document.querySelectorAll('#client-grid .btn');
      for (var j = 0; j < btns.length; j++) {
        var tags = btns[j].getAttribute('data-os') || '';
        btns[j].classList.toggle('hidden', os !== 'all' && tags.indexOf(os) === -1);
      }
    }
    var activeProto = 'all';
    var activeCountry = 'all';
    function toggleQrModal(show) {
      var m = document.getElementById('qr-modal');
      if (m) m.classList.toggle('show', Boolean(show));
    }
    function downloadAllLinks() {
      var ta = document.getElementById('all-links-buf');
      if (!ta || !ta.value) return;
      var blob = new Blob([ta.value], { type: 'text/plain;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'vpn-links.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('\u0424\u0430\u0439\u043B vpn-links.txt \u0441\u043E\u0445\u0440\u0430\u043D\u0451\u043D');
    }
    function applyLinkFilters() {
      var input = document.getElementById('node-search');
      var q = input ? (input.value || '').trim().toLowerCase() : '';
      var items = document.querySelectorAll('#links-list .item');
      var shown = 0;
      for (var j = 0; j < items.length; j++) {
        var el = items[j];
        var p = el.getAttribute('data-proto') || '';
        var c = el.getAttribute('data-country') || '';
        var s = el.getAttribute('data-search') || '';
        var okProto = activeProto === 'all' || p === activeProto;
        var okCountry = activeCountry === 'all' || c === activeCountry;
        var okQuery = !q || s.indexOf(q) !== -1;
        var visible = okProto && okCountry && okQuery;
        el.classList.toggle('hidden', !visible);
        if (visible) shown += 1;
      }
      var cnt = document.getElementById('links-count');
      if (cnt) cnt.textContent = String(shown);
    }
    function filterProto(proto) {
      activeProto = proto;
      var tabs = document.querySelectorAll('#proto-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-proto') === proto);
      }
      applyLinkFilters();
    }
    function filterCountry(country) {
      activeCountry = country;
      var tabs = document.querySelectorAll('#country-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-country') === country);
      }
      applyLinkFilters();
    }
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape') toggleQrModal(false);
    });
    (function detectOs() {
      var ua = (navigator.userAgent || '').toLowerCase();
      var label = '';
      var os = 'all';
      if (/iphone|ipad|ipod/.test(ua)) { os = 'ios'; label = 'iOS'; }
      else if (/android/.test(ua)) { os = 'android'; label = 'Android'; }
      else if (/macintosh|windows|linux/.test(ua)) { os = 'desktop'; label = '\u041F\u041A'; }
      var badge = document.getElementById('os-detected');
      if (badge && label) badge.textContent = '\u0423\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u043E: ' + label;
      if (os !== 'all') filterOs(os);
    })();
  </script>
</body>
</html>`;
}

// server/redeemPage.ts
function escapeHtml2(raw) {
  return String(raw).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function safeHref(url) {
  if (!url) return "#";
  return /^(https?:|happ:)/i.test(url.trim()) ? escapeHtml2(url.trim()) : "#";
}
function renderRedeemPage(data) {
  const title = data.brandTitle?.trim() || "Xray Reality VPN";
  const palette = ACCENT_PALETTES[data.accentPreset || "mint"] || ACCENT_PALETTES.mint;
  const safeCode = escapeHtml2(data.code);
  const safeTitle = escapeHtml2(title);
  const safeLogo = escapeHtml2((data.logoGlyph || "V").trim().slice(0, 4) || "V");
  const safeFooter = escapeHtml2(
    data.footerText?.trim() || "\u0421\u043E\u0445\u0440\u0430\u043D\u0438\u0442\u0435 \u0441\u0441\u044B\u043B\u043A\u0443 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u2014 \u043F\u043E\u0432\u0442\u043E\u0440\u043D\u043E \u043A\u043E\u0434 \u043C\u043E\u0436\u0435\u0442 \u043D\u0435 \u043F\u043E\u043D\u0430\u0434\u043E\u0431\u0438\u0442\u044C\u0441\u044F."
  );
  const plan = data.planSummary;
  const limitText = plan ? plan.trafficLimitGb ? `${plan.trafficLimitGb} \u0413\u0411` : "\u0411\u0435\u0437\u043B\u0438\u043C\u0438\u0442" : "";
  const durationText = plan ? plan.durationDays ? `${plan.durationDays} \u0434\u043D.` : "\u0411\u0435\u0441\u0441\u0440\u043E\u0447\u043D\u043E" : "";
  const devicesText = plan ? plan.maxDevices ? `\u0434\u043E ${plan.maxDevices} \u0443\u0441\u0442\u0440.` : "\u0411\u0435\u0437 \u043B\u0438\u043C\u0438\u0442\u0430" : "";
  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${safeTitle} \u2014 \u0410\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u044F \u043A\u043E\u0434\u0430</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --ink: #EEF2F6;
      --ink-2: rgba(238, 242, 246, .64);
      --ink-3: rgba(238, 242, 246, .38);
      --bg: #0C0F13;
      --glass: rgba(255, 255, 255, .08);
      --glass-strong: rgba(255, 255, 255, .14);
      --edge: rgba(255, 255, 255, .18);
      --shine: rgba(255, 255, 255, .28);
      --orb: ${palette.orb};
      --shadow: 0 20px 50px rgba(0, 0, 0, .45);
      --danger: #ff7b7b;
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14, 20, 25, .64);
      --ink-3: rgba(14, 20, 25, .42);
      --bg: #E7ECF1;
      --glass: rgba(255, 255, 255, .60);
      --glass-strong: rgba(255, 255, 255, .82);
      --edge: rgba(255, 255, 255, .85);
      --shine: rgba(255, 255, 255, .95);
      --orb: rgba(94, 230, 193, .42);
      --shadow: 0 18px 40px rgba(40, 60, 80, .14);
      --danger: #c62828;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg);
      color: var(--ink);
      min-height: 100dvh;
      padding: 24px 16px 48px;
      display: grid;
      place-items: center;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(72px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; opacity: .75; }
    .wrap { width: 100%; max-width: 480px; display: grid; gap: 14px; }
    .glass {
      background: var(--glass);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge);
      border-radius: 28px;
      box-shadow: inset 0 1px 0 var(--shine), inset 0 -1px 0 rgba(255,255,255,.06), var(--shadow);
      padding: 22px;
      position: relative;
      overflow: hidden;
    }
    .glass::before {
      content: ""; position: absolute; inset: 0 0 auto 0; height: 46%;
      background: linear-gradient(180deg, var(--shine), transparent);
      opacity: .14; pointer-events: none;
    }
    .glass > * { position: relative; z-index: 1; }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center; flex: none;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 20px rgba(94,230,193,.28);
    }
    h1 { font-size: 20px; font-weight: 700; letter-spacing: -.02em; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; line-height: 1.45; }
    .chip {
      display: inline-flex; align-items: center; border: 1px solid var(--edge);
      font-size: 12px; padding: 6px 12px; border-radius: 99px; background: var(--glass-strong);
      color: var(--ink-2); cursor: pointer; font-family: inherit;
    }
    .code-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 17px; font-weight: 700; letter-spacing: .06em; text-align: center;
      padding: 13px 16px; border-radius: 16px; border: 1px solid var(--edge);
      background: var(--glass-strong); margin-bottom: 16px; color: var(--accent);
    }
    html[data-theme="light"] .code-box { color: #0b6e55; }
    .specs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 16px; }
    .spec {
      border: 1px solid var(--edge); border-radius: 16px; padding: 11px 10px;
      background: rgba(255,255,255,.05); text-align: center;
    }
    .spec-label { font-size: 11px; color: var(--ink-2); }
    .spec-val { font-size: 14px; font-weight: 700; margin-top: 3px; font-variant-numeric: tabular-nums; }
    label { display: grid; gap: 7px; font-size: 13px; color: var(--ink-2); margin-bottom: 14px; }
    input[type="text"] {
      width: 100%; height: 46px; padding: 0 14px; border-radius: 15px;
      border: 1px solid var(--edge); background: rgba(255,255,255,.06); color: var(--ink);
      font-size: 15px; font-family: inherit; outline: none;
    }
    html[data-theme="light"] input[type="text"] { background: rgba(255,255,255,.72); }
    input[type="text"]:focus { border-color: var(--accent); }
    .btn {
      width: 100%; height: 48px; border-radius: 16px; border: 1px solid transparent;
      background: var(--accent); color: var(--accent-ink); font-size: 15px; font-weight: 700;
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
      text-decoration: none; font-family: inherit;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 24px rgba(94,230,193,.28);
      transition: transform .15s ease, opacity .15s ease;
    }
    .btn:active { transform: scale(.98); }
    .btn:disabled { opacity: .6; cursor: wait; }
    .btn.ghost {
      background: var(--glass-strong); color: var(--ink); border-color: var(--edge); box-shadow: none;
    }
    .err {
      padding: 13px 15px; border-radius: 16px; font-size: 13px; line-height: 1.45;
      border: 1px solid rgba(255,123,123,.38); background: rgba(255,123,123,.12); color: var(--danger);
      margin-bottom: 12px;
    }
    .hidden { display: none !important; }
    .qr-wrap { display: grid; justify-items: center; gap: 12px; margin: 14px 0 16px; }
    .qr-wrap img { width: 176px; height: 176px; border-radius: 22px; background: #fff; padding: 10px; box-shadow: 0 10px 26px rgba(0,0,0,.22); }
    .copy-row { display: flex; gap: 8px; margin-bottom: 12px; }
    .copy-row input { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; height: 42px; }
    .copy-row button { flex: none; padding: 0 14px; border-radius: 14px; border: 1px solid var(--edge); background: var(--glass-strong); color: var(--ink); font-weight: 600; cursor: pointer; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
    .btn-stack { display: grid; gap: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="glass">
      <div class="head">
        <div class="brand">
          <div class="logo">${safeLogo}</div>
          <div>
            <h1>${safeTitle}</h1>
            <div class="sub">\u0410\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u044F \u0434\u043E\u0441\u0442\u0443\u043F\u0430 \u043F\u043E \u043A\u043E\u0434\u0443</div>
          </div>
        </div>
        <button type="button" class="chip" id="theme-btn" onclick="toggleTheme()">\u0421\u0432\u0435\u0442\u043B\u0430\u044F</button>
      </div>

      ${data.maintenanceMode ? `<div class="err" style="border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.12);color:#fbbf24"><strong>\u0412\u0435\u0434\u0443\u0442\u0441\u044F \u0442\u0435\u0445\u043D\u0438\u0447\u0435\u0441\u043A\u0438\u0435 \u0440\u0430\u0431\u043E\u0442\u044B</strong><div style="margin-top:3px;color:var(--ink-2)">${escapeHtml2(data.maintenanceMessage || "\u0421\u043A\u043E\u0440\u043E \u0432\u0441\u0451 \u0432\u0435\u0440\u043D\u0451\u0442\u0441\u044F \u0432 \u0448\u0442\u0430\u0442\u043D\u044B\u0439 \u0440\u0435\u0436\u0438\u043C.")}</div></div>` : ""}

      <div class="code-box">${safeCode}</div>

      ${data.error || !plan ? `<div class="err">${escapeHtml2(data.error || "\u041A\u043E\u0434 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D \u0438\u043B\u0438 \u0431\u043E\u043B\u044C\u0448\u0435 \u043D\u0435 \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u0442\u0435\u043B\u0435\u043D.")}</div>
             <div class="sub" style="text-align:center">\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0440\u0430\u0432\u0438\u043B\u044C\u043D\u043E\u0441\u0442\u044C \u043A\u043E\u0434\u0430 \u0438\u043B\u0438 \u043E\u0431\u0440\u0430\u0442\u0438\u0442\u0435\u0441\u044C \u043A \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u0443.</div>` : `<div id="form-state">
              <div style="font-size:15px;font-weight:700;margin-bottom:4px">${escapeHtml2(plan.planName)}</div>
              <div class="sub" style="margin-bottom:14px">
                ${plan.onHold ? "\u0421\u0440\u043E\u043A \u043D\u0430\u0447\u043D\u0451\u0442 \u043E\u0442\u0441\u0447\u0438\u0442\u044B\u0432\u0430\u0442\u044C\u0441\u044F \u043F\u0440\u0438 \u043F\u0435\u0440\u0432\u043E\u043C \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u0438\u0438." : "\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430 \u0430\u043A\u0442\u0438\u0432\u0438\u0440\u0443\u0435\u0442\u0441\u044F \u0441\u0440\u0430\u0437\u0443 \u043F\u043E\u0441\u043B\u0435 \u0441\u043E\u0437\u0434\u0430\u043D\u0438\u044F."}
                \u041E\u0441\u0442\u0430\u043B\u043E\u0441\u044C \u0430\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u0439: <strong>${escapeHtml2(String(plan.remainingUses))}</strong>.
              </div>
              <div class="specs">
                <div class="spec"><div class="spec-label">\u0422\u0440\u0430\u0444\u0438\u043A</div><div class="spec-val">${escapeHtml2(limitText)}</div></div>
                <div class="spec"><div class="spec-label">\u0421\u0440\u043E\u043A</div><div class="spec-val">${escapeHtml2(durationText)}</div></div>
                <div class="spec"><div class="spec-label">\u0423\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u0430</div><div class="spec-val">${escapeHtml2(devicesText)}</div></div>
              </div>
              <div id="form-err" class="err hidden"></div>
              <form id="redeem-form">
                <label>
                  <span>\u0412\u0430\u0448\u0435 \u0438\u043C\u044F \u0438\u043B\u0438 \u043D\u0438\u043A (\u043D\u0435\u043E\u0431\u044F\u0437\u0430\u0442\u0435\u043B\u044C\u043D\u043E)</span>
                  <input type="text" id="client-name" name="userName" maxlength="40" placeholder="\u041D\u0430\u043F\u0440\u0438\u043C\u0435\u0440, alex-iphone" autocomplete="nickname" />
                </label>
                <button type="submit" class="btn" id="submit-btn">\u0410\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u0438 \u043F\u043E\u043B\u0443\u0447\u0438\u0442\u044C VPN</button>
              </form>
            </div>

            <div id="success-state" class="hidden">
              <div style="font-size:16px;font-weight:700;text-align:center">\u0414\u043E\u0441\u0442\u0443\u043F \u0433\u043E\u0442\u043E\u0432</div>
              <div class="sub" id="ok-user" style="text-align:center;margin-top:4px"></div>
              <div class="qr-wrap">
                <img id="ok-qr" alt="QR \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438" />
              </div>
              <div class="copy-row">
                <input type="text" id="ok-url" readonly />
                <button type="button" id="copy-btn" onclick="copySub()">\u041A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u0442\u044C</button>
              </div>
              <div class="btn-stack">
                <a class="btn" id="ok-happ" href="#">\u041E\u0442\u043A\u0440\u044B\u0442\u044C \u0432 Happ</a>
                <a class="btn ghost" id="ok-portal" href="#">\u041E\u0442\u043A\u0440\u044B\u0442\u044C \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0443 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438</a>
              </div>
            </div>`}
    </div>

    <div class="foot">
      ${safeFooter}${data.supportUrl ? ` \xB7 <a href="${safeHref(data.supportUrl)}" target="_blank" rel="noopener noreferrer">\u041F\u043E\u0434\u0434\u0435\u0440\u0436\u043A\u0430</a>` : ""}${data.showStatusLink !== false ? ` \xB7 <a href="/status" target="_blank" rel="noopener noreferrer">\u0421\u0442\u0430\u0442\u0443\u0441 \u0441\u0435\u0442\u0438</a>` : ""}
    </div>
  </div>

  <script>
    function applyTheme(t) {
      document.documentElement.setAttribute('data-theme', t);
      var btn = document.getElementById('theme-btn');
      if (btn) btn.textContent = t === 'light' ? '\u0422\u0451\u043C\u043D\u0430\u044F' : '\u0421\u0432\u0435\u0442\u043B\u0430\u044F';
    }
    (function () {
      var saved = null;
      try { saved = localStorage.getItem('sub-theme'); } catch (e) {}
      if (!saved) saved = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
      applyTheme(saved);
    })();
    function toggleTheme() {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try { localStorage.setItem('sub-theme', next); } catch (e) {}
    }
    function copySub() {
      var input = document.getElementById('ok-url');
      var btn = document.getElementById('copy-btn');
      if (!input) return;
      input.select();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(input.value).catch(function () {});
      } else {
        document.execCommand('copy');
      }
      if (btn) {
        btn.textContent = '\u0413\u043E\u0442\u043E\u0432\u043E';
        setTimeout(function () { btn.textContent = '\u041A\u043E\u043F\u0438\u0440\u043E\u0432\u0430\u0442\u044C'; }, 1500);
      }
    }
    var form = document.getElementById('redeem-form');
    if (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var btn = document.getElementById('submit-btn');
        var err = document.getElementById('form-err');
        var nameInput = document.getElementById('client-name');
        if (err) { err.classList.add('hidden'); err.textContent = ''; }
        if (btn) { btn.disabled = true; btn.textContent = '\u0410\u043A\u0442\u0438\u0432\u0438\u0440\u0443\u0435\u043C\u2026'; }
        fetch('/api/redeem/' + encodeURIComponent(${JSON.stringify(data.code)}), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XrayPanel' },
          body: JSON.stringify({ userName: nameInput ? nameInput.value : '' })
        }).then(function (r) {
          return r.json().then(function (j) { return { ok: r.ok, data: j }; });
        }).then(function (res) {
          if (!res.ok || !res.data || !res.data.ok) {
            throw new Error((res.data && res.data.error) || '\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0430\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u043A\u043E\u0434.');
          }
          var d = res.data;
          document.getElementById('form-state').classList.add('hidden');
          document.getElementById('success-state').classList.remove('hidden');
          document.getElementById('ok-user').textContent = '\u041F\u0440\u043E\u0444\u0438\u043B\u044C: ' + (d.userName || '');
          document.getElementById('ok-qr').src = d.qrDataUrl || '';
          document.getElementById('ok-url').value = d.subscriptionUrl || '';
          var happ = document.getElementById('ok-happ');
          if (happ && typeof d.happDeepLink === 'string' && /^happ:/i.test(d.happDeepLink)) {
            happ.href = d.happDeepLink;
          }
          var portal = document.getElementById('ok-portal');
          if (portal && typeof d.subPageUrl === 'string' && /^https?:/i.test(d.subPageUrl)) {
            portal.href = d.subPageUrl;
          }
        }).catch(function (ex) {
          if (err) {
            err.textContent = (ex && ex.message) || '\u041E\u0448\u0438\u0431\u043A\u0430 \u0430\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u0438.';
            err.classList.remove('hidden');
          }
          if (btn) { btn.disabled = false; btn.textContent = '\u0410\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u0438 \u043F\u043E\u043B\u0443\u0447\u0438\u0442\u044C VPN'; }
        });
      });
    }
  </script>
</body>
</html>`;
}

// server/vpsBundle.ts
import fs5 from "node:fs";
import path4 from "node:path";
import JSZip from "jszip";
var VPS_DIR = path4.resolve(process.env.PANEL_VPS_DIR || path4.join(process.cwd(), "vps-deploy"));
function collectFiles(rootDir, currentDir, out) {
  const entries = fs5.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "__pycache__" || entry.name === ".pytest_cache" || entry.name.endsWith(".pyc")) {
      continue;
    }
    const fullPath = path4.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      out.push(fullPath);
    }
  }
}
async function buildVpsBundleZip() {
  const zip = new JSZip();
  if (!fs5.existsSync(VPS_DIR)) {
    throw new Error("vps-deploy directory not found");
  }
  const files = [];
  collectFiles(VPS_DIR, VPS_DIR, files);
  for (const absPath of files) {
    const resolved = path4.resolve(absPath);
    if (!resolved.startsWith(VPS_DIR + path4.sep)) {
      continue;
    }
    const relPath = path4.relative(VPS_DIR, resolved).split(path4.sep).join("/");
    const content = fs5.readFileSync(resolved);
    zip.file(`xray-reality-panel/${relPath}`, content);
  }
  return zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE", compressionOptions: { level: 6 } });
}
function listVpsBundleFiles() {
  if (!fs5.existsSync(VPS_DIR)) return [];
  const files = [];
  collectFiles(VPS_DIR, VPS_DIR, files);
  return files.map((absPath) => path4.relative(VPS_DIR, absPath).split(path4.sep).join("/")).sort((a, b) => a.localeCompare(b));
}

// server.ts
function readCliArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && typeof process.argv[idx + 1] === "string") {
    return process.argv[idx + 1];
  }
  const eq = process.argv.find((a) => a.startsWith(`${flag}=`));
  return eq ? eq.slice(flag.length + 1) : void 0;
}
var cliPort = Number(readCliArg("--port"));
var PORT = Number.isFinite(cliPort) && cliPort > 0 ? cliPort : Number(process.env.PORT || 3e3);
var HOST = readCliArg("--host") || "0.0.0.0";
var SESSION_COOKIE_NAME = "xray_panel_session";
var IS_SERVERLESS2 = process.env.NETLIFY === "true" || process.env.SERVERLESS === "true" || Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);
var app = express();
app.set("trust proxy", 1);
app.set("etag", false);
app.use((req, _res, next) => {
  const fnPrefix = "/.netlify/functions/api";
  if (req.url === fnPrefix) {
    req.url = "/";
  } else if (req.url.startsWith(`${fnPrefix}/`)) {
    req.url = req.url.slice(fnPrefix.length);
  }
  next();
});
app.use(express.json({ limit: "1mb" }));
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});
app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  next();
});
function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}
function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}
function getSessionTokenFromRequest(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME] || null;
}
function isHttpsRequest(req) {
  const xfProto = req.headers["x-forwarded-proto"];
  if (typeof xfProto === "string" && xfProto.trim()) {
    return xfProto.split(",")[0].trim().toLowerCase() === "https";
  }
  return req.secure || req.protocol === "https";
}
function setSessionCookie(req, res, token, maxAgeSeconds) {
  const https = isHttpsRequest(req);
  const cookie = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    ...https ? ["Secure", "SameSite=None", "Partitioned"] : ["SameSite=Lax"],
    `Max-Age=${maxAgeSeconds}`
  ].join("; ");
  res.setHeader("Set-Cookie", cookie);
}
function clearSessionCookie(req, res) {
  const https = isHttpsRequest(req);
  const cookie = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    ...https ? ["Secure", "SameSite=None", "Partitioned"] : ["SameSite=Lax"],
    "Max-Age=0"
  ].join("; ");
  res.setHeader("Set-Cookie", cookie);
}
function verifyCsrfProtection(req, res, next) {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    next();
    return;
  }
  if (req.headers["x-requested-with"] === "XrayPanel") {
    next();
    return;
  }
  const origin = req.headers.origin;
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === host.split(",")[0].trim()) {
        next();
        return;
      }
    } catch {
    }
  }
  res.status(403).json({ error: "Cross-site request blocked. Missing required request header." });
}
function requireAuth(req, res, next) {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  if (!session) {
    res.status(401).json({ error: "\u0422\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044F \u0432\u0445\u043E\u0434 \u0432 \u043F\u0430\u043D\u0435\u043B\u044C." });
    return;
  }
  const admin = getAdminById(session.adminId);
  if (!admin || !admin.enabled) {
    res.status(401).json({ error: "\u0421\u0435\u0441\u0441\u0438\u044F \u0438\u0441\u0442\u0435\u043A\u043B\u0430 \u0438\u043B\u0438 \u0430\u043A\u043A\u0430\u0443\u043D\u0442 \u043E\u0442\u043A\u043B\u044E\u0447\u0451\u043D." });
    return;
  }
  req.adminRecord = admin;
  req.adminAccount = toSafeAdmin(admin);
  req.adminUser = admin.username;
  const effectiveMustChange = admin.mustChangePassword && !(admin.role === "owner" && isEnvPasswordConfigured());
  if (effectiveMustChange && req.path !== "/auth/change-password" && req.path !== "/auth/status" && req.path !== "/auth/logout") {
    res.status(403).json({
      error: "\u041D\u0435\u043E\u0431\u0445\u043E\u0434\u0438\u043C\u043E \u0441\u043C\u0435\u043D\u0438\u0442\u044C \u0432\u0440\u0435\u043C\u0435\u043D\u043D\u044B\u0439 \u043F\u0430\u0440\u043E\u043B\u044C \u043F\u0435\u0440\u0435\u0434 \u0440\u0430\u0431\u043E\u0442\u043E\u0439 \u0441 \u043F\u0430\u043D\u0435\u043B\u044C\u044E.",
      code: "MUST_CHANGE_PASSWORD"
    });
    return;
  }
  next();
}
function requireOwner(req, res, next) {
  if (req.adminRecord?.role !== "owner") {
    res.status(403).json({ error: "Owner permission required for this action." });
    return;
  }
  next();
}
function resolvePublicBaseUrl(req) {
  const db = loadDb();
  if (db.settings.panelPublicUrl && db.settings.panelPublicUrl.trim()) {
    return db.settings.panelPublicUrl.trim().replace(/\/+$/, "");
  }
  if (process.env.APP_URL && process.env.APP_URL.startsWith("http")) {
    return process.env.APP_URL.replace(/\/+$/, "");
  }
  const proto = (req.headers["x-forwarded-proto"] || req.protocol || "https").split(",")[0].trim();
  const host = (req.headers["x-forwarded-host"] || req.headers.host || `localhost:${PORT}`).split(",")[0].trim();
  return `${proto}://${host}`;
}
function toSafeSettings() {
  const db = loadDb();
  const s = db.settings;
  const paths = getPaths();
  const { privateKey, warp, ...rest } = s;
  const safeWarp = {
    ...defaultWarpSettings(),
    ...warp || {},
    privateKey: ""
  };
  return {
    ...rest,
    routing: {
      ...defaultRoutingSettings(),
      ...s.routing || {},
      customRules: Array.isArray(s.routing?.customRules) ? s.routing.customRules : []
    },
    warp: safeWarp,
    hasWarpPrivateKey: Boolean(warp?.privateKey?.trim()),
    hasPrivateKey: Boolean(privateKey),
    privateKeyPreview: maskSecret(privateKey),
    xrayBinaryAvailable: detectXrayBinary().available,
    configPath: paths.configPath,
    backupDir: paths.backupDir,
    encryptionEnvConfigured: isEncryptionEnvConfigured()
  };
}
function serializeUserWithStatus(u, baseUrl) {
  const db = loadDb();
  const owner = db.admins.find((a) => a.id === u.ownerAdminId);
  const sub = getOrCreateSubscription(u);
  return {
    ...u,
    ownerUsername: owner?.username || "admin",
    status: getUserStatus(u),
    usedBytes: u.uploadBytes + u.downloadBytes,
    subscription: toSubscriptionInfo(sub, u, baseUrl)
  };
}
function getActiveCountByServer(excludeUserId) {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  const counts = /* @__PURE__ */ new Map();
  for (const srv of db.servers) counts.set(srv.id, 0);
  for (const u of db.users) {
    if (excludeUserId && u.id === excludeUserId) continue;
    if (!isUserEligibleForConfig(u, now)) continue;
    for (const sid of u.allowedServerIds) {
      counts.set(sid, (counts.get(sid) || 0) + 1);
    }
  }
  return counts;
}
function getServerMap() {
  const db = loadDb();
  return new Map(db.servers.map((s) => [s.id, s]));
}
function getPrimaryServer() {
  const db = loadDb();
  return db.servers.find((s) => s.isPrimary) || db.servers[0];
}
function auditActor(req) {
  return {
    actor: req.adminUser || "admin",
    actorAdminId: req.adminRecord?.id || null,
    actorRole: req.adminRecord?.role || "admin",
    ip: getClientIp(req)
  };
}
function syncAffectedServers(serverIds, req) {
  const db = loadDb();
  const actor = auditActor(req);
  const uniqueIds = Array.from(new Set(serverIds));
  for (const sid of uniqueIds) {
    const srv = db.servers.find((s) => s.id === sid);
    if (srv && srv.enabled) {
      syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
    }
  }
}
var setupPasswordSchema = z.object({
  username: z.string().trim().min(2).max(32).regex(/^[a-zA-Z0-9._-]+$/).optional(),
  password: z.string().min(8, "Password must be at least 8 characters").max(128)
});
var loginSchema = z.object({
  username: z.string().trim().max(64).optional(),
  password: z.string().min(1, "Password is required").max(128)
});
var changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(128).optional(),
  newPassword: z.string().min(8, "New password must be at least 8 characters").max(128)
});
var protocolEnum = z.enum([
  "vless-reality",
  "vmess",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "wireguard",
  "socks",
  "http"
]);
var resetStrategyEnum = z.enum(["no_reset", "day", "week", "month"]);
var adminPermissionsSchema = z.object({
  canDeleteUsers: z.boolean().optional(),
  canResetTraffic: z.boolean().optional(),
  canManageSubscriptions: z.boolean().optional(),
  canSyncServers: z.boolean().optional(),
  canViewLogs: z.boolean().optional(),
  canViewAudit: z.boolean().optional(),
  canManageSquads: z.boolean().optional(),
  canImportNodes: z.boolean().optional()
});
var createAdminSchema = z.object({
  username: z.string().trim().min(2).max(32).regex(/^[a-zA-Z0-9._-]+$/),
  role: z.enum(["owner", "admin"]).optional(),
  password: z.string().min(8).max(128).optional(),
  generatePassword: z.boolean().optional(),
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  permissions: adminPermissionsSchema.optional(),
  maxUsers: z.union([z.number().int().min(0).max(1e5), z.null()]).optional(),
  maxTotalTrafficGb: z.union([z.number().positive().max(1e6), z.null()]).optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  allowedProtocols: z.array(protocolEnum).min(1).optional()
});
var updateAdminSchema = z.object({
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  permissions: adminPermissionsSchema.optional(),
  password: z.string().min(8).max(128).optional(),
  generatePassword: z.boolean().optional(),
  maxUsers: z.union([z.number().int().min(0).max(1e5), z.null()]).optional(),
  maxTotalTrafficGb: z.union([z.number().positive().max(1e6), z.null()]).optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  allowedProtocols: z.array(protocolEnum).min(1).optional()
});
var createServerSchema = z.object({
  name: z.string().trim().min(2).max(64),
  address: z.string().trim().min(1).max(255),
  country: z.string().trim().min(2).max(8),
  port: z.number().int().min(1).max(65535),
  endpointUrl: z.string().trim().max(255).optional(),
  credentials: z.string().max(1024).optional(),
  sni: z.string().trim().min(1).max(255),
  serverNames: z.array(z.string().trim().min(1).max(255)).optional(),
  dest: z.string().trim().max(260).optional(),
  fingerprint: z.enum(["chrome", "firefox", "safari", "ios", "android", "edge", "random"]).optional(),
  flow: z.enum(["xtls-rprx-vision", ""]).optional(),
  networkType: z.enum(["tcp", "grpc", "ws"]).optional(),
  shortIds: z.array(z.string().trim().regex(/^[0-9a-f]{0,16}$/i)).min(1).max(8).optional(),
  maxUsers: z.union([z.number().int().min(1).max(1e5), z.null()]).optional(),
  maxMonthlyTrafficGb: z.union([z.number().positive().max(1e7), z.null()]).optional(),
  enabled: z.boolean().optional(),
  ssEnabled: z.boolean().optional(),
  ssPort: z.number().int().min(1).max(65535).optional(),
  ssCipher: z.enum([
    "2022-blake3-aes-256-gcm",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-256-gcm",
    "aes-128-gcm",
    "chacha20-poly1305"
  ]).optional(),
  hy2Enabled: z.boolean().optional(),
  hy2Port: z.number().int().min(1).max(65535).optional(),
  hy2Sni: z.string().trim().min(1).max(255).optional(),
  hy2Insecure: z.boolean().optional(),
  hy2ObfsPassword: z.string().max(128).optional(),
  vmessEnabled: z.boolean().optional(),
  vmessPort: z.number().int().min(1).max(65535).optional(),
  vmessNetwork: z.enum(["ws", "tcp"]).optional(),
  vmessSecurity: z.enum(["auto", "aes-128-gcm", "chacha20-poly1305", "none"]).optional(),
  vmessPath: z.string().trim().min(1).max(128).optional(),
  vmessHost: z.string().trim().max(255).optional(),
  vmessTls: z.boolean().optional(),
  trojanEnabled: z.boolean().optional(),
  trojanPort: z.number().int().min(1).max(65535).optional(),
  trojanSni: z.string().trim().max(255).optional(),
  trojanAllowInsecure: z.boolean().optional(),
  diskPercent: z.number().min(0).max(100).optional(),
  tlsCertExpiresAt: z.union([z.string().min(4).max(64), z.null()]).optional(),
  realityKeyExpiresAt: z.union([z.string().min(4).max(64), z.null()]).optional()
});
var updateServerSchema = createServerSchema.partial();
var createUserSchema = z.object({
  name: z.string().trim().min(2, "Name must be at least 2 characters").max(48, "Name must be 48 characters or fewer").regex(/^[a-zA-Z0-9._-]+$/, "Use letters, numbers, dots, underscores, or hyphens"),
  trafficLimitGb: z.union([z.number().positive().max(1e5), z.null()]).optional(),
  expiresAt: z.union([z.string().regex(/^\d{4}-\d{2}-\d{2}$/), z.literal(""), z.null()]).optional(),
  notes: z.string().max(400).optional(),
  enabled: z.boolean().optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  protocol: protocolEnum.optional(),
  maxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  onHold: z.boolean().optional(),
  onHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  squadIds: z.array(z.string().min(1)).max(20).optional()
});
var updateUserSchema = z.object({
  name: z.string().trim().min(2).max(48).regex(/^[a-zA-Z0-9._-]+$/).optional(),
  trafficLimitGb: z.union([z.number().positive().max(1e5), z.null()]).optional(),
  expiresAt: z.union([z.string().regex(/^\d{4}-\d{2}-\d{2}$/), z.literal(""), z.null()]).optional(),
  notes: z.string().max(400).optional(),
  enabled: z.boolean().optional(),
  resetTraffic: z.boolean().optional(),
  regenerateUuid: z.boolean().optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  protocol: protocolEnum.optional(),
  maxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  onHold: z.boolean().optional(),
  onHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  squadIds: z.array(z.string().min(1)).max(20).optional()
});
var bulkUserSchema = z.object({
  userIds: z.array(z.string().min(1)).min(1).max(200),
  action: z.enum(["disable", "enable", "extend_expiry", "reset_traffic", "delete"]),
  days: z.number().int().min(1).max(3650).optional()
});
var updateSettingsSchema = z.object({
  serverAddress: z.string().trim().min(1).max(255).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  sni: z.string().trim().min(1).max(255).optional(),
  serverNames: z.array(z.string().trim().min(1).max(255)).min(1).max(16).optional(),
  dest: z.string().trim().min(3).max(260).optional(),
  fingerprint: z.enum(["chrome", "firefox", "safari", "ios", "android", "edge", "random"]).optional(),
  flow: z.enum(["xtls-rprx-vision", ""]).optional(),
  networkType: z.enum(["tcp", "grpc", "ws"]).optional(),
  shortIds: z.array(z.string().trim().regex(/^[0-9a-f]{0,16}$/i)).min(1).max(8).optional(),
  statsApiPort: z.number().int().min(1024).max(65535).optional(),
  statsIntervalSeconds: z.number().int().min(30).max(3600).optional(),
  panelPublicUrl: z.string().trim().max(255).refine((v) => v === "" || /^https?:\/\/.+/i.test(v), "Public URL must start with http:// or https://").optional(),
  xrayLogLevel: z.enum(["debug", "info", "warning", "error", "none"]).optional(),
  subProfileTitle: z.string().trim().min(1).max(25).optional(),
  subUpdateIntervalHours: z.number().int().min(1).max(168).optional(),
  subSupportUrl: z.string().trim().max(255).refine((v) => v === "" || /^https?:\/\/.+/i.test(v), "Support URL must start with http:// or https://").optional(),
  subWebPageUrl: z.string().trim().max(255).refine((v) => v === "" || /^https?:\/\/.+/i.test(v), "Web page URL must start with http:// or https://").optional(),
  subAnnounceText: z.string().max(240).optional(),
  happRoutingPreset: z.enum(["balanced-ru", "global-proxy", "privacy-strict"]).optional(),
  happEnableFragment: z.boolean().optional(),
  hideUnreachableInSub: z.boolean().optional(),
  subRemarkTemplate: z.string().max(120).optional(),
  routing: z.object({
    blockBitTorrent: z.boolean(),
    blockPrivateIp: z.boolean(),
    blockAds: z.boolean(),
    blockQuic: z.boolean(),
    directRu: z.boolean(),
    customRules: z.array(
      z.object({
        id: z.string().min(1).max(64),
        enabled: z.boolean(),
        name: z.string().trim().min(1).max(64),
        matchType: z.enum(["domain", "ip", "protocol"]),
        values: z.array(z.string().trim().min(1).max(128)).max(50),
        outboundTag: z.enum(["direct", "block", "warp"])
      })
    ).max(50)
  }).optional(),
  warp: z.object({
    enabled: z.boolean(),
    endpoint: z.string().trim().max(128),
    privateKey: z.string().trim().max(128).optional(),
    publicKey: z.string().trim().max(128),
    addresses: z.array(z.string().trim().min(1).max(64)).max(6),
    mtu: z.number().int().min(1e3).max(1500)
  }).optional(),
  branding: z.object({
    accentPreset: z.enum(["mint", "cyan", "violet", "amber", "rose"]),
    logoGlyph: z.string().trim().min(1).max(2),
    footerText: z.string().max(120),
    showStatusLink: z.boolean()
  }).optional(),
  maintenanceMode: z.boolean().optional(),
  maintenanceMessage: z.string().max(240).optional(),
  automation: z.object({
    expiringWarningDays: z.number().int().min(1).max(60),
    trafficAlertPercent: z.number().int().min(10).max(100),
    autoDisableUnreachableNodes: z.boolean(),
    lastRunAt: z.string().nullable().optional()
  }).optional(),
  welcomeMessageTemplate: z.string().max(600).optional()
});
var squadSchema = z.object({
  name: z.string().trim().min(2).max(64),
  description: z.string().trim().max(240).optional(),
  serverIds: z.array(z.string().min(1)).max(100),
  protocols: z.array(protocolEnum).min(1).max(9),
  defaultTrafficLimitGb: z.union([z.number().positive().max(1e5), z.null()]).optional(),
  defaultMaxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  defaultResetStrategy: resetStrategyEnum.optional(),
  defaultOnHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional()
});
loadDb();
function buildServerConfigsSnapshot(now = /* @__PURE__ */ new Date()) {
  const db = loadDb();
  const configs = {};
  for (const srv of db.servers) {
    const existing = db.appliedConfigByServer[srv.id] || (srv.isPrimary ? db.appliedConfigJson : null);
    if (existing) {
      configs[srv.id] = existing;
      continue;
    }
    const eligibleUsers = db.users.filter(
      (u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now)
    );
    const cfgUsers = srv.shareEnabled ? [...eligibleUsers, getServerShareClient(srv)] : eligibleUsers;
    configs[srv.id] = JSON.stringify(
      buildXrayConfig(
        cfgUsers,
        serverToPanelSettings(srv, db.settings),
        now,
        serverToSsOptions(srv),
        serverToVmessOptions(srv),
        serverToTrojanOptions(srv)
      ),
      null,
      2
    );
  }
  return configs;
}
async function performFullEncryptedBackup(trigger, actor) {
  const db = loadDb();
  const cfg = getBackupConfig();
  const now = /* @__PURE__ */ new Date();
  const serverConfigs = buildServerConfigsSnapshot(now);
  const { fullBackups: _omitFullBackups, ...dbSnapshot } = db;
  try {
    const { record, filePath } = createEncryptedBackupArchive({
      trigger,
      dbSnapshot,
      serverConfigs
    });
    const uploadRes = await uploadBackupToRemoteTarget(filePath, record.fileName);
    record.remoteTarget = uploadRes.target;
    record.remoteStatus = uploadRes.status;
    record.remoteError = uploadRes.error;
    const { kept, deleted } = rotateBackups([record, ...db.fullBackups], cfg.retentionCount, cfg.dir);
    db.fullBackups = kept;
    saveDb();
    appendLog(
      uploadRes.status === "failed" ? "warning" : "info",
      "backup",
      `Created encrypted ${trigger} backup ${record.fileName} (${record.serverConfigCount} server config(s), remote: ${record.remoteStatus}${deleted.length > 0 ? `, rotated ${deleted.length}` : ""})`
    );
    addAudit({
      ...actor,
      action: trigger === "pre_restore" ? "backup.pre_restore_created" : "backup.created",
      target: record.fileName,
      objectType: "backup_archive",
      objectId: record.id,
      detail: `Encrypted (${cfg.encryptionSource}) \xB7 ${record.serverConfigCount} config(s) \xB7 remote=${record.remoteStatus} \xB7 rotated=${deleted.length}`,
      outcome: uploadRes.status === "failed" ? "warning" : "success"
    });
    return { ok: true, record, rotatedCount: deleted.length };
  } catch (err) {
    const safeMsg = redactSecrets(err instanceof Error ? err.message : "Backup creation failed");
    appendLog("error", "backup", `Backup failed (${trigger}): ${safeMsg}`);
    addAudit({
      ...actor,
      action: "backup.failed",
      target: trigger,
      objectType: "backup_archive",
      objectId: trigger,
      detail: safeMsg,
      outcome: "failure"
    });
    return { ok: false, error: safeMsg };
  }
}
var schedulerTimer = null;
function startBackgroundScheduler() {
  if (schedulerTimer) clearInterval(schedulerTimer);
  const db = loadDb();
  const intervalMs = Math.max(30, db.settings.statsIntervalSeconds || 180) * 1e3;
  schedulerTimer = setInterval(() => {
    try {
      runTrafficSyncAndEnforcement("scheduler", "127.0.0.1");
    } catch (err) {
      console.error("Background stats/expiry task failed:", redactSecrets(String(err)));
    }
  }, intervalMs);
}
if (!IS_SERVERLESS2) {
  startBackgroundScheduler();
}
var backupTimer = null;
function startBackupScheduler() {
  if (backupTimer) clearInterval(backupTimer);
  const cfg = getBackupConfig();
  const intervalMs = cfg.scheduleHours * 3600 * 1e3;
  backupTimer = setInterval(() => {
    const db = loadDb();
    const latest = db.fullBackups.find((b) => b.status === "ok");
    const ageMs = latest ? Date.now() - Date.parse(latest.createdAt) : Number.POSITIVE_INFINITY;
    if (ageMs >= intervalMs * 0.9) {
      void performFullEncryptedBackup("scheduled", {
        actor: "scheduler",
        actorAdminId: null,
        actorRole: "system",
        ip: "127.0.0.1"
      });
    }
  }, Math.min(intervalMs, 3600 * 1e3));
}
if (!IS_SERVERLESS2) {
  startBackupScheduler();
}
app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    runtime: IS_SERVERLESS2 ? "serverless" : "node",
    timestamp: (/* @__PURE__ */ new Date()).toISOString()
  });
});
app.get("/api/auth/status", (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  const admin = session ? getAdminById(session.adminId) : void 0;
  const safe = admin ? toSafeAdmin(admin) : void 0;
  const envManaged = isEnvPasswordConfigured();
  const mustChangePassword = Boolean(
    safe?.mustChangePassword && !(safe.role === "owner" && envManaged)
  );
  res.json({
    needsSetup: needsAdminSetup(),
    authenticated: Boolean(admin && admin.enabled),
    envManaged,
    adminId: safe?.id,
    adminUsername: safe?.username || getAdminUsername(),
    role: safe?.role,
    mustChangePassword,
    canManageAllUsers: safe?.canManageAllUsers || false,
    permissions: safe?.permissions,
    limits: safe?.limits,
    encryptionEnvConfigured: isEncryptionEnvConfigured()
  });
});
app.post("/api/auth/setup", verifyCsrfProtection, (req, res) => {
  const ip = getClientIp(req);
  if (!needsAdminSetup()) {
    res.status(409).json({ error: "\u0410\u043A\u043A\u0430\u0443\u043D\u0442 \u0432\u043B\u0430\u0434\u0435\u043B\u044C\u0446\u0430 \u0443\u0436\u0435 \u043D\u0430\u0441\u0442\u0440\u043E\u0435\u043D." });
    return;
  }
  const parsed = setupPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043B\u043E\u0433\u0438\u043D (\u043B\u0430\u0442\u0438\u043D\u0438\u0446\u0430/\u0446\u0438\u0444\u0440\u044B, 2\u201332 \u0441\u0438\u043C\u0432\u043E\u043B\u0430) \u0438 \u043F\u0430\u0440\u043E\u043B\u044C (\u043C\u0438\u043D\u0438\u043C\u0443\u043C 8 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432)." });
    return;
  }
  const db = loadDb();
  const owner = getOwnerAdmin();
  const { hash, salt } = hashPassword(parsed.data.password);
  const username = parsed.data.username || owner.username || "admin";
  owner.username = username;
  owner.passwordHash = hash;
  owner.passwordSalt = salt;
  owner.mustChangePassword = false;
  owner.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  db.admin = { username, passwordHash: hash, passwordSalt: salt, updatedAt: owner.updatedAt };
  saveDb();
  const { token, maxAgeSeconds } = createSession(owner, ip);
  setSessionCookie(req, res, token, maxAgeSeconds);
  addAudit({
    actor: username,
    actorAdminId: owner.id,
    actorRole: "owner",
    action: "auth.setup",
    target: username,
    objectType: "admin",
    objectId: owner.id,
    detail: "Initial owner password claimed and stored with scrypt hash",
    ip,
    outcome: "success"
  });
  res.status(201).json({
    authenticated: true,
    needsSetup: false,
    adminUsername: username,
    role: "owner",
    token
  });
});
app.post("/api/auth/login", verifyCsrfProtection, (req, res) => {
  const ip = getClientIp(req);
  const rate = checkLoginRateLimit(ip);
  if (!rate.allowed) {
    res.setHeader("Retry-After", String(rate.retryAfterSeconds));
    addAudit({
      actor: "anonymous",
      actorAdminId: null,
      actorRole: "anonymous",
      action: "auth.rate_limited",
      target: String(req.body?.username || "admin"),
      objectType: "auth",
      objectId: ip,
      detail: `Blocked login attempt after repeated failures (retry in ${rate.retryAfterSeconds}s)`,
      ip,
      outcome: "warning"
    });
    res.status(429).json({
      error: `\u0421\u043B\u0438\u0448\u043A\u043E\u043C \u043C\u043D\u043E\u0433\u043E \u043D\u0435\u0443\u0434\u0430\u0447\u043D\u044B\u0445 \u043F\u043E\u043F\u044B\u0442\u043E\u043A. \u041F\u043E\u0432\u0442\u043E\u0440\u0438\u0442\u0435 \u0447\u0435\u0440\u0435\u0437 ${rate.retryAfterSeconds} \u0441\u0435\u043A.`,
      retryAfterSeconds: rate.retryAfterSeconds
    });
    return;
  }
  if (needsAdminSetup()) {
    res.status(409).json({ error: "\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u0441\u043E\u0437\u0434\u0430\u0439\u0442\u0435 \u0430\u043A\u043A\u0430\u0443\u043D\u0442 \u0432\u043B\u0430\u0434\u0435\u043B\u044C\u0446\u0430." });
    return;
  }
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u0412\u0432\u0435\u0434\u0438\u0442\u0435 \u043F\u0430\u0440\u043E\u043B\u044C." });
    return;
  }
  const matchedAdmin = authenticateAdmin(parsed.data.username, parsed.data.password);
  if (!matchedAdmin) {
    recordFailedLogin(ip);
    addAudit({
      actor: parsed.data.username || "anonymous",
      actorAdminId: null,
      actorRole: "anonymous",
      action: "auth.login_failed",
      target: parsed.data.username || "admin",
      objectType: "auth",
      objectId: ip,
      detail: "Invalid credentials or disabled admin account",
      ip,
      outcome: "failure"
    });
    res.status(401).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0439 \u043B\u043E\u0433\u0438\u043D \u0438\u043B\u0438 \u043F\u0430\u0440\u043E\u043B\u044C (\u043B\u0438\u0431\u043E \u0430\u043A\u043A\u0430\u0443\u043D\u0442 \u043E\u0442\u043A\u043B\u044E\u0447\u0451\u043D)." });
    return;
  }
  clearFailedLogins(ip);
  const { token, maxAgeSeconds } = createSession(matchedAdmin, ip);
  setSessionCookie(req, res, token, maxAgeSeconds);
  const safe = toSafeAdmin(matchedAdmin);
  const envManaged = isEnvPasswordConfigured();
  const mustChangePassword = Boolean(
    safe.mustChangePassword && !(safe.role === "owner" && envManaged)
  );
  addAudit({
    actor: matchedAdmin.username,
    actorAdminId: matchedAdmin.id,
    actorRole: matchedAdmin.role,
    action: "auth.login",
    target: matchedAdmin.username,
    objectType: "admin",
    objectId: matchedAdmin.id,
    detail: mustChangePassword ? "Login succeeded (password change required)" : "Admin session created",
    ip,
    outcome: "success"
  });
  void dispatchWebhooks(
    "admin.login",
    `\u0412\u0445\u043E\u0434: ${matchedAdmin.username} (${matchedAdmin.role}) \xB7 IP ${ip}`,
    { username: matchedAdmin.username, role: matchedAdmin.role, ip }
  );
  res.json({
    authenticated: true,
    adminId: safe.id,
    adminUsername: safe.username,
    role: safe.role,
    mustChangePassword,
    canManageAllUsers: safe.canManageAllUsers,
    limits: safe.limits,
    token
  });
});
app.post("/api/auth/logout", verifyCsrfProtection, (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  const ip = getClientIp(req);
  revokeSession(token);
  clearSessionCookie(req, res);
  if (session) {
    addAudit({
      actor: session.username,
      actorAdminId: session.adminId,
      actorRole: session.role,
      action: "auth.logout",
      target: session.username,
      objectType: "admin",
      objectId: session.adminId,
      detail: "Admin session revoked",
      ip,
      outcome: "success"
    });
  }
  res.json({ ok: true });
});
function buildHappMetaForUser(user, baseUrl) {
  const db = loadDb();
  const s = db.settings;
  const limitBytes = user.trafficLimitGb ? Math.round(user.trafficLimitGb * 1024 ** 3) : 0;
  const expireEpoch = user.expiresAt ? Math.floor(Date.parse(`${user.expiresAt}T23:59:59Z`) / 1e3) : 0;
  return {
    profileTitle: s.subProfileTitle || "Xray Reality VPN",
    updateIntervalHours: s.subUpdateIntervalHours || 6,
    supportUrl: s.subSupportUrl || "",
    webPageUrl: s.subWebPageUrl || `${baseUrl}/sub/${user.subToken}`,
    announceText: s.subAnnounceText || "",
    routingPreset: s.happRoutingPreset || "balanced-ru",
    enableFragment: s.happEnableFragment !== false,
    uploadBytes: user.uploadBytes,
    downloadBytes: user.downloadBytes,
    totalBytes: limitBytes,
    expireEpoch,
    remarkTemplate: s.subRemarkTemplate || ""
  };
}
function findUserBySubToken(token) {
  if (!token || token.length < 16) return void 0;
  const db = loadDb();
  return db.users.find((u) => {
    const a = Buffer.from(u.subToken);
    const b = Buffer.from(token);
    return a.length === b.length && crypto8.timingSafeEqual(a, b);
  });
}
function findServerByShareToken(token) {
  if (!token || token.length < 16) return void 0;
  const db = loadDb();
  return db.servers.find((s) => {
    if (!s.shareToken) return false;
    const a = Buffer.from(s.shareToken);
    const b = Buffer.from(token);
    return a.length === b.length && crypto8.timingSafeEqual(a, b);
  });
}
function buildHappMetaForServer(srv, baseUrl) {
  const db = loadDb();
  const s = db.settings;
  const titleBase = `${srv.country} \xB7 ${srv.name}`.slice(0, 25);
  return {
    profileTitle: titleBase || s.subProfileTitle || "Xray Reality VPN",
    updateIntervalHours: s.subUpdateIntervalHours || 6,
    supportUrl: s.subSupportUrl || "",
    webPageUrl: s.subWebPageUrl || `${baseUrl}/sub/server/${srv.shareToken}`,
    announceText: s.subAnnounceText || "",
    routingPreset: s.happRoutingPreset || "balanced-ru",
    enableFragment: s.happEnableFragment !== false,
    uploadBytes: 0,
    downloadBytes: 0,
    totalBytes: 0,
    expireEpoch: 0,
    remarkTemplate: s.subRemarkTemplate || ""
  };
}
async function buildServerSharePayload(srv, baseUrl) {
  const target = serverToSubTarget(srv);
  const shareClient = getServerShareClient(srv);
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const subscriptionUrl = `${cleanBase}/api/sub/server/${srv.shareToken}`;
  const subPageUrl = `${cleanBase}/sub/server/${srv.shareToken}`;
  const happMeta = buildHappMetaForServer(srv, cleanBase);
  const tpl = happMeta.remarkTemplate;
  const vlessLinks = buildUserVlessLinks(shareClient, [target], tpl);
  const vmessLinks = buildUserVmessLinks(shareClient, [target], tpl);
  const trojanLinks = buildUserTrojanLinks(shareClient, [target], tpl);
  const ssLinks = buildUserShadowsocksLinks(shareClient, [target], tpl);
  const hy2Links = buildUserHysteria2Links(shareClient, [target], tpl);
  const allLinks = buildAllProtocolLinks(shareClient, [target], tpl);
  const primaryLink = vlessLinks[0]?.link || vmessLinks[0]?.link || trojanLinks[0]?.link || ssLinks[0]?.link || hy2Links[0]?.link || allLinks[0]?.link || subscriptionUrl;
  const [qrDataUrl, nodeQrDataUrl] = await Promise.all([
    QRCode.toDataURL(subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: "#0f172a", light: "#f8fafc" },
      errorCorrectionLevel: "M"
    }),
    QRCode.toDataURL(primaryLink, {
      width: 280,
      margin: 2,
      color: { dark: "#0f172a", light: "#f8fafc" },
      errorCorrectionLevel: "M"
    })
  ]);
  return {
    serverId: srv.id,
    serverName: srv.name,
    country: srv.country,
    address: srv.address,
    port: srv.port,
    shareEnabled: srv.shareEnabled !== false,
    shareTokenPreview: `${srv.shareToken.slice(0, 6)}\u2022\u2022\u2022\u2022${srv.shareToken.slice(-4)}`,
    subscriptionUrl,
    subPageUrl,
    happDeepLink: buildHappAddDeepLink(`${subscriptionUrl}?format=happ`),
    happRoutingDeepLink: buildHappRoutingDeepLink(happMeta.routingPreset),
    happSubscriptionText: buildHappSubscriptionBody(shareClient, [target], happMeta),
    vlessLink: vlessLinks[0]?.link || "",
    vmessLink: vmessLinks[0]?.link || null,
    trojanLink: trojanLinks[0]?.link || null,
    ssLink: ssLinks[0]?.link || null,
    hy2Link: hy2Links[0]?.link || null,
    allLinks,
    clashYaml: buildClashYaml(shareClient, [target], tpl),
    singboxJson: buildSingboxJson(shareClient, [target], tpl),
    qrDataUrl,
    nodeQrDataUrl
  };
}
app.get("/sub/server/:token", async (req, res) => {
  const srv = findServerByShareToken(req.params.token);
  if (!srv) {
    res.status(404).type("text/plain").send("Server subscription not found");
    return;
  }
  if (!srv.enabled || srv.shareEnabled === false) {
    res.status(403).type("text/plain").send("Server subscription disabled");
    return;
  }
  const baseUrl = resolvePublicBaseUrl(req);
  const share = await buildServerSharePayload(srv, baseUrl);
  const happMeta = buildHappMetaForServer(srv, baseUrl);
  const html = renderPublicSubPage({
    profileTitle: happMeta.profileTitle,
    userName: `${srv.address}:${srv.port}`,
    status: "active",
    onHold: false,
    onHoldDays: null,
    maxDevices: null,
    deviceCount: 0,
    uploadBytes: 0,
    downloadBytes: 0,
    trafficLimitGb: null,
    expiresAt: null,
    announceText: happMeta.announceText,
    supportUrl: happMeta.supportUrl,
    subscriptionUrl: share.subscriptionUrl,
    happDeepLink: share.happDeepLink,
    happRoutingDeepLink: share.happRoutingDeepLink,
    clashUrl: `${share.subscriptionUrl}?format=clash`,
    singboxUrl: `${share.subscriptionUrl}?format=singbox`,
    qrDataUrl: share.qrDataUrl,
    links: share.allLinks
  });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});
app.get("/api/sub/server/:token", (req, res) => {
  const srv = findServerByShareToken(req.params.token);
  if (!srv) {
    res.status(404).type("text/plain").send("Server subscription not found");
    return;
  }
  if (!srv.enabled || srv.shareEnabled === false) {
    res.status(403).type("text/plain").send("Server subscription disabled");
    return;
  }
  const target = serverToSubTarget(srv);
  const shareClient = getServerShareClient(srv);
  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForServer(srv, baseUrl);
  const headers = buildHappHeaders(happMeta);
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }
  const ua = (typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : "").toLowerCase();
  const rawFmt = typeof req.query.format === "string" ? req.query.format.toLowerCase() : "";
  const fmt = rawFmt || (ua.includes("happ") ? "happ" : "all");
  const tpl = happMeta.remarkTemplate;
  if (fmt === "clash" || fmt === "yaml" || fmt === "mihomo") {
    res.setHeader("Content-Type", "text/yaml; charset=utf-8");
    res.send(buildClashYaml(shareClient, [target], tpl));
    return;
  }
  if (fmt === "singbox" || fmt === "sing-box" || fmt === "json") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.send(buildSingboxJson(shareClient, [target], tpl));
    return;
  }
  if (fmt === "happ") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildHappSubscriptionBody(shareClient, [target], happMeta));
    return;
  }
  if (fmt === "vmess") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserVmessLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "trojan") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserTrojanLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "ss" || fmt === "shadowsocks") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserShadowsocksLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "hysteria2" || fmt === "hy2" || fmt === "hysteria") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserHysteria2Links(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "vless") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserVlessLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "tuic" || fmt === "wireguard" || fmt === "wg" || fmt === "socks" || fmt === "socks5" || fmt === "http") {
    const normalized = fmt === "wg" ? "wireguard" : fmt === "socks5" ? "socks" : fmt;
    const filtered = buildAllProtocolLinks(shareClient, [target], tpl).filter((x) => x.protocol === normalized).map((x) => x.link);
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(filtered));
    return;
  }
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.send(buildLinesBase64(buildAllProtocolLinks(shareClient, [target], tpl).map((x) => x.link)));
});
app.get("/sub/:token", async (req, res) => {
  const user = findUserBySubToken(req.params.token);
  if (!user) {
    res.status(404).type("text/plain").send("Subscription not found");
    return;
  }
  const sub = getOrCreateSubscription(user);
  if (sub.revoked) {
    res.status(403).type("text/plain").send("Subscription revoked");
    return;
  }
  const db = loadDb();
  const hideDead = Boolean(db.settings.hideUnreachableInSub);
  const rawProfileId = typeof req.query.profile === "string" ? req.query.profile.trim() : "";
  const selectedProfile = rawProfileId ? (db.subProfiles || []).find((p) => p.id === rawProfileId) || null : null;
  const candidateServers = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id) && (!hideDead || s.healthStatus !== "unreachable")
  );
  const allowedServers = (selectedProfile ? applySubProfileFilter(candidateServers, selectedProfile) : candidateServers).map(serverToSubTarget);
  const baseUrl = resolvePublicBaseUrl(req);
  const profileQuery = selectedProfile ? `?profile=${encodeURIComponent(selectedProfile.id)}` : "";
  const subscriptionUrl = `${baseUrl}/api/sub/${user.subToken}${profileQuery}`;
  const happFormatQuery = selectedProfile ? `?format=happ&profile=${encodeURIComponent(selectedProfile.id)}` : "?format=happ";
  const clashFormatQuery = selectedProfile ? `?format=clash&profile=${encodeURIComponent(selectedProfile.id)}` : "?format=clash";
  const singboxFormatQuery = selectedProfile ? `?format=singbox&profile=${encodeURIComponent(selectedProfile.id)}` : "?format=singbox";
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const qrDataUrl = await QRCode.toDataURL(subscriptionUrl, {
    width: 240,
    margin: 2,
    color: { dark: "#0f172a", light: "#f8fafc" },
    errorCorrectionLevel: "M"
  });
  const nowMs = Date.now();
  const userStatus = getUserStatus(user);
  const expMs = user.expiresAt ? Date.parse(`${user.expiresAt}T23:59:59Z`) : NaN;
  const isExpiringSoon = !Number.isNaN(expMs) && expMs >= nowMs && expMs - nowMs <= 7 * 86400 * 1e3;
  const activeAnnouncements = (db.announcements || []).filter((a) => {
    if (!a.enabled) return false;
    if (a.expiresAt) {
      const ae = Date.parse(`${a.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(ae) && ae < nowMs) return false;
    }
    if (a.target === "active" && userStatus !== "active") return false;
    if (a.target === "expiring_7d" && !isExpiringSoon) return false;
    return true;
  }).sort((a, b) => Number(b.pinned) - Number(a.pinned));
  const html = renderPublicSubPage({
    profileTitle: happMeta.profileTitle,
    userName: user.name,
    status: userStatus,
    onHold: Boolean(user.onHold),
    onHoldDays: user.onHoldDays ?? null,
    maxDevices: user.maxDevices ?? null,
    deviceCount: Array.isArray(sub.devices) ? sub.devices.length : 0,
    uploadBytes: user.uploadBytes,
    downloadBytes: user.downloadBytes,
    trafficLimitGb: user.trafficLimitGb,
    expiresAt: user.expiresAt,
    announceText: happMeta.announceText,
    supportUrl: happMeta.supportUrl,
    subscriptionUrl,
    happDeepLink: buildHappAddDeepLink(`${baseUrl}/api/sub/${user.subToken}${happFormatQuery}`),
    happRoutingDeepLink: buildHappRoutingDeepLink(happMeta.routingPreset),
    clashUrl: `${baseUrl}/api/sub/${user.subToken}${clashFormatQuery}`,
    singboxUrl: `${baseUrl}/api/sub/${user.subToken}${singboxFormatQuery}`,
    qrDataUrl,
    links: isUserEligibleForConfig(user) ? buildAllProtocolLinks(user, allowedServers) : [],
    accentPreset: db.settings.branding?.accentPreset || "mint",
    logoGlyph: db.settings.branding?.logoGlyph || "V",
    footerText: db.settings.branding?.footerText || "",
    showStatusLink: db.settings.branding?.showStatusLink !== false,
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || "",
    announcements: activeAnnouncements.map((a) => ({
      title: a.title,
      message: a.message,
      linkUrl: a.linkUrl,
      pinned: a.pinned
    }))
  });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});
app.get("/api/sub/:token", (req, res) => {
  const user = findUserBySubToken(req.params.token);
  if (!user) {
    res.status(404).type("text/plain").send("Subscription not found");
    return;
  }
  const sub = getOrCreateSubscription(user);
  if (sub.revoked) {
    res.status(403).type("text/plain").send("Subscription revoked");
    return;
  }
  if (!isUserEligibleForConfig(user)) {
    res.status(403).type("text/plain").send("Subscription inactive, expired, or over traffic limit");
    return;
  }
  const db = loadDb();
  const hideDead = Boolean(db.settings.hideUnreachableInSub);
  const rawProfileId = typeof req.query.profile === "string" ? req.query.profile.trim() : "";
  const selectedProfile = rawProfileId ? (db.subProfiles || []).find((p) => p.id === rawProfileId) || null : null;
  const candidateServers = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id) && (!hideDead || s.healthStatus !== "unreachable")
  );
  const allowedServers = (selectedProfile ? applySubProfileFilter(candidateServers, selectedProfile) : candidateServers).map(serverToSubTarget);
  if (allowedServers.length === 0) {
    res.status(404).type("text/plain").send("No active servers assigned to this subscription");
    return;
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  if (!Array.isArray(sub.devices)) sub.devices = [];
  const identity = resolveDeviceIdentity({
    hwidHeader: typeof req.headers["x-hwid"] === "string" ? req.headers["x-hwid"] : null,
    deviceIdHeader: typeof req.headers["x-device-id"] === "string" ? req.headers["x-device-id"] : null,
    queryDeviceId: typeof req.query.hwid === "string" ? req.query.hwid : typeof req.query.device === "string" ? req.query.device : null,
    deviceOsHeader: typeof req.headers["x-device-os"] === "string" ? req.headers["x-device-os"] : null,
    deviceModelHeader: typeof req.headers["x-device-model"] === "string" ? req.headers["x-device-model"] : null,
    userAgent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : null,
    ip: getClientIp(req)
  });
  const devCheck = registerSubscriptionDevice(sub.devices, identity, user.maxDevices ?? null, nowIso);
  if (!devCheck.allowed) {
    addAudit({
      actor: user.name,
      actorAdminId: null,
      actorRole: "anonymous",
      action: "subscription.device_limit_hit",
      target: user.name,
      objectType: "subscription",
      objectId: sub.id,
      detail: `Blocked new device (${identity.label}) \u2014 limit ${devCheck.currentCount}/${devCheck.maxDevices}`,
      ip: getClientIp(req),
      outcome: "warning"
    });
    res.setHeader("X-Device-Limit", `${devCheck.currentCount}/${devCheck.maxDevices}`);
    res.status(403).type("text/plain; charset=utf-8").send(
      `\u041F\u0440\u0435\u0432\u044B\u0448\u0435\u043D \u043B\u0438\u043C\u0438\u0442 \u0443\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432 (${devCheck.currentCount} / ${devCheck.maxDevices}). \u041E\u0442\u0432\u044F\u0436\u0438\u0442\u0435 \u0441\u0442\u0430\u0440\u043E\u0435 \u0443\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u043E \u0432 \u043F\u0430\u043D\u0435\u043B\u0438 \u0438\u043B\u0438 \u043E\u0431\u0440\u0430\u0442\u0438\u0442\u0435\u0441\u044C \u0432 \u043F\u043E\u0434\u0434\u0435\u0440\u0436\u043A\u0443.`
    );
    return;
  }
  if (user.onHold && user.onHoldDays && user.onHoldDays > 0) {
    user.onHold = false;
    user.expiresAt = new Date(Date.now() + user.onHoldDays * 86400 * 1e3).toISOString().slice(0, 10);
    user.updatedAt = nowIso;
  }
  sub.lastFetchedAt = nowIso;
  sub.lastUserAgent = identity.userAgent;
  sub.fetchCount = (sub.fetchCount || 0) + 1;
  saveDb();
  if (user.maxDevices !== null && user.maxDevices > 0) {
    res.setHeader("X-Device-Limit", `${devCheck.currentCount}/${user.maxDevices}`);
  }
  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const headers = buildHappHeaders(happMeta);
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }
  const ua = (sub.lastUserAgent || "").toLowerCase();
  const rawFmt = typeof req.query.format === "string" ? req.query.format.toLowerCase() : "";
  const fmt = rawFmt || (ua.includes("happ") ? "happ" : "all");
  const tpl = happMeta.remarkTemplate;
  if (fmt === "clash" || fmt === "yaml" || fmt === "mihomo") {
    res.setHeader("Content-Type", "text/yaml; charset=utf-8");
    res.send(buildClashYaml(user, allowedServers, tpl));
    return;
  }
  if (fmt === "singbox" || fmt === "sing-box" || fmt === "json") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.send(buildSingboxJson(user, allowedServers, tpl));
    return;
  }
  if (fmt === "happ") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildHappSubscriptionBody(user, allowedServers, happMeta));
    return;
  }
  if (fmt === "vmess") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserVmessLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "trojan") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserTrojanLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "ss" || fmt === "shadowsocks") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserShadowsocksLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "hysteria2" || fmt === "hy2" || fmt === "hysteria") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserHysteria2Links(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "vless") {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(buildUserVlessLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === "tuic" || fmt === "wireguard" || fmt === "wg" || fmt === "socks" || fmt === "socks5" || fmt === "http") {
    const normalized = fmt === "wg" ? "wireguard" : fmt === "socks5" ? "socks" : fmt;
    const filtered = buildAllProtocolLinks(user, allowedServers, tpl).filter((x) => x.protocol === normalized).map((x) => x.link);
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(buildLinesBase64(filtered));
    return;
  }
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.send(buildLinesBase64(buildAllProtocolLinks(user, allowedServers, tpl).map((x) => x.link)));
});
var redeemAttempts = /* @__PURE__ */ new Map();
var REDEEM_WINDOW_MS = 1e3 * 60 * 15;
var REDEEM_MAX_ATTEMPTS = 25;
function checkRedeemRateLimit(ip) {
  const now = Date.now();
  const list = (redeemAttempts.get(ip) || []).filter((ts) => now - ts < REDEEM_WINDOW_MS);
  redeemAttempts.set(ip, list);
  return list.length < REDEEM_MAX_ATTEMPTS;
}
function recordRedeemAttempt(ip) {
  const now = Date.now();
  const list = (redeemAttempts.get(ip) || []).filter((ts) => now - ts < REDEEM_WINDOW_MS);
  list.push(now);
  redeemAttempts.set(ip, list);
}
function inviteFailureMessage(reason) {
  switch (reason) {
    case "disabled":
      return "\u042D\u0442\u043E\u0442 \u043A\u043E\u0434 \u043E\u0442\u043A\u043B\u044E\u0447\u0451\u043D \u0430\u0434\u043C\u0438\u043D\u0438\u0441\u0442\u0440\u0430\u0442\u043E\u0440\u043E\u043C.";
    case "exhausted":
      return "\u041B\u0438\u043C\u0438\u0442 \u0430\u043A\u0442\u0438\u0432\u0430\u0446\u0438\u0439 \u0434\u043B\u044F \u044D\u0442\u043E\u0433\u043E \u043A\u043E\u0434\u0430 \u0443\u0436\u0435 \u0438\u0441\u0447\u0435\u0440\u043F\u0430\u043D.";
    case "expired":
      return "\u0421\u0440\u043E\u043A \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u044F \u044D\u0442\u043E\u0433\u043E \u043A\u043E\u0434\u0430 \u0438\u0441\u0442\u0451\u043A.";
    default:
      return "\u041A\u043E\u0434 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D. \u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0440\u0430\u0432\u0438\u043B\u044C\u043D\u043E\u0441\u0442\u044C \u0432\u0432\u043E\u0434\u0430.";
  }
}
app.get("/redeem/:code", (req, res) => {
  const rawCode = String(req.params.code || "").trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invites = db.invites || [];
  const invite = invites.find((i) => i.code.toUpperCase() === rawCode);
  const brandTitle = db.settings.subProfileTitle || "Xray Reality VPN";
  const supportUrl = db.settings.subSupportUrl || "";
  const redeemBrand = {
    accentPreset: db.settings.branding?.accentPreset || "mint",
    logoGlyph: db.settings.branding?.logoGlyph || "V",
    footerText: db.settings.branding?.footerText || "",
    showStatusLink: db.settings.branding?.showStatusLink !== false,
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || ""
  };
  if (!invite) {
    res.status(404).type("html").send(
      renderRedeemPage({
        brandTitle,
        code: rawCode || "\u2014",
        error: inviteFailureMessage("not_found"),
        supportUrl,
        ...redeemBrand
      })
    );
    return;
  }
  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).type("html").send(
      renderRedeemPage({
        brandTitle,
        code: invite.code,
        error: inviteFailureMessage(check.reason),
        supportUrl,
        ...redeemBrand
      })
    );
    return;
  }
  res.type("html").send(
    renderRedeemPage({
      brandTitle,
      code: invite.code,
      supportUrl,
      ...redeemBrand,
      planSummary: {
        planName: invite.planName,
        trafficLimitGb: invite.trafficLimitGb,
        durationDays: invite.durationDays,
        maxDevices: invite.maxDevices,
        onHold: invite.onHold,
        remainingUses: Math.max(0, invite.maxUses - invite.usedCount),
        expiresAt: invite.expiresAt,
        protocol: invite.protocol
      }
    })
  );
});
app.get("/api/redeem/:code", (req, res) => {
  const rawCode = String(req.params.code || "").trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.code.toUpperCase() === rawCode);
  if (!invite) {
    res.status(404).json({ valid: false, code: rawCode, reason: inviteFailureMessage("not_found") });
    return;
  }
  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).json({ valid: false, code: invite.code, reason: inviteFailureMessage(check.reason) });
    return;
  }
  res.json({
    valid: true,
    code: invite.code,
    planName: invite.planName,
    trafficLimitGb: invite.trafficLimitGb,
    durationDays: invite.durationDays,
    maxDevices: invite.maxDevices,
    onHold: invite.onHold,
    protocol: invite.protocol,
    remainingUses: Math.max(0, invite.maxUses - invite.usedCount),
    expiresAt: invite.expiresAt
  });
});
app.post("/api/redeem/:code", async (req, res) => {
  const ip = getClientIp(req);
  if (!checkRedeemRateLimit(ip)) {
    res.status(429).json({ ok: false, error: "\u0421\u043B\u0438\u0448\u043A\u043E\u043C \u043C\u043D\u043E\u0433\u043E \u043F\u043E\u043F\u044B\u0442\u043E\u043A. \u041F\u043E\u0432\u0442\u043E\u0440\u0438\u0442\u0435 \u0447\u0435\u0440\u0435\u0437 \u043D\u0435\u0441\u043A\u043E\u043B\u044C\u043A\u043E \u043C\u0438\u043D\u0443\u0442." });
    return;
  }
  recordRedeemAttempt(ip);
  const rawCode = String(req.params.code || "").trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.code.toUpperCase() === rawCode);
  if (!invite) {
    res.status(404).json({ ok: false, error: inviteFailureMessage("not_found") });
    return;
  }
  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).json({ ok: false, error: inviteFailureMessage(check.reason) });
    return;
  }
  const bodyParsed = z.object({ userName: z.string().max(40).optional() }).safeParse(req.body || {});
  const cleanedName = bodyParsed.success ? (bodyParsed.data.userName || "").replace(/[^\p{L}\p{N}._\- ]/gu, "").trim().slice(0, 32) : "";
  const suffix = crypto8.randomBytes(2).toString("hex");
  const userName = cleanedName ? `${cleanedName}` : `guest-${suffix}`;
  const finalName = db.users.some((u) => u.name.toLowerCase() === userName.toLowerCase()) ? `${userName}-${suffix}`.slice(0, 36) : userName;
  const owner = getOwnerAdmin();
  const assignedServerIds = invite.serverIds && invite.serverIds.length > 0 ? invite.serverIds.filter((id) => db.servers.some((s) => s.id === id)) : db.servers.filter((s) => s.enabled).map((s) => s.id);
  const now = /* @__PURE__ */ new Date();
  const nowIso = now.toISOString();
  const expiresAt = !invite.onHold && invite.durationDays && invite.durationDays > 0 ? new Date(now.getTime() + invite.durationDays * 86400 * 1e3).toISOString().slice(0, 10) : null;
  const newUser = {
    id: crypto8.randomUUID(),
    name: finalName,
    uuid: crypto8.randomUUID(),
    subToken: crypto8.randomBytes(18).toString("base64url"),
    enabled: true,
    trafficLimitGb: invite.trafficLimitGb,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt,
    notes: `\u0410\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u043D\u043E \u043F\u043E \u043A\u043E\u0434\u0443 ${invite.code}${invite.planName ? ` (${invite.planName})` : ""}`,
    ownerAdminId: owner.id,
    allowedServerIds: assignedServerIds,
    protocol: invite.protocol || "vless-reality",
    ssPassword: generateShadowsocks2022Key("2022-blake3-aes-256-gcm"),
    hy2Password: generateHysteriaPassword(18),
    trojanPassword: generateTrojanPassword(20),
    maxDevices: invite.maxDevices,
    onHold: Boolean(invite.onHold),
    onHoldDays: invite.onHold ? invite.durationDays ?? 30 : null,
    trafficResetStrategy: invite.trafficResetStrategy || "no_reset",
    lastTrafficResetAt: nowIso,
    squadIds: [],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastSeenAt: null,
    disabledReason: null
  };
  db.users.unshift(newUser);
  getOrCreateSubscription(newUser);
  invite.usedCount += 1;
  invite.redeemedUserIds = Array.isArray(invite.redeemedUserIds) ? [...invite.redeemedUserIds, newUser.id] : [newUser.id];
  invite.updatedAt = nowIso;
  saveDb();
  syncAffectedServers(assignedServerIds, req);
  addAudit({
    actor: "invite-portal",
    actorAdminId: null,
    actorRole: "anonymous",
    action: "invite.redeemed",
    target: newUser.name,
    objectType: "invite",
    objectId: invite.id,
    detail: `Code ${invite.code} redeemed (${invite.usedCount}/${invite.maxUses}) -> user ${newUser.name}`,
    ip,
    outcome: "success"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  const subscriptionUrl = `${baseUrl}/api/sub/${newUser.subToken}`;
  const subPageUrl = `${baseUrl}/sub/${newUser.subToken}`;
  const happDeepLink = buildHappAddDeepLink(`${subscriptionUrl}?format=happ`);
  const qrDataUrl = await QRCode.toDataURL(subscriptionUrl, {
    width: 240,
    margin: 2,
    color: { dark: "#0f172a", light: "#f8fafc" },
    errorCorrectionLevel: "M"
  });
  void dispatchWebhooks(
    "invite.redeemed",
    `\u041A\u043E\u0434 ${invite.code} \u0430\u043A\u0442\u0438\u0432\u0438\u0440\u043E\u0432\u0430\u043D \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u0435\u043C ${newUser.name} (${invite.usedCount}/${invite.maxUses})`,
    { code: invite.code, userName: newUser.name, planName: invite.planName }
  );
  res.status(201).json({
    ok: true,
    userName: newUser.name,
    subscriptionUrl,
    subPageUrl,
    happDeepLink,
    qrDataUrl
  });
});
function buildPublicStatusPayload() {
  const db = loadDb();
  const enabledServers = db.servers.filter((s) => s.enabled);
  const healthyNodes = enabledServers.filter((s) => s.healthStatus === "healthy").length;
  const uptimePercent = enabledServers.length > 0 ? Math.round(healthyNodes / enabledServers.length * 100) : 100;
  const regionMap = /* @__PURE__ */ new Map();
  for (const s of enabledServers) {
    const country = (s.country || "\u0414\u0440\u0443\u0433\u0438\u0435").trim();
    const row = regionMap.get(country) || {
      total: 0,
      healthy: 0,
      degraded: 0,
      unreachable: 0,
      pings: []
    };
    row.total += 1;
    if (s.healthStatus === "healthy") row.healthy += 1;
    else if (s.healthStatus === "degraded") row.degraded += 1;
    else if (s.healthStatus === "unreachable") row.unreachable += 1;
    if (typeof s.latencyMs === "number" && Number.isFinite(s.latencyMs)) row.pings.push(s.latencyMs);
    regionMap.set(country, row);
  }
  const regions = Array.from(regionMap.entries()).map(([country, r]) => ({
    country,
    total: r.total,
    healthy: r.healthy,
    degraded: r.degraded,
    unreachable: r.unreachable,
    avgLatencyMs: r.pings.length > 0 ? Math.round(r.pings.reduce((a, b) => a + b, 0) / r.pings.length) : null
  })).sort((a, b) => b.total - a.total);
  const nowMs = Date.now();
  const announcements = (db.announcements || []).filter((a) => {
    if (!a.enabled) return false;
    if (a.expiresAt) {
      const ae = Date.parse(`${a.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(ae) && ae < nowMs) return false;
    }
    return a.target === "all";
  }).sort((a, b) => Number(b.pinned) - Number(a.pinned)).slice(0, 5).map((a) => ({ title: a.title, message: a.message, pinned: a.pinned, createdAt: a.createdAt }));
  return {
    brandTitle: db.settings.subProfileTitle || "Xray Reality VPN",
    logoGlyph: db.settings.branding?.logoGlyph || "V",
    accentPreset: db.settings.branding?.accentPreset || "mint",
    footerText: db.settings.branding?.footerText || "",
    supportUrl: db.settings.subSupportUrl || "",
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || "",
    checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
    uptimePercent,
    totalNodes: enabledServers.length,
    healthyNodes,
    regions,
    announcements
  };
}
app.get("/status", (_req, res) => {
  const html = renderPublicStatusPage(buildPublicStatusPayload());
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});
app.get("/api/public/status", (_req, res) => {
  const payload = buildPublicStatusPayload();
  res.setHeader("Cache-Control", "public, max-age=30");
  res.json({
    title: payload.brandTitle,
    status: payload.maintenanceMode ? "maintenance" : payload.totalNodes === 0 ? "empty" : payload.healthyNodes === payload.totalNodes ? "operational" : payload.healthyNodes > 0 ? "degraded" : "outage",
    maintenanceMode: payload.maintenanceMode,
    maintenanceMessage: payload.maintenanceMessage,
    uptimePercent: payload.uptimePercent,
    totalNodes: payload.totalNodes,
    healthyNodes: payload.healthyNodes,
    checkedAt: payload.checkedAt,
    regions: payload.regions,
    announcements: payload.announcements
  });
});
app.get("/api/public/badge.svg", (req, res) => {
  const payload = buildPublicStatusPayload();
  const label = typeof req.query.label === "string" && req.query.label.trim() ? req.query.label.trim().slice(0, 20) : "VPN";
  let value = `${payload.uptimePercent}% online`;
  let tone = "ok";
  if (payload.maintenanceMode) {
    value = "maintenance";
    tone = "warn";
  } else if (payload.totalNodes === 0) {
    value = "ready";
    tone = "ok";
  } else if (payload.healthyNodes === 0) {
    value = "offline";
    tone = "bad";
  } else if (payload.healthyNodes < payload.totalNodes) {
    value = `${payload.healthyNodes}/${payload.totalNodes} online`;
    tone = "warn";
  }
  const svg = renderStatusBadgeSvg({
    label,
    value,
    accentPreset: payload.accentPreset,
    maintenanceMode: payload.maintenanceMode,
    tone
  });
  res.setHeader("Content-Type", "image/svg+xml; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=60");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.send(svg);
});
async function sendSingleWebhook(rule, event, summary, details = {}) {
  const db = loadDb();
  let rawUrl = "";
  try {
    rawUrl = decryptSecret(rule.urlEncrypted);
  } catch {
    return { ok: false, statusCode: null, error: "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0441\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u0442\u044C URL \u0432\u0435\u0431\u0445\u0443\u043A\u0430." };
  }
  const urlCheck = validateWebhookUrl(rawUrl);
  if (!urlCheck.ok) {
    return { ok: false, statusCode: null, error: urlCheck.error };
  }
  const body = buildWebhookPayload(rule, event, summary, details);
  const headers = { "Content-Type": "application/json" };
  if (rule.secretEncrypted) {
    try {
      const secret = decryptSecret(rule.secretEncrypted);
      if (secret) headers["X-Panel-Signature"] = `sha256=${signWebhookBody(body, secret)}`;
    } catch {
    }
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7e3);
  let statusCode = null;
  let error = null;
  let ok = false;
  try {
    const resp = await fetch(urlCheck.url.toString(), {
      method: "POST",
      headers,
      body,
      redirect: "error",
      signal: controller.signal
    });
    statusCode = resp.status;
    ok = resp.ok;
    if (!resp.ok) error = `HTTP ${resp.status}`;
  } catch (err) {
    error = err instanceof Error ? err.message : "\u041E\u0448\u0438\u0431\u043A\u0430 \u043E\u0442\u043F\u0440\u0430\u0432\u043A\u0438 \u0432\u0435\u0431\u0445\u0443\u043A\u0430";
  } finally {
    clearTimeout(timer);
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  rule.lastStatus = statusCode;
  rule.lastSentAt = nowIso;
  rule.lastError = error;
  rule.updatedAt = nowIso;
  if (!Array.isArray(db.webhookDeliveries)) db.webhookDeliveries = [];
  db.webhookDeliveries.unshift({
    id: `whd-${crypto8.randomBytes(5).toString("hex")}`,
    ruleId: rule.id,
    ruleName: rule.name,
    event,
    ok,
    statusCode,
    error,
    summary: summary.slice(0, 180),
    createdAt: nowIso
  });
  if (db.webhookDeliveries.length > 100) {
    db.webhookDeliveries = db.webhookDeliveries.slice(0, 100);
  }
  saveDb();
  return { ok, statusCode, error };
}
async function dispatchWebhooks(event, summary, details = {}) {
  const db = loadDb();
  const rules = (db.webhooks || []).filter((r) => r.enabled && r.events.includes(event));
  let count = 0;
  for (const r of rules) {
    count += 1;
    await sendSingleWebhook(r, event, summary, details).catch(() => {
    });
  }
  return count;
}
app.use("/api", (req, res, next) => {
  if (req.path === "/health" || req.path === "/auth/status" || req.path === "/auth/setup" || req.path === "/auth/login" || req.path === "/auth/logout" || req.path.startsWith("/sub/") || req.path.startsWith("/redeem/")) {
    next();
    return;
  }
  requireAuth(req, res, next);
});
app.use("/api", verifyCsrfProtection);
app.get("/api/auth/sessions", (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const list = listSessionsForAdmin(req.adminAccount.id, token);
  res.json({ sessions: list });
});
app.post("/api/auth/sessions/revoke-others", (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const admin = req.adminAccount;
  revokeAllSessionsForAdmin(admin.id, token);
  const list = listSessionsForAdmin(admin.id, token);
  addAudit({
    ...auditActor(req),
    action: "auth.sessions_revoked_others",
    target: admin.username,
    objectType: "admin",
    objectId: admin.id,
    detail: "Revoked all other active sessions",
    outcome: "success"
  });
  res.json({ ok: true, sessions: list });
});
app.delete("/api/auth/sessions/:id", (req, res) => {
  const admin = req.adminAccount;
  const sessionId = String(req.params.id || "").trim();
  const removed = revokeSessionById(admin.id, sessionId);
  if (!removed) {
    res.status(404).json({ error: "\u0421\u0435\u0441\u0441\u0438\u044F \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u0430 \u0438\u043B\u0438 \u0443\u0436\u0435 \u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043D\u0430." });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: "auth.session_revoked",
    target: admin.username,
    objectType: "admin",
    objectId: admin.id,
    detail: `Revoked session ${sessionId}`,
    outcome: "success"
  });
  const token = getSessionTokenFromRequest(req);
  res.json({ ok: true, sessions: listSessionsForAdmin(admin.id, token) });
});
app.post("/api/auth/change-password", (req, res) => {
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u043E\u0432\u044B\u0439 \u043F\u0430\u0440\u043E\u043B\u044C \u0434\u043E\u043B\u0436\u0435\u043D \u0441\u043E\u0434\u0435\u0440\u0436\u0430\u0442\u044C \u043C\u0438\u043D\u0438\u043C\u0443\u043C 8 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const admin = req.adminRecord;
  if (admin.role === "owner" && isEnvPasswordConfigured()) {
    res.status(400).json({
      error: "\u041F\u0430\u0440\u043E\u043B\u044C \u0432\u043B\u0430\u0434\u0435\u043B\u044C\u0446\u0430 \u0437\u0430\u0434\u0430\u043D \u0447\u0435\u0440\u0435\u0437 \u043F\u0435\u0440\u0435\u043C\u0435\u043D\u043D\u0443\u044E \u043E\u043A\u0440\u0443\u0436\u0435\u043D\u0438\u044F ADMIN_PASSWORD \u2014 \u0438\u0437\u043C\u0435\u043D\u0438\u0442\u0435 \u0435\u0433\u043E \u0432 \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0430\u0445 \u0441\u0435\u0440\u0432\u0435\u0440\u0430."
    });
    return;
  }
  if (!admin.mustChangePassword) {
    if (!parsed.data.currentPassword || !admin.passwordHash || !admin.passwordSalt) {
      res.status(400).json({ error: "\u0412\u0432\u0435\u0434\u0438\u0442\u0435 \u0442\u0435\u043A\u0443\u0449\u0438\u0439 \u043F\u0430\u0440\u043E\u043B\u044C." });
      return;
    }
    if (!verifyPassword(parsed.data.currentPassword, admin.passwordHash, admin.passwordSalt)) {
      res.status(401).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0439 \u0442\u0435\u043A\u0443\u0449\u0438\u0439 \u043F\u0430\u0440\u043E\u043B\u044C." });
      return;
    }
  }
  const { hash, salt } = hashPassword(parsed.data.newPassword);
  admin.passwordHash = hash;
  admin.passwordSalt = salt;
  admin.mustChangePassword = false;
  admin.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  if (admin.role === "owner") {
    db.admin = { username: admin.username, passwordHash: hash, passwordSalt: salt, updatedAt: admin.updatedAt };
  }
  saveDb();
  revokeAllSessionsForAdmin(admin.id, getSessionTokenFromRequest(req));
  const actor = auditActor(req);
  addAudit({
    ...actor,
    action: "auth.password_changed",
    target: admin.username,
    objectType: "admin",
    objectId: admin.id,
    detail: "Administrator updated password and cleared forced-change flag",
    outcome: "success"
  });
  res.json({ ok: true, mustChangePassword: false });
});
app.get("/api/dashboard", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const now = /* @__PURE__ */ new Date();
  const xrayInfo = detectXrayBinary();
  const primarySrv = getPrimaryServer();
  const generatedConfig = primarySrv ? JSON.stringify(
    buildXrayConfig(
      db.users.filter((u) => u.allowedServerIds.includes(primarySrv.id)),
      serverToPanelSettings(primarySrv, db.settings),
      now,
      serverToSsOptions(primarySrv),
      serverToVmessOptions(primarySrv),
      serverToTrojanOptions(primarySrv)
    ),
    null,
    2
  ) : "";
  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u));
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  const activeCounts = getActiveCountByServer();
  const statuses = visibleUsers.map((u) => getUserStatus(u, now));
  const totalUpload = visibleUsers.reduce((acc, u) => acc + u.uploadBytes, 0);
  const totalDownload = visibleUsers.reduce((acc, u) => acc + u.downloadBytes, 0);
  const hostMetrics = getLocalHostMetrics(getPaths().dataDir);
  const recentActiveThreshold = now.getTime() - 20 * 60 * 1e3;
  const onlineNow = visibleUsers.filter(
    (u) => isUserEligibleForConfig(u, now) && u.lastSeenAt && Date.parse(u.lastSeenAt) >= recentActiveThreshold
  ).length;
  const recentUsers = [...visibleUsers].sort((a, b) => (b.lastSeenAt || "").localeCompare(a.lastSeenAt || "")).slice(0, 6).map((u) => ({
    id: u.id,
    name: u.name,
    status: getUserStatus(u, now),
    uploadBytes: u.uploadBytes,
    downloadBytes: u.downloadBytes,
    trafficLimitGb: u.trafficLimitGb,
    lastSeenAt: u.lastSeenAt,
    expiresAt: u.expiresAt
  }));
  res.json({
    system: {
      cpuPercent: hostMetrics.cpuPercent,
      loadAvg1m: hostMetrics.loadAvg1m,
      loadAvg5m: hostMetrics.loadAvg5m,
      ramUsedBytes: hostMetrics.ramUsedBytes,
      ramTotalBytes: hostMetrics.ramTotalBytes,
      ramPercent: hostMetrics.ramPercent,
      diskPercent: hostMetrics.diskPercent,
      uptimeSeconds: hostMetrics.uptimeSeconds,
      hostname: os5.hostname(),
      platform: `${os5.type()} ${os5.release()}`,
      networkRxBytesPerSec: 0,
      networkTxBytesPerSec: 0,
      metricsSource: "local_host"
    },
    users: {
      total: visibleUsers.length,
      active: statuses.filter((s) => s === "active").length,
      disabled: statuses.filter((s) => s === "disabled").length,
      expired: statuses.filter((s) => s === "expired").length,
      overLimit: statuses.filter((s) => s === "over_limit").length,
      onlineNow
    },
    traffic: {
      totalUploadBytes: totalUpload,
      totalDownloadBytes: totalDownload,
      totalBytes: totalUpload + totalDownload,
      series: db.trafficSeries
    },
    servers: {
      total: visibleServers.length,
      healthy: visibleServers.filter((s) => s.healthStatus === "healthy").length,
      degraded: visibleServers.filter((s) => s.healthStatus === "degraded").length,
      unreachable: visibleServers.filter((s) => s.healthStatus === "unreachable").length,
      list: visibleServers.map((s) => ({
        id: s.id,
        name: s.name,
        country: s.country,
        address: s.address,
        port: s.port,
        healthStatus: s.healthStatus,
        xrayRunning: s.xrayRunning,
        configValid: s.configValid,
        cpuPercent: typeof s.cpuPercent === "number" ? s.cpuPercent : null,
        ramPercent: typeof s.ramPercent === "number" ? s.ramPercent : null,
        diskPercent: typeof s.diskPercent === "number" ? s.diskPercent : null,
        metricsSource: s.metricsSource || (s.isPrimary ? "local_host" : "unavailable"),
        latencyMs: typeof s.latencyMs === "number" ? s.latencyMs : null,
        lastProbeError: s.lastProbeError ?? null,
        activeUserCount: activeCounts.get(s.id) || 0,
        maxUsers: s.maxUsers,
        monthlyUsedBytes: s.monthlyUsedBytes,
        maxMonthlyTrafficGb: s.maxMonthlyTrafficGb,
        tlsCertExpiresAt: s.tlsCertExpiresAt,
        realityKeyExpiresAt: s.realityKeyExpiresAt,
        lastCheckedAt: s.lastCheckedAt
      }))
    },
    backups: (() => {
      const bkCfg = getBackupConfig();
      return {
        count: db.fullBackups.length,
        retention: bkCfg.retentionCount,
        lastBackupAt: db.fullBackups[0]?.createdAt || null,
        encryptionConfigured: bkCfg.encryptionConfigured
      };
    })(),
    protocols: {
      vlessReality: visibleUsers.filter((u) => u.protocol === "vless-reality").length,
      vmess: visibleUsers.filter((u) => u.protocol === "vmess").length,
      trojan: visibleUsers.filter((u) => u.protocol === "trojan").length,
      shadowsocks: visibleUsers.filter((u) => u.protocol === "shadowsocks").length,
      hysteria2: visibleUsers.filter((u) => u.protocol === "hysteria2").length,
      tuic: visibleUsers.filter((u) => u.protocol === "tuic").length,
      wireguard: visibleUsers.filter((u) => u.protocol === "wireguard").length,
      socks: visibleUsers.filter((u) => u.protocol === "socks").length,
      http: visibleUsers.filter((u) => u.protocol === "http").length
    },
    xray: {
      binaryAvailable: xrayInfo.available,
      mode: xrayInfo.available ? "live" : "preview",
      version: xrayInfo.version,
      lastAppliedAt: primarySrv ? db.lastAppliedByServer[primarySrv.id] || db.lastAppliedAt : null,
      pendingChanges: primarySrv ? (db.appliedConfigByServer[primarySrv.id] || db.appliedConfigJson) !== generatedConfig : false,
      statsLastSyncedAt: db.statsLastSyncedAt,
      backupCount: db.backups.length,
      includedInConfig: primarySrv ? db.users.filter(
        (u) => u.allowedServerIds.includes(primarySrv.id) && isUserEligibleForConfig(u, now)
      ).length : 0
    },
    recentUsers,
    recentAudits: db.audits.filter((a) => actor.role === "owner" || a.actorAdminId === actor.id).slice(0, 6)
  });
});
app.get("/api/admins", requireOwner, (_req, res) => {
  const db = loadDb();
  res.json({ admins: db.admins.map(toSafeAdmin) });
});
app.post("/api/admins", requireOwner, (req, res) => {
  const parsed = createAdminSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043B\u043E\u0433\u0438\u043D (\u043B\u0430\u0442\u0438\u043D\u0438\u0446\u0430, \u0446\u0438\u0444\u0440\u044B, . _ -, \u043E\u0442 2 \u0434\u043E 32 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432) \u0438 \u043F\u0430\u0440\u043E\u043B\u044C (\u043C\u0438\u043D\u0438\u043C\u0443\u043C 8 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432)."
    });
    return;
  }
  const db = loadDb();
  if (getAdminByUsername(parsed.data.username)) {
    res.status(409).json({ error: `\u0410\u0434\u043C\u0438\u043D \xAB${parsed.data.username}\xBB \u0443\u0436\u0435 \u0441\u0443\u0449\u0435\u0441\u0442\u0432\u0443\u0435\u0442.` });
    return;
  }
  let oneTimePassword = null;
  let plainPassword = parsed.data.password;
  if (!plainPassword || parsed.data.generatePassword) {
    plainPassword = generateStrongPassword(18);
    oneTimePassword = plainPassword;
  }
  const { hash, salt } = hashPassword(plainPassword);
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const allowedServerIds = parsed.data.allowedServerIds === void 0 ? db.servers.map((s) => s.id) : Array.from(new Set(parsed.data.allowedServerIds.filter((id) => db.servers.some((s) => s.id === id))));
  const role = parsed.data.role || "admin";
  const basePerms = role === "owner" ? {
    canDeleteUsers: true,
    canResetTraffic: true,
    canManageSubscriptions: true,
    canSyncServers: true,
    canViewLogs: true,
    canViewAudit: true,
    canManageSquads: true,
    canImportNodes: true
  } : {
    canDeleteUsers: false,
    canResetTraffic: true,
    canManageSubscriptions: true,
    canSyncServers: false,
    canViewLogs: false,
    canViewAudit: true,
    canManageSquads: false,
    canImportNodes: false
  };
  const permissions = {
    ...basePerms,
    ...parsed.data.permissions || {}
  };
  const newAdmin = {
    id: `adm-${crypto8.randomUUID().slice(0, 8)}`,
    username: parsed.data.username,
    passwordHash: hash,
    passwordSalt: salt,
    role,
    enabled: parsed.data.enabled ?? true,
    mustChangePassword: parsed.data.mustChangePassword ?? Boolean(oneTimePassword),
    canManageAllUsers: parsed.data.canManageAllUsers ?? false,
    permissions,
    maxUsers: parsed.data.maxUsers ?? null,
    maxTotalTrafficGb: parsed.data.maxTotalTrafficGb ?? null,
    allowedServerIds,
    allowedProtocols: parsed.data.allowedProtocols || ["vless-reality"],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastLoginAt: null
  };
  db.admins.push(newAdmin);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "admin.created",
    target: newAdmin.username,
    objectType: "admin",
    objectId: newAdmin.id,
    detail: `Role: ${newAdmin.role} \xB7 maxUsers: ${newAdmin.maxUsers ?? "unlimited"} \xB7 maxTrafficGB: ${newAdmin.maxTotalTrafficGb ?? "unlimited"} \xB7 protocols: ${newAdmin.allowedProtocols.join(",")}`,
    outcome: "success"
  });
  res.status(201).json({
    admin: toSafeAdmin(newAdmin),
    oneTimePassword
  });
});
app.patch("/api/admins/:id", requireOwner, (req, res) => {
  const parsed = updateAdminSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid admin update" });
    return;
  }
  const db = loadDb();
  const target = db.admins.find((a) => a.id === req.params.id);
  if (!target) {
    res.status(404).json({ error: "Admin not found" });
    return;
  }
  let oneTimePassword = null;
  const changes = [];
  if (parsed.data.enabled !== void 0) {
    if (target.role === "owner" && !parsed.data.enabled) {
      res.status(400).json({ error: "Cannot disable the owner account." });
      return;
    }
    target.enabled = parsed.data.enabled;
    if (!target.enabled) revokeAllSessionsForAdmin(target.id);
    changes.push(target.enabled ? "enabled" : "disabled");
  }
  if (parsed.data.mustChangePassword !== void 0) {
    target.mustChangePassword = parsed.data.mustChangePassword;
    changes.push(`mustChangePassword=${target.mustChangePassword}`);
  }
  if (parsed.data.canManageAllUsers !== void 0) {
    target.canManageAllUsers = parsed.data.canManageAllUsers;
    changes.push(`canManageAll=${target.canManageAllUsers}`);
  }
  if (parsed.data.permissions !== void 0) {
    target.permissions = {
      canDeleteUsers: false,
      canResetTraffic: true,
      canManageSubscriptions: true,
      canSyncServers: false,
      canViewLogs: false,
      canViewAudit: true,
      canManageSquads: false,
      canImportNodes: false,
      ...target.permissions || {},
      ...parsed.data.permissions
    };
    changes.push("permissions updated");
  }
  if (parsed.data.maxUsers !== void 0) {
    target.maxUsers = parsed.data.maxUsers;
    changes.push(`maxUsers=${target.maxUsers ?? "unlimited"}`);
  }
  if (parsed.data.maxTotalTrafficGb !== void 0) {
    target.maxTotalTrafficGb = parsed.data.maxTotalTrafficGb;
    changes.push(`maxTrafficGB=${target.maxTotalTrafficGb ?? "unlimited"}`);
  }
  if (parsed.data.allowedServerIds !== void 0) {
    target.allowedServerIds = parsed.data.allowedServerIds.filter(
      (id) => db.servers.some((s) => s.id === id)
    );
    changes.push(`servers=${target.allowedServerIds.length}`);
  }
  if (parsed.data.allowedProtocols !== void 0) {
    target.allowedProtocols = parsed.data.allowedProtocols;
    changes.push(`protocols=${target.allowedProtocols.join(",")}`);
  }
  if (parsed.data.generatePassword || parsed.data.password) {
    if (target.role === "owner" && isEnvPasswordConfigured()) {
      res.status(400).json({
        error: "\u041F\u0430\u0440\u043E\u043B\u044C \u0432\u043B\u0430\u0434\u0435\u043B\u044C\u0446\u0430 \u0443\u043F\u0440\u0430\u0432\u043B\u044F\u0435\u0442\u0441\u044F \u043F\u0435\u0440\u0435\u043C\u0435\u043D\u043D\u043E\u0439 \u043E\u043A\u0440\u0443\u0436\u0435\u043D\u0438\u044F ADMIN_PASSWORD."
      });
      return;
    }
  }
  if (parsed.data.generatePassword) {
    const generated = generateStrongPassword(18);
    const { hash, salt } = hashPassword(generated);
    target.passwordHash = hash;
    target.passwordSalt = salt;
    target.mustChangePassword = true;
    if (target.role === "owner") {
      db.admin = { username: target.username, passwordHash: hash, passwordSalt: salt, updatedAt: (/* @__PURE__ */ new Date()).toISOString() };
    }
    oneTimePassword = generated;
    revokeAllSessionsForAdmin(target.id);
    changes.push("password regenerated");
  } else if (parsed.data.password) {
    const { hash, salt } = hashPassword(parsed.data.password);
    target.passwordHash = hash;
    target.passwordSalt = salt;
    if (target.role === "owner") {
      db.admin = { username: target.username, passwordHash: hash, passwordSalt: salt, updatedAt: (/* @__PURE__ */ new Date()).toISOString() };
    }
    revokeAllSessionsForAdmin(target.id);
    changes.push("password reset");
  }
  target.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "admin.updated",
    target: target.username,
    objectType: "admin",
    objectId: target.id,
    detail: changes.join(" \xB7 ") || "No changes",
    outcome: "success"
  });
  res.json({ admin: toSafeAdmin(target), oneTimePassword });
});
app.post("/api/admins/:id/revoke-sessions", requireOwner, (req, res) => {
  const db = loadDb();
  const target = db.admins.find((a) => a.id === req.params.id);
  if (!target) {
    res.status(404).json({ error: "Admin not found" });
    return;
  }
  const keepCurrent = target.id === req.adminRecord?.id ? getSessionTokenFromRequest(req) : null;
  revokeAllSessionsForAdmin(target.id, keepCurrent);
  addAudit({
    ...auditActor(req),
    action: "admin.sessions_revoked",
    target: target.username,
    objectType: "admin",
    objectId: target.id,
    detail: "Owner revoked active sessions for administrator",
    outcome: "warning"
  });
  res.json({ ok: true });
});
app.delete("/api/admins/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const idx = db.admins.findIndex((a) => a.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "Admin not found" });
    return;
  }
  const target = db.admins[idx];
  if (target.role === "owner") {
    res.status(400).json({ error: "Cannot delete the owner account." });
    return;
  }
  if (target.id === req.adminRecord?.id) {
    res.status(400).json({ error: "Cannot delete your own active account." });
    return;
  }
  const owner = getOwnerAdmin();
  let reassigned = 0;
  for (const u of db.users) {
    if (u.ownerAdminId === target.id) {
      u.ownerAdminId = owner.id;
      reassigned++;
    }
  }
  revokeAllSessionsForAdmin(target.id);
  db.admins.splice(idx, 1);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "admin.deleted",
    target: target.username,
    objectType: "admin",
    objectId: target.id,
    detail: `Deleted admin (${reassigned} user(s) reassigned to ${owner.username})`,
    outcome: "warning"
  });
  res.json({ ok: true, reassignedUsers: reassigned });
});
app.get("/api/servers", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const baseUrl = resolvePublicBaseUrl(req);
  const visible = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  res.json({ servers: visible.map((s) => toSafeServer(s, baseUrl)) });
});
app.post("/api/servers", requireOwner, async (req, res) => {
  const parsed = createServerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid server data" });
    return;
  }
  const db = loadDb();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const kp = generateRealityKeypair();
  const sid = parsed.data.shortIds?.[0] ? parsed.data.shortIds : [generateShortId(8)];
  const ssCipher = parsed.data.ssCipher || "2022-blake3-aes-256-gcm";
  const newServer = {
    id: `srv-${crypto8.randomUUID().slice(0, 8)}`,
    name: parsed.data.name,
    address: parsed.data.address,
    country: parsed.data.country.toUpperCase(),
    port: parsed.data.port,
    endpointUrl: parsed.data.endpointUrl || "",
    credentialsEncrypted: parsed.data.credentials ? encryptSecret(parsed.data.credentials) : "",
    sni: parsed.data.sni,
    serverNames: parsed.data.serverNames?.length ? parsed.data.serverNames : [parsed.data.sni],
    dest: parsed.data.dest || `${parsed.data.sni}:443`,
    fingerprint: parsed.data.fingerprint || "chrome",
    flow: parsed.data.flow ?? "xtls-rprx-vision",
    networkType: parsed.data.networkType || "tcp",
    publicKey: kp.publicKey,
    privateKeyEncrypted: encryptSecret(kp.privateKey),
    shortIds: sid,
    statsApiPort: 10085,
    maxUsers: parsed.data.maxUsers ?? null,
    maxMonthlyTrafficGb: parsed.data.maxMonthlyTrafficGb ?? null,
    monthlyUsedBytes: 0,
    enabled: parsed.data.enabled ?? true,
    isPrimary: db.servers.length === 0,
    healthStatus: "unknown",
    xrayRunning: false,
    configValid: true,
    cpuPercent: null,
    ramPercent: null,
    metricsSource: "unavailable",
    latencyMs: null,
    lastProbeError: null,
    lastCheckedAt: null,
    lastSyncedAt: null,
    ssEnabled: parsed.data.ssEnabled ?? true,
    ssPort: parsed.data.ssPort ?? 8388,
    ssCipher,
    ssServerKeyEncrypted: encryptSecret(generateShadowsocks2022Key(ssCipher)),
    hy2Enabled: parsed.data.hy2Enabled ?? true,
    hy2Port: parsed.data.hy2Port ?? 8443,
    hy2Sni: parsed.data.hy2Sni || parsed.data.sni,
    hy2Insecure: parsed.data.hy2Insecure ?? false,
    hy2ObfsPasswordEncrypted: encryptSecret(
      parsed.data.hy2ObfsPassword?.trim() || generateHysteriaPassword(18)
    ),
    vmessEnabled: parsed.data.vmessEnabled ?? false,
    vmessPort: parsed.data.vmessPort ?? 10086,
    vmessNetwork: parsed.data.vmessNetwork ?? "ws",
    vmessSecurity: parsed.data.vmessSecurity ?? "auto",
    vmessPath: parsed.data.vmessPath?.trim() || "/vmess",
    vmessHost: parsed.data.vmessHost?.trim() ?? parsed.data.sni,
    vmessTls: parsed.data.vmessTls ?? false,
    trojanEnabled: parsed.data.trojanEnabled ?? false,
    trojanPort: parsed.data.trojanPort ?? 8444,
    trojanSni: parsed.data.trojanSni?.trim() || parsed.data.sni,
    trojanAllowInsecure: parsed.data.trojanAllowInsecure ?? false,
    shareEnabled: true,
    shareToken: crypto8.randomBytes(18).toString("base64url"),
    shareUuid: crypto8.randomUUID(),
    shareSsPassword: generateShadowsocks2022Key(ssCipher),
    shareHy2Password: generateHysteriaPassword(18),
    shareTrojanPassword: generateTrojanPassword(20),
    diskPercent: parsed.data.diskPercent ?? null,
    tlsCertExpiresAt: parsed.data.tlsCertExpiresAt !== void 0 ? parsed.data.tlsCertExpiresAt : new Date(Date.now() + 90 * 86400 * 1e3).toISOString(),
    realityKeyRotatedAt: nowIso,
    realityKeyExpiresAt: parsed.data.realityKeyExpiresAt !== void 0 ? parsed.data.realityKeyExpiresAt : new Date(Date.now() + 90 * 86400 * 1e3).toISOString(),
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.servers.push(newServer);
  const actor = auditActor(req);
  syncConfigForServer(newServer, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  await runServerHealthCheck(newServer);
  saveDb();
  addAudit({
    ...actor,
    action: "server.created",
    target: newServer.name,
    objectType: "server",
    objectId: newServer.id,
    detail: `${newServer.country} \xB7 ${newServer.address}:${newServer.port} \xB7 subscription share ready`,
    outcome: "success"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  const share = await buildServerSharePayload(newServer, baseUrl);
  res.status(201).json({ server: toSafeServer(newServer, baseUrl), share });
});
app.post("/api/servers/import", async (req, res) => {
  const actorAccount = req.adminAccount;
  if (!hasAdminPermission(actorAccount, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0438\u043C\u043F\u043E\u0440\u0442\u0430 \u0443\u0437\u043B\u043E\u0432 \u043F\u043E \u0441\u0441\u044B\u043B\u043A\u0430\u043C." });
    return;
  }
  const rawText = typeof req.body?.rawText === "string" ? req.body.rawText : "";
  const enabled = typeof req.body?.enabled === "boolean" ? req.body.enabled : true;
  if (!rawText.trim()) {
    res.status(400).json({ error: "\u0412\u0441\u0442\u0430\u0432\u044C\u0442\u0435 \u0445\u043E\u0442\u044F \u0431\u044B \u043E\u0434\u043D\u0443 \u0441\u0441\u044B\u043B\u043A\u0443 \u0441\u0435\u0440\u0432\u0435\u0440\u0430 (ss://, vless://, vmess://, trojan://, hy2://, tuic://, wireguard://, socks5://, http://)." });
    return;
  }
  if (rawText.length > 2e5) {
    res.status(400).json({ error: "\u0421\u043B\u0438\u0448\u043A\u043E\u043C \u0431\u043E\u043B\u044C\u0448\u043E\u0439 \u0441\u043F\u0438\u0441\u043E\u043A \u0441\u0441\u044B\u043B\u043E\u043A (\u043C\u0430\u043A\u0441\u0438\u043C\u0443\u043C 200 \u041A\u0411 \u0437\u0430 \u043E\u0434\u0438\u043D \u0438\u043C\u043F\u043E\u0440\u0442)." });
    return;
  }
  const { parsed, errors } = parseManyNodeUris(rawText);
  if (parsed.length === 0) {
    res.status(400).json({
      error: errors[0]?.error || "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0441\u043F\u043E\u0437\u043D\u0430\u0442\u044C \u043D\u0438 \u043E\u0434\u043D\u043E\u0439 \u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u043E\u0439 \u0441\u0441\u044B\u043B\u043A\u0438.",
      errors
    });
    return;
  }
  const db = loadDb();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const createdRecords = [];
  const baseUrl = resolvePublicBaseUrl(req);
  for (const node of parsed) {
    const newServer = createExternalStoredServer(node, { enabled, nowIso });
    db.servers.push(newServer);
    createdRecords.push(newServer);
    if (actorAccount.role !== "owner") {
      const admRecord = db.admins.find((a) => a.id === actorAccount.id);
      if (admRecord && !admRecord.allowedServerIds.includes(newServer.id)) {
        admRecord.allowedServerIds.push(newServer.id);
      }
    }
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "server.imported",
    target: `${createdRecords.length} node(s)`,
    objectType: "server",
    objectId: createdRecords.map((s) => s.id).join(",").slice(0, 64),
    detail: `Imported ${createdRecords.length} external node(s) (${Array.from(new Set(createdRecords.map((s) => s.externalProtocol))).join(", ")}); errors: ${errors.length}`,
    outcome: createdRecords.length > 0 ? "success" : "warning"
  });
  res.status(201).json({
    created: createdRecords.map((s) => toSafeServer(s, baseUrl)),
    errors
  });
});
app.patch("/api/servers/:id", requireOwner, (req, res) => {
  const parsed = updateServerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid server update" });
    return;
  }
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  const d = parsed.data;
  if (d.name !== void 0) srv.name = d.name;
  if (d.address !== void 0) srv.address = d.address;
  if (d.country !== void 0) srv.country = d.country.toUpperCase();
  if (d.port !== void 0) srv.port = d.port;
  if (d.endpointUrl !== void 0) srv.endpointUrl = d.endpointUrl;
  if (d.credentials !== void 0 && d.credentials.trim() !== "") {
    srv.credentialsEncrypted = encryptSecret(d.credentials.trim());
  }
  if (d.sni !== void 0) srv.sni = d.sni;
  if (d.serverNames !== void 0) srv.serverNames = d.serverNames;
  if (d.dest !== void 0) srv.dest = d.dest;
  if (d.fingerprint !== void 0) srv.fingerprint = d.fingerprint;
  if (d.flow !== void 0) srv.flow = d.flow;
  if (d.networkType !== void 0) srv.networkType = d.networkType;
  if (d.shortIds !== void 0) srv.shortIds = d.shortIds;
  if (d.maxUsers !== void 0) srv.maxUsers = d.maxUsers;
  if (d.maxMonthlyTrafficGb !== void 0) srv.maxMonthlyTrafficGb = d.maxMonthlyTrafficGb;
  if (d.enabled !== void 0) srv.enabled = d.enabled;
  if (d.ssEnabled !== void 0) srv.ssEnabled = d.ssEnabled;
  if (d.ssPort !== void 0) srv.ssPort = d.ssPort;
  if (d.ssCipher !== void 0 && d.ssCipher !== srv.ssCipher) {
    srv.ssCipher = d.ssCipher;
    srv.ssServerKeyEncrypted = encryptSecret(generateShadowsocks2022Key(d.ssCipher));
  }
  if (d.hy2Enabled !== void 0) srv.hy2Enabled = d.hy2Enabled;
  if (d.hy2Port !== void 0) srv.hy2Port = d.hy2Port;
  if (d.hy2Sni !== void 0) srv.hy2Sni = d.hy2Sni;
  if (d.hy2Insecure !== void 0) srv.hy2Insecure = d.hy2Insecure;
  if (d.hy2ObfsPassword !== void 0 && d.hy2ObfsPassword.trim() !== "") {
    srv.hy2ObfsPasswordEncrypted = encryptSecret(d.hy2ObfsPassword.trim());
  }
  if (d.vmessEnabled !== void 0) srv.vmessEnabled = d.vmessEnabled;
  if (d.vmessPort !== void 0) srv.vmessPort = d.vmessPort;
  if (d.vmessNetwork !== void 0) srv.vmessNetwork = d.vmessNetwork;
  if (d.vmessSecurity !== void 0) srv.vmessSecurity = d.vmessSecurity;
  if (d.vmessPath !== void 0) srv.vmessPath = d.vmessPath;
  if (d.vmessHost !== void 0) srv.vmessHost = d.vmessHost;
  if (d.vmessTls !== void 0) srv.vmessTls = d.vmessTls;
  if (d.trojanEnabled !== void 0) srv.trojanEnabled = d.trojanEnabled;
  if (d.trojanPort !== void 0) srv.trojanPort = d.trojanPort;
  if (d.trojanSni !== void 0) srv.trojanSni = d.trojanSni;
  if (d.trojanAllowInsecure !== void 0) srv.trojanAllowInsecure = d.trojanAllowInsecure;
  if (d.diskPercent !== void 0) srv.diskPercent = d.diskPercent;
  if (d.tlsCertExpiresAt !== void 0) srv.tlsCertExpiresAt = d.tlsCertExpiresAt;
  if (d.realityKeyExpiresAt !== void 0) srv.realityKeyExpiresAt = d.realityKeyExpiresAt;
  if (srv.isPrimary) {
    db.settings.serverAddress = srv.address;
    db.settings.port = srv.port;
    db.settings.sni = srv.sni;
    db.settings.serverNames = srv.serverNames;
    db.settings.dest = srv.dest;
    db.settings.fingerprint = srv.fingerprint;
    db.settings.flow = srv.flow;
    db.settings.networkType = srv.networkType;
    db.settings.shortIds = srv.shortIds;
  }
  srv.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "server.updated",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: `Updated fields: ${Object.keys(d).filter((k) => k !== "credentials").join(", ")}${d.credentials ? " + credentials rotated" : ""}`,
    outcome: "success"
  });
  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});
app.delete("/api/servers/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const idx = db.servers.findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  const srv = db.servers[idx];
  db.servers.splice(idx, 1);
  if (srv.isPrimary && db.servers.length > 0) {
    db.servers[0].isPrimary = true;
  }
  for (const u of db.users) {
    u.allowedServerIds = u.allowedServerIds.filter((id) => id !== srv.id);
  }
  for (const a of db.admins) {
    a.allowedServerIds = a.allowedServerIds.filter((id) => id !== srv.id);
  }
  delete db.appliedConfigByServer[srv.id];
  delete db.lastAppliedByServer[srv.id];
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "server.deleted",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: "Removed server and detached it from users/admins",
    outcome: "warning"
  });
  res.json({ ok: true });
});
function createExternalStoredServer(node, opts) {
  return {
    id: `srv-${crypto8.randomUUID().slice(0, 8)}`,
    name: node.name.slice(0, 64),
    address: node.host,
    country: node.countryCode || "UN",
    port: node.port,
    endpointUrl: "",
    credentialsEncrypted: "",
    sni: node.sni || node.host,
    serverNames: [node.sni || node.host],
    dest: `${node.sni || node.host}:${node.port}`,
    fingerprint: "chrome",
    flow: "",
    networkType: "tcp",
    publicKey: "",
    privateKeyEncrypted: "",
    shortIds: [""],
    statsApiPort: 10085,
    maxUsers: null,
    maxMonthlyTrafficGb: null,
    monthlyUsedBytes: 0,
    enabled: opts.enabled,
    isPrimary: false,
    healthStatus: "unknown",
    xrayRunning: false,
    configValid: true,
    cpuPercent: null,
    ramPercent: null,
    metricsSource: "unavailable",
    latencyMs: null,
    lastProbeError: null,
    lastCheckedAt: null,
    lastSyncedAt: opts.nowIso,
    nodeMode: "external",
    externalProtocol: node.protocol,
    externalCipher: node.cipher || null,
    externalUriEncrypted: encryptSecret(node.raw),
    sourceSubId: opts.sourceSubId ?? null,
    externalFingerprint: opts.fingerprint ?? computeNodeFingerprint(node),
    ssEnabled: node.protocol === "shadowsocks",
    ssPort: node.protocol === "shadowsocks" ? node.port : 8388,
    ssCipher: node.protocol === "shadowsocks" && (node.cipher === "2022-blake3-aes-256-gcm" || node.cipher === "2022-blake3-aes-128-gcm" || node.cipher === "2022-blake3-chacha20-poly1305" || node.cipher === "aes-256-gcm" || node.cipher === "aes-128-gcm" || node.cipher === "chacha20-poly1305") ? node.cipher : "aes-256-gcm",
    ssServerKeyEncrypted: "",
    hy2Enabled: node.protocol === "hysteria2",
    hy2Port: node.protocol === "hysteria2" ? node.port : 8443,
    hy2Sni: node.sni || node.host,
    hy2Insecure: Boolean(node.allowInsecure),
    hy2ObfsPasswordEncrypted: "",
    vmessEnabled: node.protocol === "vmess",
    vmessPort: node.protocol === "vmess" ? node.port : 10086,
    vmessNetwork: node.network === "tcp" ? "tcp" : "ws",
    vmessSecurity: "auto",
    vmessPath: node.path || "/vmess",
    vmessHost: node.hostHeader || node.sni || "",
    vmessTls: Boolean(node.tls),
    trojanEnabled: node.protocol === "trojan",
    trojanPort: node.protocol === "trojan" ? node.port : 8444,
    trojanSni: node.sni || node.host,
    trojanAllowInsecure: Boolean(node.allowInsecure),
    shareEnabled: true,
    shareToken: crypto8.randomBytes(18).toString("base64url"),
    shareUuid: crypto8.randomUUID(),
    shareSsPassword: "",
    shareHy2Password: "",
    shareTrojanPassword: "",
    diskPercent: null,
    tlsCertExpiresAt: null,
    realityKeyRotatedAt: null,
    realityKeyExpiresAt: null,
    createdAt: opts.nowIso,
    updatedAt: opts.nowIso
  };
}
function previewSubUrl(rawUrl) {
  try {
    const u = new URL(rawUrl.trim());
    const p = u.pathname.length > 18 ? `${u.pathname.slice(0, 14)}\u2026` : u.pathname;
    return `${u.protocol}//${u.host}${p}`;
  } catch {
    return rawUrl.slice(0, 32);
  }
}
async function syncSingleSubSource(source, rawUrl, actorAdmin) {
  const db = loadDb();
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const result = await fetchAndParseSubscriptionUrl(rawUrl);
  if (result.error) {
    source.lastError = result.error;
    source.lastSyncedAt = nowIso;
    source.updatedAt = nowIso;
    saveDb();
    return {
      createdCount: 0,
      updatedCount: 0,
      removedCount: 0,
      duplicatesRemoved: result.duplicatesRemoved,
      error: result.error
    };
  }
  const sourceServers = db.servers.filter((s) => s.sourceSubId === source.id);
  const existingByFp = /* @__PURE__ */ new Map();
  for (const s of sourceServers) {
    const fp = s.externalFingerprint || "";
    if (fp) existingByFp.set(fp, s);
  }
  const otherFingerprints = /* @__PURE__ */ new Set();
  for (const s of db.servers) {
    if (s.nodeMode === "external" && s.sourceSubId !== source.id && s.externalFingerprint) {
      otherFingerprints.add(s.externalFingerprint);
    }
  }
  const seenInFeed = /* @__PURE__ */ new Set();
  let createdCount = 0;
  let updatedCount = 0;
  let duplicatesSkipped = result.duplicatesRemoved;
  for (const node of result.nodes) {
    const fp = computeNodeFingerprint(node);
    if (otherFingerprints.has(fp)) {
      duplicatesSkipped++;
      continue;
    }
    seenInFeed.add(fp);
    const existing = existingByFp.get(fp);
    if (existing) {
      existing.name = node.name.slice(0, 64);
      existing.address = node.host;
      existing.port = node.port;
      existing.country = node.countryCode || existing.country;
      existing.sni = node.sni || node.host;
      existing.externalProtocol = node.protocol;
      existing.externalCipher = node.cipher || null;
      existing.externalUriEncrypted = encryptSecret(node.raw);
      existing.enabled = source.enabled;
      existing.lastSyncedAt = nowIso;
      existing.updatedAt = nowIso;
      updatedCount++;
    } else {
      const srv = createExternalStoredServer(node, {
        enabled: source.enabled,
        nowIso,
        sourceSubId: source.id,
        fingerprint: fp
      });
      db.servers.push(srv);
      if (actorAdmin.role !== "owner") {
        const admRecord = db.admins.find((a) => a.id === actorAdmin.id);
        if (admRecord && !admRecord.allowedServerIds.includes(srv.id)) {
          admRecord.allowedServerIds.push(srv.id);
        }
      }
      createdCount++;
    }
  }
  const staleIds = new Set(
    sourceServers.filter((s) => !s.externalFingerprint || !seenInFeed.has(s.externalFingerprint)).map((s) => s.id)
  );
  if (staleIds.size > 0) {
    db.servers = db.servers.filter((s) => !staleIds.has(s.id));
    for (const u of db.users) {
      u.allowedServerIds = u.allowedServerIds.filter((id) => !staleIds.has(id));
    }
    for (const a of db.admins) {
      a.allowedServerIds = a.allowedServerIds.filter((id) => !staleIds.has(id));
    }
  }
  source.nodeCount = db.servers.filter((s) => s.sourceSubId === source.id).length;
  source.lastDuplicatesRemoved = duplicatesSkipped;
  source.lastError = null;
  source.lastSyncedAt = nowIso;
  source.updatedAt = nowIso;
  saveDb();
  return {
    createdCount,
    updatedCount,
    removedCount: staleIds.size,
    duplicatesRemoved: duplicatesSkipped,
    error: null
  };
}
var subSourceCreateSchema = z.object({
  name: z.string().trim().min(1).max(64),
  url: z.string().trim().url().max(2048),
  enabled: z.boolean().optional()
});
var subSourceUpdateSchema = z.object({
  name: z.string().trim().min(1).max(64).optional(),
  enabled: z.boolean().optional()
});
app.get("/api/sub-sources", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043F\u0440\u043E\u0441\u043C\u043E\u0442\u0440\u0430 \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432 \u043F\u043E\u0434\u043F\u0438\u0441\u043E\u043A." });
    return;
  }
  const db = loadDb();
  const sources = (db.subSources || []).map(toSafeSubSource);
  res.json({ sources });
});
app.post("/api/sub-sources", async (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0434\u043E\u0431\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432 \u043F\u043E\u0434\u043F\u0438\u0441\u043E\u043A." });
    return;
  }
  const parsed = subSourceCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "\u0423\u043A\u0430\u0436\u0438\u0442\u0435 \u043D\u0430\u0437\u0432\u0430\u043D\u0438\u0435 \u0438 \u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 URL \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.subSources)) db.subSources = [];
  if (db.subSources.length >= 25) {
    res.status(400).json({ error: "\u0414\u043E\u0441\u0442\u0438\u0433\u043D\u0443\u0442 \u043B\u0438\u043C\u0438\u0442 \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432 \u043F\u043E\u0434\u043F\u0438\u0441\u043E\u043A (\u043C\u0430\u043A\u0441. 25)." });
    return;
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const src = {
    id: `subsrc-${crypto8.randomUUID().slice(0, 8)}`,
    name: parsed.data.name,
    urlEncrypted: encryptSecret(parsed.data.url),
    urlPreview: previewSubUrl(parsed.data.url),
    enabled: parsed.data.enabled ?? true,
    nodeCount: 0,
    lastDuplicatesRemoved: 0,
    lastError: null,
    lastSyncedAt: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.subSources.push(src);
  saveDb();
  const syncResult = await syncSingleSubSource(src, parsed.data.url, actor);
  addAudit({
    ...auditActor(req),
    action: "sub_source.created",
    target: src.name,
    objectType: "system",
    objectId: src.id,
    detail: syncResult.error ? `Added source (${src.urlPreview}), initial sync failed: ${syncResult.error}` : `Added source (${src.urlPreview}): +${syncResult.createdCount} nodes, dupes skipped: ${syncResult.duplicatesRemoved}`,
    outcome: syncResult.error ? "warning" : "success"
  });
  res.status(201).json({
    source: toSafeSubSource(src),
    ...syncResult
  });
});
app.post("/api/sub-sources/sync-all", async (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438 \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const enabledSources = (db.subSources || []).filter((s) => s.enabled);
  let synced = 0;
  let failed = 0;
  let createdCount = 0;
  let updatedCount = 0;
  let removedCount = 0;
  let duplicatesRemoved = 0;
  for (const src of enabledSources) {
    const rawUrl = decryptSecret(src.urlEncrypted);
    if (!rawUrl) {
      failed++;
      continue;
    }
    const r = await syncSingleSubSource(src, rawUrl, actor);
    if (r.error) {
      failed++;
    } else {
      synced++;
      createdCount += r.createdCount;
      updatedCount += r.updatedCount;
      removedCount += r.removedCount;
    }
    duplicatesRemoved += r.duplicatesRemoved;
  }
  addAudit({
    ...auditActor(req),
    action: "sub_source.sync_all",
    target: `${enabledSources.length} source(s)`,
    objectType: "system",
    objectId: "sub-sources",
    detail: `Synced ${synced}/${enabledSources.length} (failed ${failed}): +${createdCount}, ~${updatedCount}, -${removedCount}, dupes ${duplicatesRemoved}`,
    outcome: failed > 0 ? "warning" : "success"
  });
  res.json({
    synced,
    failed,
    total: enabledSources.length,
    createdCount,
    updatedCount,
    removedCount,
    duplicatesRemoved
  });
});
app.post("/api/sub-sources/:id/sync", async (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438 \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const src = (db.subSources || []).find((s) => s.id === req.params.id);
  if (!src) {
    res.status(404).json({ error: "\u0418\u0441\u0442\u043E\u0447\u043D\u0438\u043A \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  const rawUrl = decryptSecret(src.urlEncrypted);
  if (!rawUrl) {
    res.status(400).json({ error: "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0441\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u0442\u044C URL \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u0430." });
    return;
  }
  const syncResult = await syncSingleSubSource(src, rawUrl, actor);
  addAudit({
    ...auditActor(req),
    action: "sub_source.synced",
    target: src.name,
    objectType: "system",
    objectId: src.id,
    detail: syncResult.error ? `Sync failed: ${syncResult.error}` : `Synced: +${syncResult.createdCount}, ~${syncResult.updatedCount}, -${syncResult.removedCount}, dupes: ${syncResult.duplicatesRemoved}`,
    outcome: syncResult.error ? "warning" : "success"
  });
  res.json({
    source: toSafeSubSource(src),
    ...syncResult
  });
});
app.patch("/api/sub-sources/:id", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0438\u0437\u043C\u0435\u043D\u0435\u043D\u0438\u044F \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432." });
    return;
  }
  const parsed = subSourceUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B." });
    return;
  }
  const db = loadDb();
  const src = (db.subSources || []).find((s) => s.id === req.params.id);
  if (!src) {
    res.status(404).json({ error: "\u0418\u0441\u0442\u043E\u0447\u043D\u0438\u043A \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  if (parsed.data.name !== void 0) src.name = parsed.data.name;
  if (parsed.data.enabled !== void 0) {
    src.enabled = parsed.data.enabled;
    for (const s of db.servers) {
      if (s.sourceSubId === src.id) {
        s.enabled = parsed.data.enabled;
        s.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
      }
    }
  }
  src.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ source: toSafeSubSource(src) });
});
app.delete("/api/sub-sources/:id", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u0434\u0430\u043B\u0435\u043D\u0438\u044F \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const idx = (db.subSources || []).findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "\u0418\u0441\u0442\u043E\u0447\u043D\u0438\u043A \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  const [removed] = db.subSources.splice(idx, 1);
  const removedServerIds = new Set(db.servers.filter((s) => s.sourceSubId === removed.id).map((s) => s.id));
  db.servers = db.servers.filter((s) => s.sourceSubId !== removed.id);
  for (const u of db.users) {
    u.allowedServerIds = u.allowedServerIds.filter((id) => !removedServerIds.has(id));
  }
  for (const a of db.admins) {
    a.allowedServerIds = a.allowedServerIds.filter((id) => !removedServerIds.has(id));
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "sub_source.deleted",
    target: removed.name,
    objectType: "system",
    objectId: removed.id,
    detail: `Deleted source and ${removedServerIds.size} attached node(s)`,
    outcome: "warning"
  });
  res.json({ ok: true, removedNodes: removedServerIds.size });
});
app.post("/api/servers/deduplicate", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043E\u0447\u0438\u0441\u0442\u043A\u0438 \u0434\u0443\u0431\u043B\u0438\u043A\u0430\u0442\u043E\u0432 \u0443\u0437\u043B\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const score = (s) => {
    let pts = 0;
    if (s.enabled) pts += 100;
    if (s.healthStatus === "healthy") pts += 50;
    else if (s.healthStatus === "degraded") pts += 20;
    if (s.latencyMs !== null && Number.isFinite(s.latencyMs)) {
      pts += Math.max(0, 10 - s.latencyMs / 200);
    }
    return pts;
  };
  const keptByFp = /* @__PURE__ */ new Map();
  const toRemoveIds = /* @__PURE__ */ new Set();
  for (const s of db.servers) {
    if (s.nodeMode !== "external" || !canAdminAccessServer(actor, s.id)) continue;
    let fp = s.externalFingerprint || "";
    if (!fp && s.externalUriEncrypted) {
      const rawUri = decryptSecret(s.externalUriEncrypted);
      const parsed = rawUri ? parseNodeUri(rawUri) : null;
      if (parsed && !("error" in parsed)) {
        fp = computeNodeFingerprint(parsed);
        s.externalFingerprint = fp;
      }
    }
    if (!fp) continue;
    const prev = keptByFp.get(fp);
    if (!prev) {
      keptByFp.set(fp, s);
      continue;
    }
    if (score(s) > score(prev)) {
      toRemoveIds.add(prev.id);
      keptByFp.set(fp, s);
    } else {
      toRemoveIds.add(s.id);
    }
  }
  if (toRemoveIds.size > 0) {
    db.servers = db.servers.filter((s) => !toRemoveIds.has(s.id));
    for (const u of db.users) {
      u.allowedServerIds = u.allowedServerIds.filter((id) => !toRemoveIds.has(id));
    }
    for (const a of db.admins) {
      a.allowedServerIds = a.allowedServerIds.filter((id) => !toRemoveIds.has(id));
    }
    if (Array.isArray(db.subSources)) {
      for (const src of db.subSources) {
        src.nodeCount = db.servers.filter((s) => s.sourceSubId === src.id).length;
      }
    }
    saveDb();
    addAudit({
      ...auditActor(req),
      action: "server.deduplicated",
      target: `${toRemoveIds.size} duplicate(s)`,
      objectType: "server",
      objectId: "dedup",
      detail: `Removed ${toRemoveIds.size} duplicate external node(s)`,
      outcome: "success"
    });
  }
  res.json({
    removed: toRemoveIds.size,
    remaining: db.servers.filter((s) => s.nodeMode === "external" && canAdminAccessServer(actor, s.id)).length
  });
});
app.post("/api/servers/prune-unreachable", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u0434\u0430\u043B\u0435\u043D\u0438\u044F \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B\u0445 \u0443\u0437\u043B\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const toRemoveIds = new Set(
    db.servers.filter(
      (s) => s.nodeMode === "external" && s.healthStatus === "unreachable" && canAdminAccessServer(actor, s.id)
    ).map((s) => s.id)
  );
  if (toRemoveIds.size > 0) {
    db.servers = db.servers.filter((s) => !toRemoveIds.has(s.id));
    for (const u of db.users) {
      u.allowedServerIds = u.allowedServerIds.filter((id) => !toRemoveIds.has(id));
    }
    for (const a of db.admins) {
      a.allowedServerIds = a.allowedServerIds.filter((id) => !toRemoveIds.has(id));
    }
    if (Array.isArray(db.subSources)) {
      for (const src of db.subSources) {
        src.nodeCount = db.servers.filter((s) => s.sourceSubId === src.id).length;
      }
    }
    saveDb();
    addAudit({
      ...auditActor(req),
      action: "server.pruned_unreachable",
      target: `${toRemoveIds.size} node(s)`,
      objectType: "server",
      objectId: "prune",
      detail: `Removed ${toRemoveIds.size} unreachable external node(s)`,
      outcome: "warning"
    });
  }
  res.json({
    removed: toRemoveIds.size,
    remaining: db.servers.filter((s) => canAdminAccessServer(actor, s.id)).length
  });
});
app.get("/api/servers/export-uri", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u044D\u043A\u0441\u043F\u043E\u0440\u0442\u0430 URI \u0443\u0437\u043B\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const uris = [];
  for (const s of db.servers) {
    if (s.nodeMode !== "external" || !canAdminAccessServer(actor, s.id)) continue;
    if (!s.externalUriEncrypted) continue;
    const raw = decryptSecret(s.externalUriEncrypted).trim();
    if (raw) uris.push(raw);
  }
  res.json({
    count: uris.length,
    text: uris.join("\n")
  });
});
var bulkRenameSchema = z.object({
  scope: z.enum(["all_external", "source", "ids"]),
  sourceSubId: z.string().max(120).optional(),
  serverIds: z.array(z.string().max(120)).max(500).optional(),
  prefix: z.string().max(24).optional(),
  suffix: z.string().max(24).optional(),
  find: z.string().max(48).optional(),
  replace: z.string().max(48).optional(),
  trimSpaces: z.boolean().optional()
});
app.post("/api/servers/bulk-rename", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043C\u0430\u0441\u0441\u043E\u0432\u043E\u0433\u043E \u043F\u0435\u0440\u0435\u0438\u043C\u0435\u043D\u043E\u0432\u0430\u043D\u0438\u044F \u0443\u0437\u043B\u043E\u0432." });
    return;
  }
  const parsed = bulkRenameSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u043F\u0435\u0440\u0435\u0438\u043C\u0435\u043D\u043E\u0432\u0430\u043D\u0438\u044F." });
    return;
  }
  const { scope, sourceSubId, serverIds, prefix, suffix, find, replace, trimSpaces } = parsed.data;
  if (!prefix && !suffix && !find) {
    res.status(400).json({ error: "\u0423\u043A\u0430\u0436\u0438\u0442\u0435 \u043F\u0440\u0435\u0444\u0438\u043A\u0441, \u0441\u0443\u0444\u0444\u0438\u043A\u0441 \u0438\u043B\u0438 \u0442\u0435\u043A\u0441\u0442 \u0434\u043B\u044F \u0437\u0430\u043C\u0435\u043D\u044B." });
    return;
  }
  const db = loadDb();
  const idSet = new Set(serverIds || []);
  let updatedCount = 0;
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  for (const s of db.servers) {
    if (!canAdminAccessServer(actor, s.id)) continue;
    const matched = scope === "all_external" ? s.nodeMode === "external" : scope === "source" ? s.nodeMode === "external" && Boolean(sourceSubId) && s.sourceSubId === sourceSubId : idSet.has(s.id);
    if (!matched) continue;
    const nextName = applyRenameTransform(s.name, { prefix, suffix, find, replace, trimSpaces });
    if (nextName !== s.name) {
      s.name = nextName;
      s.updatedAt = nowIso;
      updatedCount += 1;
    }
  }
  if (updatedCount > 0) {
    saveDb();
    addAudit({
      ...auditActor(req),
      action: "server.bulk_renamed",
      target: `${updatedCount} server(s)`,
      objectType: "server",
      objectId: scope,
      detail: `Renamed ${updatedCount} server(s) (scope=${scope})`,
      outcome: "success"
    });
  }
  res.json({ updatedCount });
});
var planSchema = z.object({
  name: z.string().trim().min(2).max(48),
  description: z.string().trim().max(180).optional(),
  trafficLimitGb: z.number().min(0).max(1e5).nullable().optional(),
  durationDays: z.number().int().min(1).max(3650).nullable().optional(),
  maxDevices: z.number().int().min(1).max(50).nullable().optional(),
  onHold: z.boolean().optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional()
});
app.get("/api/plans", (_req, res) => {
  const db = loadDb();
  res.json({ plans: db.plans || [] });
});
app.post("/api/plans", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u043E\u0437\u0434\u0430\u043D\u0438\u044F \u0442\u0430\u0440\u0438\u0444\u043E\u0432." });
    return;
  }
  const parsed = planSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u0442\u0430\u0440\u0438\u0444\u0430." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.plans)) db.plans = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const plan = {
    id: `plan-${crypto8.randomBytes(6).toString("hex")}`,
    name: parsed.data.name,
    description: parsed.data.description || "",
    trafficLimitGb: parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0 ? parsed.data.trafficLimitGb : null,
    durationDays: parsed.data.durationDays ?? null,
    maxDevices: parsed.data.maxDevices ?? null,
    onHold: Boolean(parsed.data.onHold),
    trafficResetStrategy: parsed.data.trafficResetStrategy || "no_reset",
    protocol: parsed.data.protocol || "vless-reality",
    serverIds: Array.from(new Set(parsed.data.serverIds || [])).filter(
      (id) => db.servers.some((s) => s.id === id)
    ),
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.plans.unshift(plan);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "plan.created",
    target: plan.name,
    objectType: "plan",
    objectId: plan.id,
    detail: `Traffic=${plan.trafficLimitGb ?? "unlimited"}GB, Days=${plan.durationDays ?? "unlimited"}`,
    outcome: "success"
  });
  res.status(201).json({ plan });
});
app.patch("/api/plans/:id", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0438\u0437\u043C\u0435\u043D\u0435\u043D\u0438\u044F \u0442\u0430\u0440\u0438\u0444\u043E\u0432." });
    return;
  }
  const parsed = planSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0435 \u0434\u0430\u043D\u043D\u044B\u0435 \u0442\u0430\u0440\u0438\u0444\u0430." });
    return;
  }
  const db = loadDb();
  const plan = (db.plans || []).find((p) => p.id === req.params.id);
  if (!plan) {
    res.status(404).json({ error: "\u0422\u0430\u0440\u0438\u0444 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  if (parsed.data.name !== void 0) plan.name = parsed.data.name;
  if (parsed.data.description !== void 0) plan.description = parsed.data.description;
  if (parsed.data.trafficLimitGb !== void 0) {
    plan.trafficLimitGb = parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0 ? parsed.data.trafficLimitGb : null;
  }
  if (parsed.data.durationDays !== void 0) plan.durationDays = parsed.data.durationDays ?? null;
  if (parsed.data.maxDevices !== void 0) plan.maxDevices = parsed.data.maxDevices ?? null;
  if (parsed.data.onHold !== void 0) plan.onHold = parsed.data.onHold;
  if (parsed.data.trafficResetStrategy !== void 0) plan.trafficResetStrategy = parsed.data.trafficResetStrategy;
  if (parsed.data.protocol !== void 0) plan.protocol = parsed.data.protocol;
  if (parsed.data.serverIds !== void 0) {
    plan.serverIds = Array.from(new Set(parsed.data.serverIds)).filter(
      (id) => db.servers.some((s) => s.id === id)
    );
  }
  plan.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ plan });
});
app.delete("/api/plans/:id", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u0434\u0430\u043B\u0435\u043D\u0438\u044F \u0442\u0430\u0440\u0438\u0444\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const before = (db.plans || []).length;
  db.plans = (db.plans || []).filter((p) => p.id !== req.params.id);
  if (db.plans.length === before) {
    res.status(404).json({ error: "\u0422\u0430\u0440\u0438\u0444 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  saveDb();
  res.json({ ok: true });
});
var createInvitesSchema = z.object({
  planId: z.string().max(120).nullable().optional(),
  planName: z.string().trim().max(48).optional(),
  trafficLimitGb: z.number().min(0).max(1e5).nullable().optional(),
  durationDays: z.number().int().min(1).max(3650).nullable().optional(),
  maxDevices: z.number().int().min(1).max(50).nullable().optional(),
  onHold: z.boolean().optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional(),
  count: z.number().int().min(1).max(50).optional(),
  prefix: z.string().trim().max(8).optional(),
  maxUses: z.number().int().min(1).max(1e4).optional(),
  expiresAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  note: z.string().trim().max(140).optional()
});
app.get("/api/invites", (req, res) => {
  const db = loadDb();
  const baseUrl = resolvePublicBaseUrl(req);
  const invites = (db.invites || []).map((i) => ({
    ...i,
    redeemUrl: `${baseUrl}/redeem/${encodeURIComponent(i.code)}`
  }));
  res.json({ invites });
});
app.post("/api/invites", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0433\u0435\u043D\u0435\u0440\u0430\u0446\u0438\u0438 \u043F\u0440\u043E\u043C\u043E\u043A\u043E\u0434\u043E\u0432." });
    return;
  }
  const parsed = createInvitesSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u043F\u0440\u043E\u043C\u043E\u043A\u043E\u0434\u0430." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.invites)) db.invites = [];
  const plan = parsed.data.planId ? (db.plans || []).find((p) => p.id === parsed.data.planId) : void 0;
  const count = parsed.data.count ?? 1;
  const prefix = parsed.data.prefix || "VPN";
  const maxUses = parsed.data.maxUses ?? 1;
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const existingCodes = new Set(db.invites.map((i) => i.code.toUpperCase()));
  const created = [];
  for (let i = 0; i < count; i++) {
    let code = generateInviteCode(prefix);
    let guard = 0;
    while (existingCodes.has(code.toUpperCase()) && guard < 10) {
      code = generateInviteCode(prefix);
      guard++;
    }
    existingCodes.add(code.toUpperCase());
    const item = {
      id: `inv-${crypto8.randomBytes(6).toString("hex")}`,
      code,
      planId: plan?.id ?? null,
      planName: plan?.name || parsed.data.planName || "\u0418\u043D\u0434\u0438\u0432\u0438\u0434\u0443\u0430\u043B\u044C\u043D\u044B\u0439 \u0434\u043E\u0441\u0442\u0443\u043F",
      trafficLimitGb: plan !== void 0 ? plan.trafficLimitGb : parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0 ? parsed.data.trafficLimitGb : null,
      durationDays: plan !== void 0 ? plan.durationDays : parsed.data.durationDays ?? 30,
      maxDevices: plan !== void 0 ? plan.maxDevices : parsed.data.maxDevices ?? null,
      onHold: plan !== void 0 ? plan.onHold : Boolean(parsed.data.onHold),
      trafficResetStrategy: plan !== void 0 ? plan.trafficResetStrategy : parsed.data.trafficResetStrategy || "no_reset",
      protocol: plan !== void 0 ? plan.protocol : parsed.data.protocol || "vless-reality",
      serverIds: plan !== void 0 ? [...plan.serverIds] : Array.from(new Set(parsed.data.serverIds || [])).filter(
        (id) => db.servers.some((s) => s.id === id)
      ),
      maxUses,
      usedCount: 0,
      expiresAt: parsed.data.expiresAt ?? null,
      enabled: true,
      createdBy: actor.username,
      redeemedUserIds: [],
      note: parsed.data.note || "",
      createdAt: nowIso,
      updatedAt: nowIso
    };
    db.invites.unshift(item);
    created.push(item);
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "invite.created_batch",
    target: `${created.length} code(s)`,
    objectType: "invite",
    objectId: created[0]?.id || "batch",
    detail: `Generated ${created.length} invite code(s) for plan "${created[0]?.planName || ""}"`,
    outcome: "success"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.status(201).json({
    invites: created.map((i) => ({ ...i, redeemUrl: `${baseUrl}/redeem/${encodeURIComponent(i.code)}` }))
  });
});
app.post("/api/invites/:id/toggle", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.id === req.params.id);
  if (!invite) {
    res.status(404).json({ error: "\u041A\u043E\u0434 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  invite.enabled = !invite.enabled;
  invite.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ invite });
});
app.delete("/api/invites/:id", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const db = loadDb();
  const before = (db.invites || []).length;
  db.invites = (db.invites || []).filter((i) => i.id !== req.params.id);
  if (db.invites.length === before) {
    res.status(404).json({ error: "\u041A\u043E\u0434 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  saveDb();
  res.json({ ok: true });
});
app.post("/api/invites/prune", (req, res) => {
  const actor = req.adminAccount;
  if (actor.role !== "owner" && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const db = loadDb();
  const before = (db.invites || []).length;
  db.invites = (db.invites || []).filter((inv) => isInviteRedeemable(inv).ok);
  const removed = before - db.invites.length;
  if (removed > 0) {
    saveDb();
    addAudit({
      ...auditActor(req),
      action: "invite.pruned",
      target: `${removed} code(s)`,
      objectType: "invite",
      objectId: "prune",
      detail: `Removed ${removed} expired/used/disabled invite code(s)`,
      outcome: "success"
    });
  }
  res.json({ removed, remaining: db.invites.length });
});
app.get("/api/analytics", (req, res) => {
  const actor = req.adminAccount;
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u));
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  const invites = db.invites || [];
  const statusCounts = { active: 0, disabled: 0, expired: 0, over_limit: 0 };
  let totalTrafficBytes = 0;
  let expiringSoon = 0;
  for (const u of visibleUsers) {
    const st = getUserStatus(u, now);
    statusCounts[st] += 1;
    totalTrafficBytes += u.uploadBytes + u.downloadBytes;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime() && target - now.getTime() <= 7 * 86400 * 1e3) {
        expiringSoon += 1;
      }
    }
  }
  const protoMap = /* @__PURE__ */ new Map();
  const countryMap = /* @__PURE__ */ new Map();
  const healthCounts = { healthy: 0, degraded: 0, unreachable: 0, unknown: 0 };
  const latencies = [];
  for (const s of visibleServers) {
    healthCounts[s.healthStatus] += 1;
    const proto = s.nodeMode === "external" ? s.externalProtocol || "other" : "vless-reality";
    protoMap.set(proto, (protoMap.get(proto) || 0) + 1);
    const country = s.country?.trim() || "??";
    const prev = countryMap.get(country) || { count: 0, healthy: 0 };
    prev.count += 1;
    if (s.healthStatus === "healthy") prev.healthy += 1;
    countryMap.set(country, prev);
    if (typeof s.latencyMs === "number" && Number.isFinite(s.latencyMs)) {
      latencies.push(s.latencyMs);
    }
  }
  const avgLatencyMs = latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null;
  const summary = {
    generatedAt: now.toISOString(),
    totals: {
      users: visibleUsers.length,
      activeUsers: statusCounts.active,
      expiringSoon,
      totalTrafficBytes,
      servers: visibleServers.length,
      healthyServers: healthCounts.healthy,
      unreachableServers: healthCounts.unreachable,
      avgLatencyMs,
      plansCount: (db.plans || []).length,
      invitesTotal: invites.length,
      invitesActive: invites.filter((i) => isInviteRedeemable(i, now).ok).length,
      invitesRedeemed: invites.reduce((acc, i) => acc + i.usedCount, 0)
    },
    userStatuses: [
      { status: "active", label: "\u0410\u043A\u0442\u0438\u0432\u043D\u044B\u0435", count: statusCounts.active },
      { status: "disabled", label: "\u041E\u0442\u043A\u043B\u044E\u0447\u0435\u043D\u044B", count: statusCounts.disabled },
      { status: "expired", label: "\u0418\u0441\u0442\u0435\u043A\u043B\u0438", count: statusCounts.expired },
      { status: "over_limit", label: "\u041B\u0438\u043C\u0438\u0442", count: statusCounts.over_limit }
    ],
    serversByProtocol: Array.from(protoMap.entries()).map(([protocol, count]) => ({ protocol, count })).sort((a, b) => b.count - a.count),
    serversByCountry: Array.from(countryMap.entries()).map(([country, v]) => ({ country, count: v.count, healthy: v.healthy })).sort((a, b) => b.count - a.count).slice(0, 10),
    serverHealth: [
      { status: "healthy", label: "\u0416\u0438\u0432\u044B\u0435", count: healthCounts.healthy },
      { status: "degraded", label: "\u0414\u0435\u0433\u0440\u0430\u0434\u0430\u0446\u0438\u044F", count: healthCounts.degraded },
      { status: "unreachable", label: "\u041D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B", count: healthCounts.unreachable },
      { status: "unknown", label: "\u041D\u0435 \u043F\u0440\u043E\u0432\u0435\u0440\u0435\u043D\u044B", count: healthCounts.unknown }
    ],
    fastestServers: visibleServers.map((s) => ({
      id: s.id,
      name: s.name,
      country: s.country || "??",
      protocol: s.nodeMode === "external" ? s.externalProtocol || "other" : "vless-reality",
      healthStatus: s.healthStatus,
      latencyMs: typeof s.latencyMs === "number" && Number.isFinite(s.latencyMs) ? s.latencyMs : null,
      activeUserCount: visibleUsers.filter(
        (u) => u.allowedServerIds.includes(s.id) && isUserEligibleForConfig(u, now)
      ).length
    })).sort((a, b) => (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999)).slice(0, 12),
    topUsers: [...visibleUsers].map((u) => ({
      id: u.id,
      name: u.name,
      status: getUserStatus(u, now),
      usedBytes: u.uploadBytes + u.downloadBytes,
      trafficLimitGb: u.trafficLimitGb,
      protocol: u.protocol
    })).sort((a, b) => b.usedBytes - a.usedBytes).slice(0, 10),
    admins: (actor.role === "owner" ? db.admins : db.admins.filter((a) => a.id === actor.id)).map((a) => {
      const owned = db.users.filter((u) => u.ownerAdminId === a.id);
      return {
        id: a.id,
        username: a.username,
        role: a.role,
        userCount: owned.length,
        maxUsers: a.role === "owner" ? null : a.maxUsers,
        totalTrafficBytes: owned.reduce((acc, u) => acc + u.uploadBytes + u.downloadBytes, 0)
      };
    })
  };
  res.json(summary);
});
var webhookEventEnum = z.enum([
  "user.created",
  "user.expired",
  "user.over_limit",
  "invite.redeemed",
  "server.down",
  "server.recovered",
  "backup.created",
  "admin.login",
  "panel.digest",
  "panel.test"
]);
var webhookCreateSchema = z.object({
  name: z.string().trim().min(2).max(48),
  kind: z.enum(["telegram", "discord", "generic"]),
  url: z.string().trim().min(8).max(500),
  telegramChatId: z.string().trim().max(64).optional(),
  secret: z.string().max(128).optional(),
  events: z.array(webhookEventEnum).min(1).max(12),
  enabled: z.boolean().optional()
});
app.get("/api/webhooks", requireOwner, (_req, res) => {
  const db = loadDb();
  res.json({
    webhooks: (db.webhooks || []).map(toSafeWebhook),
    deliveries: (db.webhookDeliveries || []).slice(0, 50)
  });
});
app.post("/api/webhooks", requireOwner, (req, res) => {
  const parsed = webhookCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u0432\u0435\u0431\u0445\u0443\u043A\u0430." });
    return;
  }
  const urlCheck = validateWebhookUrl(parsed.data.url);
  if (!urlCheck.ok) {
    res.status(400).json({ error: urlCheck.error });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.webhooks)) db.webhooks = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const rule = {
    id: `wh-${crypto8.randomBytes(6).toString("hex")}`,
    name: parsed.data.name,
    kind: parsed.data.kind,
    urlEncrypted: encryptSecret(urlCheck.url.toString()),
    urlPreview: maskWebhookUrl(urlCheck.url.toString()),
    telegramChatId: parsed.data.telegramChatId || "",
    secretEncrypted: parsed.data.secret?.trim() ? encryptSecret(parsed.data.secret.trim()) : void 0,
    events: Array.from(new Set(parsed.data.events)),
    enabled: parsed.data.enabled ?? true,
    lastStatus: null,
    lastSentAt: null,
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.webhooks.unshift(rule);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "webhook.created",
    target: rule.name,
    objectType: "webhook",
    objectId: rule.id,
    detail: `Kind=${rule.kind}, Events=${rule.events.join(",")}`,
    outcome: "success"
  });
  res.status(201).json({ webhook: toSafeWebhook(rule) });
});
app.patch("/api/webhooks/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const rule = (db.webhooks || []).find((w) => w.id === req.params.id);
  if (!rule) {
    res.status(404).json({ error: "\u0412\u0435\u0431\u0445\u0443\u043A \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  const parsed = webhookCreateSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u0434\u0430\u043D\u043D\u044B\u0435 \u0432\u0435\u0431\u0445\u0443\u043A\u0430." });
    return;
  }
  if (parsed.data.name !== void 0) rule.name = parsed.data.name;
  if (parsed.data.kind !== void 0) rule.kind = parsed.data.kind;
  if (parsed.data.telegramChatId !== void 0) rule.telegramChatId = parsed.data.telegramChatId;
  if (parsed.data.events !== void 0) rule.events = Array.from(new Set(parsed.data.events));
  if (parsed.data.enabled !== void 0) rule.enabled = parsed.data.enabled;
  if (parsed.data.url !== void 0) {
    const check = validateWebhookUrl(parsed.data.url);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    rule.urlEncrypted = encryptSecret(check.url.toString());
    rule.urlPreview = maskWebhookUrl(check.url.toString());
  }
  if (parsed.data.secret !== void 0 && parsed.data.secret.trim()) {
    rule.secretEncrypted = encryptSecret(parsed.data.secret.trim());
  }
  rule.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ webhook: toSafeWebhook(rule) });
});
app.delete("/api/webhooks/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const before = (db.webhooks || []).length;
  db.webhooks = (db.webhooks || []).filter((w) => w.id !== req.params.id);
  if (db.webhooks.length === before) {
    res.status(404).json({ error: "\u0412\u0435\u0431\u0445\u0443\u043A \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  saveDb();
  res.json({ ok: true });
});
app.post("/api/webhooks/:id/test", requireOwner, async (req, res) => {
  const db = loadDb();
  const rule = (db.webhooks || []).find((w) => w.id === req.params.id);
  if (!rule) {
    res.status(404).json({ error: "\u0412\u0435\u0431\u0445\u0443\u043A \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  const result = await sendSingleWebhook(
    rule,
    "panel.test",
    `\u0422\u0435\u0441\u0442\u043E\u0432\u0430\u044F \u043E\u0442\u043F\u0440\u0430\u0432\u043A\u0430 \u0438\u0437 \u043F\u0430\u043D\u0435\u043B\u0438 \u043E\u0442 ${req.adminAccount.username}.`,
    { actor: req.adminAccount.username }
  );
  res.json({ ...result, webhook: toSafeWebhook(rule) });
});
app.post("/api/webhooks/test-all", requireOwner, async (req, res) => {
  const db = loadDb();
  const enabledRules = (db.webhooks || []).filter((w) => w.enabled);
  if (enabledRules.length === 0) {
    res.json({ total: 0, ok: 0, failed: 0, results: [] });
    return;
  }
  const results = [];
  let okCount = 0;
  for (const rule of enabledRules) {
    const r = await sendSingleWebhook(
      rule,
      "panel.test",
      `\u041C\u0430\u0441\u0441\u043E\u0432\u044B\u0439 \u0442\u0435\u0441\u0442 \u0432\u0435\u0431\u0445\u0443\u043A\u043E\u0432 \u043E\u0442 ${req.adminAccount.username}.`,
      { actor: req.adminAccount.username, batch: true }
    );
    if (r.ok) okCount += 1;
    results.push({ id: rule.id, name: rule.name, ok: r.ok, statusCode: r.statusCode, error: r.error });
  }
  addAudit({
    ...auditActor(req),
    action: "webhooks.test_all",
    target: "webhooks",
    objectType: "system",
    objectId: "webhooks",
    detail: `\u041F\u0440\u043E\u0432\u0435\u0440\u0435\u043D\u043E: ${enabledRules.length}, \u0443\u0441\u043F\u0435\u0448\u043D\u043E: ${okCount}, \u043E\u0448\u0438\u0431\u043E\u043A: ${enabledRules.length - okCount}`,
    outcome: okCount === enabledRules.length ? "success" : "failure"
  });
  res.json({
    total: enabledRules.length,
    ok: okCount,
    failed: enabledRules.length - okCount,
    results
  });
});
app.post("/api/webhooks/deliveries/:id/retry", requireOwner, async (req, res) => {
  const db = loadDb();
  const delivery = (db.webhookDeliveries || []).find((d) => d.id === req.params.id);
  if (!delivery) {
    res.status(404).json({ error: "\u0417\u0430\u043F\u0438\u0441\u044C \u0434\u043E\u0441\u0442\u0430\u0432\u043A\u0438 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u0430." });
    return;
  }
  const rule = (db.webhooks || []).find((w) => w.id === delivery.ruleId);
  if (!rule) {
    res.status(404).json({ error: "\u041F\u0440\u0430\u0432\u0438\u043B\u043E \u0432\u0435\u0431\u0445\u0443\u043A\u0430 \u0443\u0436\u0435 \u0443\u0434\u0430\u043B\u0435\u043D\u043E." });
    return;
  }
  const result = await sendSingleWebhook(
    rule,
    delivery.event,
    delivery.summary || `\u041F\u043E\u0432\u0442\u043E\u0440\u043D\u0430\u044F \u043E\u0442\u043F\u0440\u0430\u0432\u043A\u0430 \u0441\u043E\u0431\u044B\u0442\u0438\u044F ${delivery.event}`,
    { retriedFrom: delivery.id }
  );
  res.json({ ...result, webhook: toSafeWebhook(rule) });
});
app.delete("/api/webhooks/deliveries", requireOwner, (req, res) => {
  const db = loadDb();
  const removed = (db.webhookDeliveries || []).length;
  db.webhookDeliveries = [];
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "webhook.deliveries_cleared",
    target: "deliveries",
    objectType: "webhook",
    detail: `Cleared=${removed}`,
    outcome: "success"
  });
  res.json({ ok: true, removed });
});
app.post("/api/webhooks/digest", requireOwner, async (req, res) => {
  const db = loadDb();
  const now = /* @__PURE__ */ new Date();
  let activeUsers = 0;
  let expiringSoon = 0;
  let overLimit = 0;
  let totalTrafficBytes = 0;
  for (const u of db.users) {
    const st = getUserStatus(u, now);
    if (st === "active") activeUsers += 1;
    if (st === "over_limit") overLimit += 1;
    totalTrafficBytes += u.uploadBytes + u.downloadBytes;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime() && target - now.getTime() <= 7 * 86400 * 1e3) {
        expiringSoon += 1;
      }
    }
  }
  const healthyServers = db.servers.filter((s) => s.healthStatus === "healthy").length;
  const unreachableServers = db.servers.filter((s) => s.healthStatus === "unreachable").length;
  const latencies = db.servers.map((s) => s.latencyMs).filter((v) => typeof v === "number" && Number.isFinite(v));
  const avgLatencyMs = latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null;
  const invitesActive = (db.invites || []).filter((i) => isInviteRedeemable(i, now).ok).length;
  const summary = buildPanelDigestText({
    brandTitle: db.settings.subProfileTitle || "Xray Reality VPN",
    usersTotal: db.users.length,
    usersActive: activeUsers,
    usersExpiringSoon: expiringSoon,
    usersOverLimit: overLimit,
    trafficLabel: formatBytes(totalTrafficBytes),
    serversTotal: db.servers.length,
    serversHealthy: healthyServers,
    serversUnreachable: unreachableServers,
    avgLatencyMs,
    invitesActive
  });
  const enabledRules = (db.webhooks || []).filter((w) => w.enabled);
  const digestRules = enabledRules.filter((w) => w.events.includes("panel.digest"));
  const targets = digestRules.length > 0 ? digestRules : enabledRules;
  let okCount = 0;
  let failCount = 0;
  for (const rule of targets) {
    const result = await sendSingleWebhook(rule, "panel.digest", summary, {
      actor: req.adminAccount.username,
      activeUsers,
      totalUsers: db.users.length,
      healthyServers,
      totalServers: db.servers.length,
      avgLatencyMs
    });
    if (result.ok) okCount += 1;
    else failCount += 1;
  }
  res.json({ sent: targets.length, ok: okCount, failed: failCount, summary });
});
var announcementSchema = z.object({
  title: z.string().trim().min(2).max(80),
  message: z.string().trim().min(2).max(400),
  target: z.enum(["all", "active", "expiring_7d"]).optional(),
  linkUrl: z.string().trim().max(255).refine((v) => v === "" || /^https?:\/\/.+/i.test(v), "URL \u0434\u043E\u043B\u0436\u0435\u043D \u043D\u0430\u0447\u0438\u043D\u0430\u0442\u044C\u0441\u044F \u0441 http:// \u0438\u043B\u0438 https://").optional(),
  pinned: z.boolean().optional(),
  enabled: z.boolean().optional(),
  expiresAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional()
});
app.get("/api/announcements", (_req, res) => {
  const db = loadDb();
  res.json({ announcements: db.announcements || [] });
});
app.post("/api/announcements", requireOwner, (req, res) => {
  const parsed = announcementSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u0434\u0430\u043D\u043D\u044B\u0435 \u043E\u0431\u044A\u044F\u0432\u043B\u0435\u043D\u0438\u044F." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.announcements)) db.announcements = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const item = {
    id: `ann-${crypto8.randomBytes(6).toString("hex")}`,
    title: parsed.data.title,
    message: parsed.data.message,
    target: parsed.data.target || "all",
    linkUrl: parsed.data.linkUrl || "",
    pinned: Boolean(parsed.data.pinned),
    enabled: parsed.data.enabled ?? true,
    expiresAt: parsed.data.expiresAt ?? null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.announcements.unshift(item);
  saveDb();
  res.status(201).json({ announcement: item });
});
app.patch("/api/announcements/:id", requireOwner, (req, res) => {
  const parsed = announcementSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u0434\u0430\u043D\u043D\u044B\u0435 \u043E\u0431\u044A\u044F\u0432\u043B\u0435\u043D\u0438\u044F." });
    return;
  }
  const db = loadDb();
  const item = (db.announcements || []).find((a) => a.id === req.params.id);
  if (!item) {
    res.status(404).json({ error: "\u041E\u0431\u044A\u044F\u0432\u043B\u0435\u043D\u0438\u0435 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u043E." });
    return;
  }
  Object.assign(item, parsed.data);
  item.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ announcement: item });
});
app.delete("/api/announcements/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const before = (db.announcements || []).length;
  db.announcements = (db.announcements || []).filter((a) => a.id !== req.params.id);
  if (db.announcements.length === before) {
    res.status(404).json({ error: "\u041E\u0431\u044A\u044F\u0432\u043B\u0435\u043D\u0438\u0435 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u043E." });
    return;
  }
  saveDb();
  res.json({ ok: true });
});
var subProfileSchema = z.object({
  name: z.string().trim().min(2).max(48),
  description: z.string().trim().max(180).optional(),
  protocols: z.array(protocolEnum).max(9).optional(),
  countries: z.array(z.string().trim().max(32)).max(40).optional(),
  includeTags: z.array(z.string().trim().max(24)).max(20).optional(),
  maxLatencyMs: z.number().int().min(1).max(1e4).nullable().optional(),
  sortByPing: z.boolean().optional(),
  hideUnreachable: z.boolean().optional(),
  maxNodes: z.number().int().min(1).max(500).nullable().optional(),
  remarkTemplate: z.string().max(100).optional()
});
app.get("/api/sub-profiles", (_req, res) => {
  const db = loadDb();
  res.json({ profiles: db.subProfiles || [] });
});
app.post("/api/sub-profiles", requireOwner, (req, res) => {
  const parsed = subProfileSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u043F\u0440\u043E\u0444\u0438\u043B\u044F \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.subProfiles)) db.subProfiles = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const profile = {
    id: `prof-${crypto8.randomBytes(6).toString("hex")}`,
    name: parsed.data.name,
    description: parsed.data.description || "",
    protocols: parsed.data.protocols || [],
    countries: parsed.data.countries || [],
    includeTags: parsed.data.includeTags || [],
    maxLatencyMs: parsed.data.maxLatencyMs ?? null,
    sortByPing: Boolean(parsed.data.sortByPing),
    hideUnreachable: parsed.data.hideUnreachable ?? true,
    maxNodes: parsed.data.maxNodes ?? null,
    remarkTemplate: parsed.data.remarkTemplate || "",
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.subProfiles.unshift(profile);
  saveDb();
  res.status(201).json({ profile });
});
app.patch("/api/sub-profiles/:id", requireOwner, (req, res) => {
  const parsed = subProfileSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u043F\u0440\u043E\u0444\u0438\u043B\u044F \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438." });
    return;
  }
  const db = loadDb();
  const profile = (db.subProfiles || []).find((p) => p.id === req.params.id);
  if (!profile) {
    res.status(404).json({ error: "\u041F\u0440\u043E\u0444\u0438\u043B\u044C \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  if (parsed.data.name !== void 0) profile.name = parsed.data.name;
  if (parsed.data.description !== void 0) profile.description = parsed.data.description;
  if (parsed.data.protocols !== void 0) profile.protocols = parsed.data.protocols;
  if (parsed.data.countries !== void 0) profile.countries = parsed.data.countries;
  if (parsed.data.includeTags !== void 0) profile.includeTags = parsed.data.includeTags;
  if (parsed.data.maxLatencyMs !== void 0) profile.maxLatencyMs = parsed.data.maxLatencyMs;
  if (parsed.data.sortByPing !== void 0) profile.sortByPing = parsed.data.sortByPing;
  if (parsed.data.hideUnreachable !== void 0) profile.hideUnreachable = parsed.data.hideUnreachable;
  if (parsed.data.maxNodes !== void 0) profile.maxNodes = parsed.data.maxNodes;
  if (parsed.data.remarkTemplate !== void 0) profile.remarkTemplate = parsed.data.remarkTemplate;
  profile.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "sub_profile.updated",
    target: profile.name,
    objectType: "system",
    objectId: profile.id,
    detail: `\u041E\u0431\u043D\u043E\u0432\u043B\u0451\u043D \u043F\u0440\u043E\u0444\u0438\u043B\u044C \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438 \xAB${profile.name}\xBB`,
    outcome: "success"
  });
  res.json({ profile });
});
app.delete("/api/sub-profiles/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const before = (db.subProfiles || []).length;
  db.subProfiles = (db.subProfiles || []).filter((p) => p.id !== req.params.id);
  if (db.subProfiles.length === before) {
    res.status(404).json({ error: "\u041F\u0440\u043E\u0444\u0438\u043B\u044C \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  saveDb();
  res.json({ ok: true });
});
app.post("/api/sub-profiles/:id/preview", (req, res) => {
  const db = loadDb();
  const profile = (db.subProfiles || []).find((p) => p.id === req.params.id);
  if (!profile) {
    res.status(404).json({ error: "\u041F\u0440\u043E\u0444\u0438\u043B\u044C \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  const matched = applySubProfileFilter(
    db.servers.filter((s) => s.enabled),
    profile
  );
  res.json({
    matchedCount: matched.length,
    totalEnabled: db.servers.filter((s) => s.enabled).length,
    servers: matched.slice(0, 20).map((s) => ({
      id: s.id,
      name: s.name,
      country: s.country,
      protocol: s.nodeMode === "external" ? s.externalProtocol || "other" : "vless-reality",
      latencyMs: s.latencyMs,
      healthStatus: s.healthStatus
    }))
  });
});
app.post("/api/servers/auto-tag-countries", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const dryRun = Boolean(req.body?.dryRun);
  const db = loadDb();
  const changes = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  for (const s of db.servers) {
    if (!canAdminAccessServer(actor, s.id)) continue;
    const hit = detectCountryFromName(s.name) || detectCountryFromName(s.country);
    if (!hit) continue;
    const target = `${hit.flag} ${hit.code}`;
    if (s.country !== target) {
      changes.push({ id: s.id, name: s.name, from: s.country || "\u2014", to: target });
      if (!dryRun) {
        s.country = target;
        s.updatedAt = nowIso;
      }
    }
  }
  if (!dryRun && changes.length > 0) {
    saveDb();
    addAudit({
      ...auditActor(req),
      action: "server.auto_tagged_countries",
      target: `${changes.length} server(s)`,
      objectType: "server",
      objectId: "auto-tag",
      detail: `Updated country flags on ${changes.length} node(s)`,
      outcome: "success"
    });
  }
  res.json({ dryRun, updatedCount: changes.length, preview: changes.slice(0, 15) });
});
var bulkFilterSchema = z.object({
  action: z.enum(["enable", "disable", "delete"]),
  dryRun: z.boolean().optional(),
  protocol: z.string().max(32).optional(),
  countryQuery: z.string().max(32).optional(),
  nameQuery: z.string().max(64).optional(),
  minLatencyMs: z.number().int().min(1).max(1e4).nullable().optional(),
  onlyUnreachable: z.boolean().optional()
});
app.post("/api/servers/bulk-filter-action", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const parsed = bulkFilterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B \u0444\u0438\u043B\u044C\u0442\u0440\u0430." });
    return;
  }
  const f = parsed.data;
  const db = loadDb();
  const matched = db.servers.filter((s) => {
    if (s.nodeMode !== "external" || !canAdminAccessServer(actor, s.id)) return false;
    if (f.onlyUnreachable && s.healthStatus !== "unreachable") return false;
    if (f.protocol && f.protocol !== "all" && (s.externalProtocol || "").toLowerCase() !== f.protocol.toLowerCase()) {
      return false;
    }
    if (f.countryQuery && !(s.country || "").toLowerCase().includes(f.countryQuery.toLowerCase())) return false;
    if (f.nameQuery && !s.name.toLowerCase().includes(f.nameQuery.toLowerCase())) return false;
    if (f.minLatencyMs && f.minLatencyMs > 0) {
      if (typeof s.latencyMs !== "number" || s.latencyMs < f.minLatencyMs) return false;
    }
    return true;
  });
  if (!f.dryRun && matched.length > 0) {
    const ids = new Set(matched.map((m) => m.id));
    if (f.action === "delete") {
      db.servers = db.servers.filter((s) => !ids.has(s.id));
      for (const u of db.users) {
        u.allowedServerIds = u.allowedServerIds.filter((id) => !ids.has(id));
      }
    } else {
      const nextEnabled = f.action === "enable";
      const nowIso = (/* @__PURE__ */ new Date()).toISOString();
      for (const s of matched) {
        s.enabled = nextEnabled;
        s.updatedAt = nowIso;
      }
    }
    saveDb();
    addAudit({
      ...auditActor(req),
      action: `server.bulk_filter_${f.action}`,
      target: `${matched.length} external node(s)`,
      objectType: "server",
      objectId: "filter",
      detail: `Action=${f.action}, matched=${matched.length}`,
      outcome: f.action === "delete" ? "warning" : "success"
    });
  }
  res.json({
    dryRun: Boolean(f.dryRun),
    matchedCount: matched.length,
    sample: matched.slice(0, 8).map((m) => ({ id: m.id, name: m.name, country: m.country, latencyMs: m.latencyMs }))
  });
});
app.patch("/api/servers/:id/tags", (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canImportNodes")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432." });
    return;
  }
  const parsed = z.object({ tags: z.array(z.string().trim().min(1).max(24)).max(12) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u0432\u0435\u0440\u043D\u044B\u0439 \u0444\u043E\u0440\u043C\u0430\u0442 \u0442\u0435\u0433\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv || !canAdminAccessServer(actor, srv.id)) {
    res.status(404).json({ error: "\u0421\u0435\u0440\u0432\u0435\u0440 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D." });
    return;
  }
  srv.tags = Array.from(new Set(parsed.data.tags.map((t) => t.trim())));
  srv.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});
app.post("/api/tools/probe", async (req, res) => {
  const parsed = z.object({
    host: z.string().trim().min(1).max(255),
    port: z.number().int().min(1).max(65535)
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u0423\u043A\u0430\u0436\u0438\u0442\u0435 \u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 \u0445\u043E\u0441\u0442 \u0438 \u043F\u043E\u0440\u0442 (1\u201365535)." });
    return;
  }
  const safety = validateWebhookUrl(`http://${parsed.data.host}:${parsed.data.port}`);
  if (!safety.ok) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u043B\u043E\u043A\u0430\u043B\u044C\u043D\u044B\u0445 \u0438 \u043F\u0440\u0438\u0432\u0430\u0442\u043D\u044B\u0445 \u0430\u0434\u0440\u0435\u0441\u043E\u0432 \u0437\u0430\u043F\u0440\u0435\u0449\u0435\u043D\u0430." });
    return;
  }
  const tcp = await probeTcpPort(parsed.data.host, parsed.data.port, 3500);
  res.json({ host: parsed.data.host, port: parsed.data.port, ...tcp });
});
var bulkImportUsersSchema = z.object({
  rawText: z.string().min(1).max(5e4),
  defaultTrafficLimitGb: z.number().min(0).max(1e5).nullable().optional(),
  defaultDurationDays: z.number().int().min(1).max(3650).nullable().optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional(),
  onHold: z.boolean().optional()
});
app.post("/api/users/import", (req, res) => {
  const actor = req.adminAccount;
  const parsed = bulkImportUsersSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u0444\u043E\u0440\u043C\u0430\u0442 \u0441\u043F\u0438\u0441\u043A\u0430 \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u0435\u0439." });
    return;
  }
  const db = loadDb();
  const { rows, errors } = parseBulkUsersInput(parsed.data.rawText, {
    trafficLimitGb: parsed.data.defaultTrafficLimitGb && parsed.data.defaultTrafficLimitGb > 0 ? parsed.data.defaultTrafficLimitGb : null,
    durationDays: parsed.data.defaultDurationDays ?? 30
  });
  const serverIds = parsed.data.serverIds && parsed.data.serverIds.length > 0 ? parsed.data.serverIds.filter((id) => db.servers.some((s) => s.id === id)) : db.servers.filter((s) => s.enabled).map((s) => s.id);
  const proto = parsed.data.protocol || "vless-reality";
  const now = /* @__PURE__ */ new Date();
  const nowIso = now.toISOString();
  const baseUrl = resolvePublicBaseUrl(req);
  const created = [];
  for (const row of rows.slice(0, 100)) {
    const suffix = crypto8.randomBytes(2).toString("hex");
    const finalName = db.users.some((u) => u.name.toLowerCase() === row.name.toLowerCase()) ? `${row.name}-${suffix}`.slice(0, 40) : row.name;
    const expiresAt = !parsed.data.onHold && row.durationDays ? new Date(now.getTime() + row.durationDays * 86400 * 1e3).toISOString().slice(0, 10) : null;
    const user = {
      id: crypto8.randomUUID(),
      name: finalName,
      uuid: crypto8.randomUUID(),
      subToken: crypto8.randomBytes(18).toString("base64url"),
      enabled: true,
      trafficLimitGb: row.trafficLimitGb,
      uploadBytes: 0,
      downloadBytes: 0,
      expiresAt,
      notes: row.notes,
      ownerAdminId: actor.id,
      allowedServerIds: serverIds,
      protocol: proto,
      ssPassword: generateShadowsocks2022Key("2022-blake3-aes-256-gcm"),
      hy2Password: generateHysteriaPassword(18),
      trojanPassword: generateTrojanPassword(20),
      maxDevices: null,
      onHold: Boolean(parsed.data.onHold),
      onHoldDays: parsed.data.onHold ? row.durationDays ?? 30 : null,
      trafficResetStrategy: "no_reset",
      lastTrafficResetAt: nowIso,
      squadIds: [],
      createdAt: nowIso,
      updatedAt: nowIso,
      lastSeenAt: null,
      disabledReason: null
    };
    db.users.unshift(user);
    getOrCreateSubscription(user);
    created.push({ name: finalName, subscriptionUrl: `${baseUrl}/api/sub/${user.subToken}` });
  }
  if (created.length > 0) {
    saveDb();
    syncAffectedServers(serverIds, req);
    addAudit({
      ...auditActor(req),
      action: "user.bulk_imported",
      target: `${created.length} user(s)`,
      objectType: "user",
      objectId: "bulk-import",
      detail: `Imported ${created.length} user(s), errors=${errors.length}`,
      outcome: "success"
    });
    void dispatchWebhooks(
      "user.created",
      `\u041C\u0430\u0441\u0441\u043E\u0432\u044B\u0439 \u0438\u043C\u043F\u043E\u0440\u0442: \u0441\u043E\u0437\u0434\u0430\u043D\u043E ${created.length} \u043A\u043B\u0438\u0435\u043D\u0442\u043E\u0432 (${req.adminAccount.username})`,
      { count: created.length, errors: errors.length }
    );
  }
  res.status(201).json({ created, errors });
});
app.post("/api/automation/run", requireOwner, async (req, res) => {
  const db = loadDb();
  const cfg = db.settings.automation || {
    expiringWarningDays: 7,
    trafficAlertPercent: 85,
    autoDisableUnreachableNodes: false,
    lastRunAt: null
  };
  const syncRes = runTrafficSyncAndEnforcement(req.adminAccount.username, getClientIp(req));
  const now = /* @__PURE__ */ new Date();
  const warnMs = cfg.expiringWarningDays * 86400 * 1e3;
  let expiringSoonCount = 0;
  let highTrafficUsersCount = 0;
  for (const u of db.users) {
    if (!u.enabled) continue;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime() && target - now.getTime() <= warnMs) {
        expiringSoonCount += 1;
      }
    }
    if (u.trafficLimitGb && u.trafficLimitGb > 0) {
      const pct = (u.uploadBytes + u.downloadBytes) / (u.trafficLimitGb * 1024 ** 3) * 100;
      if (pct >= cfg.trafficAlertPercent) highTrafficUsersCount += 1;
    }
  }
  const unreachableExternal = db.servers.filter(
    (s) => s.nodeMode === "external" && s.enabled && s.healthStatus === "unreachable"
  );
  let autoDisabledServersCount = 0;
  if (cfg.autoDisableUnreachableNodes && unreachableExternal.length > 0) {
    for (const s of unreachableExternal) {
      s.enabled = false;
      s.updatedAt = now.toISOString();
      autoDisabledServersCount += 1;
    }
  }
  db.settings.automation = { ...cfg, lastRunAt: now.toISOString() };
  saveDb();
  let webhooksQueued = 0;
  if (syncRes.disabledUsers.length > 0) {
    webhooksQueued += await dispatchWebhooks(
      "user.expired",
      `\u0410\u0432\u0442\u043E\u043C\u0430\u0442\u0438\u0447\u0435\u0441\u043A\u0438 \u043E\u0442\u043A\u043B\u044E\u0447\u0435\u043D\u043E \u043F\u043E\u043B\u044C\u0437\u043E\u0432\u0430\u0442\u0435\u043B\u0435\u0439: ${syncRes.disabledUsers.length}`
    );
  }
  if (unreachableExternal.length > 0) {
    webhooksQueued += await dispatchWebhooks(
      "server.down",
      `\u041D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B\u0445 \u0443\u0437\u043B\u043E\u0432: ${unreachableExternal.length} (\u043E\u0442\u043A\u043B\u044E\u0447\u0435\u043D\u043E \u0430\u0432\u0442\u043E\u043C\u0430\u0442\u0438\u0447\u0435\u0441\u043A\u0438: ${autoDisabledServersCount})`
    );
  }
  const result = {
    ranAt: now.toISOString(),
    disabledUsers: syncRes.disabledUsers.length,
    resetUsers: syncRes.resetUsers.length,
    expiringSoonCount,
    highTrafficUsersCount,
    unreachableServersCount: unreachableExternal.length,
    autoDisabledServersCount,
    webhooksQueued
  };
  res.json(result);
});
app.get("/api/export/bundle", requireOwner, (_req, res) => {
  const db = loadDb();
  res.json({
    version: "1.5",
    exportedAt: (/* @__PURE__ */ new Date()).toISOString(),
    plans: db.plans || [],
    announcements: db.announcements || [],
    subProfiles: db.subProfiles || [],
    branding: db.settings.branding || null,
    subProfileTitle: db.settings.subProfileTitle,
    subSupportUrl: db.settings.subSupportUrl,
    subAnnounceText: db.settings.subAnnounceText,
    welcomeMessageTemplate: db.settings.welcomeMessageTemplate || ""
  });
});
app.post("/api/import/bundle", requireOwner, (req, res) => {
  const body = req.body;
  if (!body || typeof body !== "object") {
    res.status(400).json({ error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0439 JSON-\u0441\u043D\u0438\u043C\u043E\u043A." });
    return;
  }
  const db = loadDb();
  let importedPlans = 0;
  let importedAnnouncements = 0;
  let importedProfiles = 0;
  if (Array.isArray(body.plans)) {
    if (!Array.isArray(db.plans)) db.plans = [];
    for (const raw of body.plans.slice(0, 50)) {
      const parsed = planSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.plans.unshift({
        id: `plan-${crypto8.randomBytes(6).toString("hex")}`,
        name: parsed.data.name,
        description: parsed.data.description || "",
        trafficLimitGb: parsed.data.trafficLimitGb ?? null,
        durationDays: parsed.data.durationDays ?? null,
        maxDevices: parsed.data.maxDevices ?? null,
        onHold: Boolean(parsed.data.onHold),
        trafficResetStrategy: parsed.data.trafficResetStrategy || "no_reset",
        protocol: parsed.data.protocol || "vless-reality",
        serverIds: [],
        createdAt: (/* @__PURE__ */ new Date()).toISOString(),
        updatedAt: (/* @__PURE__ */ new Date()).toISOString()
      });
      importedPlans += 1;
    }
  }
  if (Array.isArray(body.announcements)) {
    if (!Array.isArray(db.announcements)) db.announcements = [];
    for (const raw of body.announcements.slice(0, 30)) {
      const parsed = announcementSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.announcements.unshift({
        id: `ann-${crypto8.randomBytes(6).toString("hex")}`,
        title: parsed.data.title,
        message: parsed.data.message,
        target: parsed.data.target || "all",
        linkUrl: parsed.data.linkUrl || "",
        pinned: Boolean(parsed.data.pinned),
        enabled: parsed.data.enabled ?? true,
        expiresAt: parsed.data.expiresAt ?? null,
        createdAt: (/* @__PURE__ */ new Date()).toISOString(),
        updatedAt: (/* @__PURE__ */ new Date()).toISOString()
      });
      importedAnnouncements += 1;
    }
  }
  if (Array.isArray(body.subProfiles)) {
    if (!Array.isArray(db.subProfiles)) db.subProfiles = [];
    for (const raw of body.subProfiles.slice(0, 30)) {
      const parsed = subProfileSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.subProfiles.unshift({
        id: `prof-${crypto8.randomBytes(6).toString("hex")}`,
        name: parsed.data.name,
        description: parsed.data.description || "",
        protocols: parsed.data.protocols || [],
        countries: parsed.data.countries || [],
        includeTags: parsed.data.includeTags || [],
        maxLatencyMs: parsed.data.maxLatencyMs ?? null,
        sortByPing: Boolean(parsed.data.sortByPing),
        hideUnreachable: parsed.data.hideUnreachable ?? true,
        maxNodes: parsed.data.maxNodes ?? null,
        remarkTemplate: parsed.data.remarkTemplate || "",
        createdAt: (/* @__PURE__ */ new Date()).toISOString(),
        updatedAt: (/* @__PURE__ */ new Date()).toISOString()
      });
      importedProfiles += 1;
    }
  }
  saveDb();
  res.json({ ok: true, importedPlans, importedAnnouncements, importedProfiles });
});
app.post("/api/servers/health-check-all", async (req, res) => {
  const actor = req.adminAccount;
  if (!hasAdminPermission(actor, "canSyncServers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043C\u0430\u0441\u0441\u043E\u0432\u043E\u0439 \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const targets = db.servers.filter((s) => s.enabled && canAdminAccessServer(actor, s.id));
  const prevHealth = new Map(targets.map((s) => [s.id, s.healthStatus]));
  const batchSize = 6;
  for (let i = 0; i < targets.length; i += batchSize) {
    const batch = targets.slice(i, i + batchSize);
    await Promise.all(batch.map((srv) => runServerHealthCheck(srv)));
  }
  let healthy = 0;
  let degraded = 0;
  let unreachable = 0;
  const newlyDown = [];
  const newlyRecovered = [];
  for (const s of targets) {
    const before = prevHealth.get(s.id);
    if (s.healthStatus === "healthy") {
      healthy++;
      if (before === "unreachable") newlyRecovered.push(s.name);
    } else if (s.healthStatus === "degraded") degraded++;
    else if (s.healthStatus === "unreachable") {
      unreachable++;
      if (before && before !== "unreachable") newlyDown.push(s.name);
    }
  }
  if (newlyDown.length > 0) {
    void dispatchWebhooks(
      "server.down",
      `\u041D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B \u0443\u0437\u043B\u044B (${newlyDown.length}): ${newlyDown.slice(0, 5).join(", ")}`,
      { servers: newlyDown }
    );
  }
  if (newlyRecovered.length > 0) {
    void dispatchWebhooks(
      "server.recovered",
      `\u0412\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u0438\u043B\u0438\u0441\u044C \u0443\u0437\u043B\u044B (${newlyRecovered.length}): ${newlyRecovered.slice(0, 5).join(", ")}`,
      { servers: newlyRecovered }
    );
  }
  addAudit({
    ...auditActor(req),
    action: "server.health_check_all",
    target: `${targets.length} server(s)`,
    objectType: "server",
    objectId: "bulk",
    detail: `Checked ${targets.length}: healthy=${healthy}, degraded=${degraded}, unreachable=${unreachable}`,
    outcome: unreachable > 0 ? "warning" : "success"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    checked: targets.length,
    healthy,
    degraded,
    unreachable,
    servers: targets.map((s) => toSafeServer(s, baseUrl))
  });
});
app.post("/api/servers/:id/health-check", async (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount, srv.id)) {
    res.status(403).json({ error: "Not allowed to inspect this server." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canSyncServers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432." });
    return;
  }
  const beforeStatus = srv.healthStatus;
  await runServerHealthCheck(srv);
  if (beforeStatus !== "unreachable" && srv.healthStatus === "unreachable") {
    void dispatchWebhooks("server.down", `\u0421\u0435\u0440\u0432\u0435\u0440 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D: ${srv.name} (${srv.country})`, {
      serverId: srv.id,
      name: srv.name
    });
  } else if (beforeStatus === "unreachable" && srv.healthStatus === "healthy") {
    void dispatchWebhooks("server.recovered", `\u0421\u0435\u0440\u0432\u0435\u0440 \u0432\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u0438\u043B\u0441\u044F: ${srv.name} (${srv.country})`, {
      serverId: srv.id,
      name: srv.name,
      latencyMs: srv.latencyMs
    });
  }
  const cpuTxt = srv.cpuPercent !== null ? `${srv.cpuPercent}%` : "n/a";
  const ramTxt = srv.ramPercent !== null ? `${srv.ramPercent}%` : "n/a";
  const pingTxt = srv.latencyMs !== null ? `${srv.latencyMs}ms` : "n/a";
  addAudit({
    ...auditActor(req),
    action: "server.health_check",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: `Status: ${srv.healthStatus} \xB7 source=${srv.metricsSource} \xB7 CPU ${cpuTxt} \xB7 RAM ${ramTxt} \xB7 ping ${pingTxt}`,
    outcome: srv.healthStatus === "healthy" ? "success" : "warning"
  });
  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});
app.post("/api/servers/:id/sync", (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount, srv.id)) {
    res.status(403).json({ error: "Not allowed to sync this server." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canSyncServers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432." });
    return;
  }
  const actor = auditActor(req);
  const result = syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json({ ...result, server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});
app.post("/api/servers/:id/rotate-keys", requireOwner, (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  const kp = generateRealityKeypair();
  const sid = generateShortId(8);
  srv.publicKey = kp.publicKey;
  srv.privateKeyEncrypted = encryptSecret(kp.privateKey);
  srv.shortIds = [sid];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  srv.realityKeyRotatedAt = nowIso;
  srv.realityKeyExpiresAt = new Date(Date.now() + 90 * 86400 * 1e3).toISOString();
  srv.updatedAt = nowIso;
  if (srv.isPrimary) {
    db.settings.publicKey = kp.publicKey;
    db.settings.privateKey = kp.privateKey;
    db.settings.shortIds = [sid];
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "server.keypair_rotated",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: `Rotated encrypted X25519 keypair (${kp.method}) and shortId ${sid}`,
    outcome: "warning"
  });
  res.json({ method: kp.method, server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});
app.get("/api/servers/:id/share", async (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount, srv.id)) {
    res.status(403).json({ error: "Not allowed to view this server subscription." });
    return;
  }
  const share = await buildServerSharePayload(srv, resolvePublicBaseUrl(req));
  res.json(share);
});
app.post("/api/servers/:id/share/rotate", requireOwner, async (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  rotateServerShareCredentials(srv);
  const actor = auditActor(req);
  syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  addAudit({
    ...actor,
    action: "server.share_rotated",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: "Rotated server subscription token and client keys (old link disabled)",
    outcome: "warning"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    server: toSafeServer(srv, baseUrl),
    share: await buildServerSharePayload(srv, baseUrl)
  });
});
app.patch("/api/servers/:id/share", requireOwner, async (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  const enabledVal = typeof req.body?.enabled === "boolean" ? req.body.enabled : null;
  if (enabledVal === null) {
    res.status(400).json({ error: 'Boolean "enabled" field is required.' });
    return;
  }
  srv.shareEnabled = enabledVal;
  srv.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  const actor = auditActor(req);
  syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  addAudit({
    ...actor,
    action: "server.share_toggled",
    target: srv.name,
    objectType: "server",
    objectId: srv.id,
    detail: enabledVal ? "Enabled server subscription link" : "Disabled server subscription link",
    outcome: "success"
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    server: toSafeServer(srv, baseUrl),
    share: await buildServerSharePayload(srv, baseUrl)
  });
});
app.get("/api/servers/:id/hysteria-config", (req, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: "Server not found" });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount, srv.id)) {
    res.status(403).json({ error: "Not allowed to inspect this server config." });
    return;
  }
  const now = /* @__PURE__ */ new Date();
  const users = db.users.filter((u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now)).map((u) => ({ name: u.name, password: u.hy2Password }));
  if (srv.shareEnabled !== false) {
    const shareClient = getServerShareClient(srv);
    users.push({ name: shareClient.name, password: shareClient.hy2Password });
  }
  const yaml = buildHysteria2ServerYaml({
    port: srv.hy2Port || 8443,
    sni: srv.hy2Sni || srv.sni,
    obfsPassword: srv.hy2ObfsPasswordEncrypted ? decryptSecret(srv.hy2ObfsPasswordEncrypted) : "",
    users
  });
  res.json({ serverId: srv.id, serverName: srv.name, hysteria2Yaml: yaml });
});
app.post("/api/diagnostics/links", async (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const baseUrl = resolvePublicBaseUrl(req);
  const items = [];
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  await Promise.all(
    visibleServers.map(async (srv) => {
      const target = serverToSubTarget(srv);
      const shareClient = getServerShareClient(srv);
      const allLinks = buildAllProtocolLinks(shareClient, [target]);
      const clashYaml = buildClashYaml(shareClient, [target]);
      let singboxValid = false;
      try {
        const parsed = JSON.parse(buildSingboxJson(shareClient, [target]));
        singboxValid = Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0;
      } catch {
        singboxValid = false;
      }
      const tcp = srv.enabled ? await probeTcpPort(srv.address, srv.port, 1800) : { reachable: false, latencyMs: null, error: "\u0421\u0435\u0440\u0432\u0435\u0440 \u0432\u044B\u043A\u043B\u044E\u0447\u0435\u043D" };
      const serverSubUrl = `${baseUrl}/api/sub/server/${srv.shareToken}`;
      items.push({
        id: `srv-sub-${srv.id}`,
        kind: "server",
        title: `\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430 \u0441\u0435\u0440\u0432\u0435\u0440\u0430 \xB7 ${srv.name}`,
        url: serverSubUrl,
        ok: srv.enabled && srv.shareEnabled !== false && allLinks.length > 0 && clashYaml.includes("proxies:") && singboxValid,
        statusText: !srv.enabled ? "\u0441\u0435\u0440\u0432\u0435\u0440 \u0432\u044B\u043A\u043B." : srv.shareEnabled === false ? "\u0441\u0441\u044B\u043B\u043A\u0430 \u0432\u044B\u043A\u043B." : `${allLinks.length} \u043F\u0440\u043E\u0442\u043E\u043A\u043E\u043B(\u0430)`,
        latencyMs: tcp.latencyMs,
        detail: tcp.reachable ? `TCP ${srv.address}:${srv.port} \u0434\u043E\u0441\u0442\u0443\u043F\u0435\u043D (${tcp.latencyMs} \u043C\u0441)` : tcp.error || `\u041F\u043E\u0440\u0442 ${srv.port} \u043D\u0435 \u043E\u0442\u0432\u0435\u0442\u0438\u043B`
      });
      const vlessLink = allLinks.find((l) => l.protocol === "vless-reality")?.link || "";
      items.push({
        id: `srv-vless-${srv.id}`,
        kind: "protocol",
        title: `VLESS-Reality \xB7 ${srv.name}`,
        url: `${srv.address}:${srv.port}`,
        ok: vlessLink.startsWith("vless://") && vlessLink.includes("security=reality") && vlessLink.includes("pbk="),
        statusText: vlessLink.startsWith("vless://") ? "URI \u0432\u0430\u043B\u0438\u0434\u0435\u043D" : "\u043E\u0448\u0438\u0431\u043A\u0430 URI",
        latencyMs: tcp.latencyMs,
        detail: `SNI ${srv.sni} \xB7 Clash/sing-box: ${clashYaml.includes("type: vless") && singboxValid ? "OK" : "\u043E\u0448\u0438\u0431\u043A\u0430"}`
      });
      if (srv.vmessEnabled) {
        const vmessLink = allLinks.find((l) => l.protocol === "vmess")?.link || "";
        items.push({
          id: `srv-vmess-${srv.id}`,
          kind: "protocol",
          title: `VMess \xB7 ${srv.name}`,
          url: `${srv.address}:${srv.vmessPort || 10086}`,
          ok: vmessLink.startsWith("vmess://") && clashYaml.includes("type: vmess"),
          statusText: vmessLink.startsWith("vmess://") ? "URI \u0432\u0430\u043B\u0438\u0434\u0435\u043D" : "\u043E\u0448\u0438\u0431\u043A\u0430 URI",
          latencyMs: tcp.latencyMs,
          detail: `${(srv.vmessNetwork || "ws").toUpperCase()}${srv.vmessTls ? " + TLS" : ""} \xB7 path ${srv.vmessPath || "/vmess"}`
        });
      }
      if (srv.trojanEnabled) {
        const trojanLink = allLinks.find((l) => l.protocol === "trojan")?.link || "";
        items.push({
          id: `srv-trojan-${srv.id}`,
          kind: "protocol",
          title: `Trojan \xB7 ${srv.name}`,
          url: `${srv.address}:${srv.trojanPort || 8444}`,
          ok: trojanLink.startsWith("trojan://") && clashYaml.includes("type: trojan"),
          statusText: trojanLink.startsWith("trojan://") ? "URI \u0432\u0430\u043B\u0438\u0434\u0435\u043D" : "\u043E\u0448\u0438\u0431\u043A\u0430 URI",
          latencyMs: tcp.latencyMs,
          detail: `TLS \xB7 SNI ${srv.trojanSni || srv.sni}`
        });
      }
    })
  );
  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u)).slice(0, 20);
  for (const user of visibleUsers) {
    const sub = getOrCreateSubscription(user);
    const eligible = isUserEligibleForConfig(user);
    const assignedCount = db.servers.filter((s) => s.enabled && user.allowedServerIds.includes(s.id)).length;
    const url = `${baseUrl}/api/sub/${user.subToken}`;
    const ok = !sub.revoked && eligible && assignedCount > 0;
    items.push({
      id: `usr-sub-${user.id}`,
      kind: "user",
      title: `\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430 \xB7 ${user.name}`,
      url,
      ok,
      statusText: sub.revoked ? "\u043E\u0442\u043E\u0437\u0432\u0430\u043D\u0430" : !eligible ? getUserStatus(user) : assignedCount === 0 ? "\u043D\u0435\u0442 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432" : `${assignedCount} \u0441\u0435\u0440\u0432.`,
      detail: user.maxDevices ? `\u0423\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u0430: ${(sub.devices || []).length} / ${user.maxDevices}` : `\u0417\u0430\u043F\u0440\u043E\u0441\u043E\u0432: ${sub.fetchCount}`
    });
  }
  const okCount = items.filter((i) => i.ok).length;
  res.json({
    checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
    totalChecks: items.length,
    okCount,
    warningCount: items.length - okCount,
    items
  });
});
app.get("/api/users", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
  const statusFilter = typeof req.query.status === "string" ? req.query.status : "all";
  const baseUrl = resolvePublicBaseUrl(req);
  let list = db.users.filter((u) => canAdminAccessUser(actor, u)).map((u) => serializeUserWithStatus(u, baseUrl));
  if (statusFilter !== "all") {
    list = list.filter((u) => u.status === statusFilter);
  }
  if (q) {
    list = list.filter(
      (u) => u.name.toLowerCase().includes(q) || u.uuid.toLowerCase().includes(q) || u.notes.toLowerCase().includes(q) || (u.ownerUsername || "").toLowerCase().includes(q)
    );
  }
  list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json({ users: list });
});
app.post("/api/users", (req, res) => {
  const parsed = createUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid user data" });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount;
  if (db.users.some((u) => u.name.toLowerCase() === parsed.data.name.toLowerCase())) {
    res.status(409).json({ error: `A user named "${parsed.data.name}" already exists.` });
    return;
  }
  const primarySrvForDefault = getPrimaryServer();
  const defaultServers = actor.role === "owner" ? primarySrvForDefault ? [primarySrvForDefault.id] : [] : actor.limits.allowedServerIds.slice(0, 1);
  const allowedServerIds = parsed.data.allowedServerIds && parsed.data.allowedServerIds.length > 0 ? Array.from(new Set(parsed.data.allowedServerIds)) : defaultServers;
  const protocol = parsed.data.protocol || "vless-reality";
  const trafficLimitGb = parsed.data.trafficLimitGb ?? null;
  const ownedUsers = db.users.filter((u) => u.ownerAdminId === actor.id);
  const limitCheck = checkAdminLimitsForUserCreate(
    actor,
    ownedUsers,
    { trafficLimitGb, allowedServerIds, protocol },
    getServerMap(),
    getActiveCountByServer()
  );
  if (!limitCheck.allowed) {
    res.status(403).json({ error: limitCheck.error });
    return;
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const newUser = {
    id: crypto8.randomUUID(),
    name: parsed.data.name,
    uuid: crypto8.randomUUID(),
    subToken: crypto8.randomBytes(18).toString("base64url"),
    enabled: parsed.data.enabled ?? true,
    trafficLimitGb,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: parsed.data.expiresAt ? parsed.data.expiresAt : null,
    notes: parsed.data.notes?.trim() || "",
    ownerAdminId: actor.id,
    allowedServerIds,
    protocol,
    ssPassword: generateShadowsocks2022Key("2022-blake3-aes-256-gcm"),
    hy2Password: generateHysteriaPassword(18),
    trojanPassword: generateTrojanPassword(20),
    maxDevices: parsed.data.maxDevices ?? null,
    onHold: Boolean(parsed.data.onHold),
    onHoldDays: parsed.data.onHold ? parsed.data.onHoldDays ?? 30 : null,
    trafficResetStrategy: parsed.data.trafficResetStrategy || "no_reset",
    lastTrafficResetAt: nowIso,
    squadIds: Array.isArray(parsed.data.squadIds) ? Array.from(new Set(parsed.data.squadIds)) : [],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastSeenAt: null,
    disabledReason: null
  };
  db.users.unshift(newUser);
  getOrCreateSubscription(newUser);
  saveDb();
  syncAffectedServers(allowedServerIds, req);
  appendLog("info", "panel", `Created user ${newUser.name} (${newUser.uuid}) on ${allowedServerIds.length} server(s)`);
  addAudit({
    ...auditActor(req),
    action: "user.created",
    target: newUser.name,
    objectType: "user",
    objectId: newUser.id,
    detail: `Limit: ${newUser.trafficLimitGb ? `${newUser.trafficLimitGb} GB` : "unlimited"} \xB7 Expiry: ${newUser.expiresAt || "never"} \xB7 Servers: ${allowedServerIds.length}`,
    outcome: "success"
  });
  void dispatchWebhooks(
    "user.created",
    `\u041D\u043E\u0432\u044B\u0439 \u043A\u043B\u0438\u0435\u043D\u0442: ${newUser.name} (${newUser.trafficLimitGb ? `${newUser.trafficLimitGb} \u0413\u0411` : "\u0431\u0435\u0437\u043B\u0438\u043C\u0438\u0442"})`,
    { userId: newUser.id, name: newUser.name, protocol: newUser.protocol }
  );
  res.status(201).json({ user: serializeUserWithStatus(newUser, resolvePublicBaseUrl(req)) });
});
app.post("/api/users/bulk", (req, res) => {
  const parsed = bulkUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid bulk request" });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount;
  if (parsed.data.action === "reset_traffic" && !hasAdminPermission(actor, "canResetTraffic")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0431\u0440\u043E\u0441\u0430 \u0442\u0440\u0430\u0444\u0438\u043A\u0430 \u043A\u043B\u0438\u0435\u043D\u0442\u043E\u0432." });
    return;
  }
  if (parsed.data.action === "delete" && !hasAdminPermission(actor, "canDeleteUsers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u0434\u0430\u043B\u0435\u043D\u0438\u044F \u043A\u043B\u0438\u0435\u043D\u0442\u043E\u0432." });
    return;
  }
  const affectedServerIds = [];
  const deletedUserIds = /* @__PURE__ */ new Set();
  let updatedCount = 0;
  let skippedCount = 0;
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  for (const id of parsed.data.userIds) {
    const user = db.users.find((u) => u.id === id);
    if (!user || !canAdminAccessUser(actor, user)) {
      skippedCount++;
      continue;
    }
    if (parsed.data.action === "delete") {
      deletedUserIds.add(user.id);
      affectedServerIds.push(...user.allowedServerIds);
      updatedCount++;
      continue;
    }
    if (parsed.data.action === "disable") {
      user.enabled = false;
      user.disabledReason = "Disabled in bulk action";
    } else if (parsed.data.action === "enable") {
      user.enabled = true;
      user.disabledReason = null;
    } else if (parsed.data.action === "reset_traffic") {
      user.uploadBytes = 0;
      user.downloadBytes = 0;
      user.disabledReason = null;
      for (const sid of user.allowedServerIds) {
        const key = `${user.id}:${sid}`;
        if (db.userServerTraffic[key]) {
          db.userServerTraffic[key] = { uploadBytes: 0, downloadBytes: 0, updatedAt: nowIso };
        }
      }
    } else if (parsed.data.action === "extend_expiry") {
      const days = parsed.data.days || 30;
      const baseMs = user.expiresAt && Date.parse(`${user.expiresAt}T00:00:00Z`) > Date.now() ? Date.parse(`${user.expiresAt}T00:00:00Z`) : Date.now();
      user.expiresAt = new Date(baseMs + days * 86400 * 1e3).toISOString().slice(0, 10);
    }
    user.updatedAt = nowIso;
    affectedServerIds.push(...user.allowedServerIds);
    updatedCount++;
  }
  if (deletedUserIds.size > 0) {
    db.users = db.users.filter((u) => !deletedUserIds.has(u.id));
    db.subscriptions = db.subscriptions.filter((sub) => !deletedUserIds.has(sub.userId));
    for (const key of Object.keys(db.userServerTraffic)) {
      const [uid] = key.split(":");
      if (deletedUserIds.has(uid)) {
        delete db.userServerTraffic[key];
      }
    }
  }
  saveDb();
  if (affectedServerIds.length > 0) syncAffectedServers(affectedServerIds, req);
  addAudit({
    ...auditActor(req),
    action: `users.bulk_${parsed.data.action}`,
    target: `${updatedCount} user(s)`,
    objectType: "user_batch",
    objectId: parsed.data.action,
    detail: `${parsed.data.action === "delete" ? "Deleted" : "Updated"} ${updatedCount}, skipped ${skippedCount}${parsed.data.days ? ` (+${parsed.data.days} days)` : ""}`,
    outcome: updatedCount > 0 ? parsed.data.action === "delete" ? "warning" : "success" : "warning"
  });
  res.json({ ok: true, updatedCount, skippedCount });
});
app.patch("/api/users/:id", (req, res) => {
  const parsed = updateUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid update payload" });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount;
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(actor, user)) {
    res.status(403).json({ error: "You do not have permission to edit this user." });
    return;
  }
  const ownedUsers = db.users.filter((u) => u.ownerAdminId === user.ownerAdminId);
  const limitCheck = checkAdminLimitsForUserUpdate(
    actor,
    ownedUsers,
    user,
    {
      trafficLimitGb: parsed.data.trafficLimitGb,
      allowedServerIds: parsed.data.allowedServerIds,
      protocol: parsed.data.protocol
    },
    getServerMap(),
    getActiveCountByServer(user.id)
  );
  if (!limitCheck.allowed) {
    res.status(403).json({ error: limitCheck.error });
    return;
  }
  if (parsed.data.name && parsed.data.name.toLowerCase() !== user.name.toLowerCase() && db.users.some((u) => u.id !== user.id && u.name.toLowerCase() === parsed.data.name.toLowerCase())) {
    res.status(409).json({ error: `A user named "${parsed.data.name}" already exists.` });
    return;
  }
  const affectedServers = new Set(user.allowedServerIds);
  const changes = [];
  if (parsed.data.name !== void 0 && parsed.data.name !== user.name) {
    changes.push(`renamed ${user.name} -> ${parsed.data.name}`);
    user.name = parsed.data.name;
  }
  if (parsed.data.trafficLimitGb !== void 0) {
    user.trafficLimitGb = parsed.data.trafficLimitGb;
    changes.push(`limit=${user.trafficLimitGb ? `${user.trafficLimitGb}GB` : "unlimited"}`);
  }
  if (parsed.data.expiresAt !== void 0) {
    user.expiresAt = parsed.data.expiresAt ? parsed.data.expiresAt : null;
    changes.push(`expiry=${user.expiresAt || "never"}`);
  }
  if (parsed.data.notes !== void 0) {
    user.notes = parsed.data.notes.trim();
    changes.push("notes updated");
  }
  if (parsed.data.allowedServerIds !== void 0) {
    const nextServers = Array.from(new Set(parsed.data.allowedServerIds));
    for (const sid of nextServers) affectedServers.add(sid);
    user.allowedServerIds = nextServers;
    changes.push(`servers=${nextServers.length}`);
  }
  if (parsed.data.protocol !== void 0) {
    user.protocol = parsed.data.protocol;
    changes.push(`protocol=${user.protocol}`);
  }
  if (parsed.data.maxDevices !== void 0) {
    user.maxDevices = parsed.data.maxDevices;
    changes.push(`maxDevices=${user.maxDevices ?? "unlimited"}`);
  }
  if (parsed.data.onHold !== void 0) {
    user.onHold = parsed.data.onHold;
    if (!user.onHold) user.onHoldDays = null;
    changes.push(user.onHold ? "onHold=true" : "onHold=false");
  }
  if (parsed.data.onHoldDays !== void 0) {
    user.onHoldDays = user.onHold ? parsed.data.onHoldDays : null;
  }
  if (parsed.data.trafficResetStrategy !== void 0) {
    user.trafficResetStrategy = parsed.data.trafficResetStrategy;
    changes.push(`resetStrategy=${user.trafficResetStrategy}`);
  }
  if (parsed.data.squadIds !== void 0) {
    user.squadIds = Array.from(new Set(parsed.data.squadIds));
    changes.push(`squads=${user.squadIds.length}`);
  }
  if (parsed.data.resetTraffic) {
    if (!hasAdminPermission(actor, "canResetTraffic")) {
      res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0431\u0440\u043E\u0441\u0430 \u0442\u0440\u0430\u0444\u0438\u043A\u0430 \u043A\u043B\u0438\u0435\u043D\u0442\u043E\u0432." });
      return;
    }
    user.uploadBytes = 0;
    user.downloadBytes = 0;
    user.disabledReason = null;
    for (const sid of user.allowedServerIds) {
      db.userServerTraffic[`${user.id}:${sid}`] = {
        uploadBytes: 0,
        downloadBytes: 0,
        updatedAt: (/* @__PURE__ */ new Date()).toISOString()
      };
    }
    changes.push("traffic reset");
  }
  if (parsed.data.regenerateUuid) {
    user.uuid = crypto8.randomUUID();
    user.ssPassword = generateShadowsocks2022Key("2022-blake3-aes-256-gcm");
    user.hy2Password = generateHysteriaPassword(18);
    rotateUserSubscriptionToken(user);
    changes.push("UUID, SS/Hy2 keys & subscription rotated");
  }
  if (parsed.data.enabled !== void 0 && parsed.data.enabled !== user.enabled) {
    user.enabled = parsed.data.enabled;
    user.disabledReason = parsed.data.enabled ? null : "Disabled by admin";
    changes.push(parsed.data.enabled ? "enabled" : "disabled");
  }
  user.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  syncAffectedServers(Array.from(affectedServers), req);
  addAudit({
    ...auditActor(req),
    action: "user.updated",
    target: user.name,
    objectType: "user",
    objectId: user.id,
    detail: changes.join(" \xB7 ") || "No changes",
    outcome: "success"
  });
  res.json({ user: serializeUserWithStatus(user, resolvePublicBaseUrl(req)) });
});
app.delete("/api/users/:id", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const idx = db.users.findIndex((u) => u.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  const target = db.users[idx];
  if (!canAdminAccessUser(actor, target)) {
    res.status(403).json({ error: "You do not have permission to delete this user." });
    return;
  }
  if (!hasAdminPermission(actor, "canDeleteUsers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u0434\u0430\u043B\u0435\u043D\u0438\u044F \u043A\u043B\u0438\u0435\u043D\u0442\u043E\u0432." });
    return;
  }
  const affectedServers = [...target.allowedServerIds];
  db.users.splice(idx, 1);
  db.subscriptions = db.subscriptions.filter((s) => s.userId !== target.id);
  for (const key of Object.keys(db.userServerTraffic)) {
    if (key.startsWith(`${target.id}:`)) {
      delete db.userServerTraffic[key];
    }
  }
  saveDb();
  syncAffectedServers(affectedServers, req);
  appendLog("info", "panel", `Cascade deleted user ${target.name} from ${affectedServers.length} server(s) and revoked subscription`);
  addAudit({
    ...auditActor(req),
    action: "user.deleted",
    target: target.name,
    objectType: "user",
    objectId: target.id,
    detail: `Removed client UUID ${target.uuid} from ${affectedServers.length} server(s) and revoked subscription`,
    outcome: "warning"
  });
  res.json({ ok: true, id: target.id, syncedServers: affectedServers.length });
});
app.get("/api/users/:id/config", async (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount, user)) {
    res.status(403).json({ error: "You do not have permission to view this user config." });
    return;
  }
  const assignedTargets = db.servers.filter((s) => s.enabled && user.allowedServerIds.includes(s.id)).map(serverToSubTarget);
  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const tpl = happMeta.remarkTemplate;
  const vlessLinks = buildUserVlessLinks(user, assignedTargets, tpl);
  const vmessLinks = buildUserVmessLinks(user, assignedTargets, tpl);
  const trojanLinks = buildUserTrojanLinks(user, assignedTargets, tpl);
  const ssLinks = buildUserShadowsocksLinks(user, assignedTargets, tpl);
  const hy2Links = buildUserHysteria2Links(user, assignedTargets, tpl);
  const allLinks = buildAllProtocolLinks(user, assignedTargets, tpl);
  const primaryServer = db.servers.find((s) => s.enabled && user.allowedServerIds.includes(s.id)) || getPrimaryServer();
  const primaryTarget = assignedTargets[0] || (primaryServer ? serverToSubTarget(primaryServer) : null);
  const primaryLink = vlessLinks[0]?.link || vmessLinks[0]?.link || trojanLinks[0]?.link || ssLinks[0]?.link || hy2Links[0]?.link || allLinks[0]?.link || "";
  const sub = getOrCreateSubscription(user);
  const subscriptionUrl = `${baseUrl}/api/sub/${user.subToken}`;
  const subPageUrl = `${baseUrl}/sub/${user.subToken}`;
  const happDeepLink = buildHappAddDeepLink(`${subscriptionUrl}?format=happ`);
  const happRoutingDeepLink = buildHappRoutingDeepLink(happMeta.routingPreset);
  const happSubscriptionText = buildHappSubscriptionBody(user, assignedTargets, happMeta);
  const hy2Users = primaryServer ? db.users.filter((u) => u.allowedServerIds.includes(primaryServer.id) && isUserEligibleForConfig(u)).map((u) => ({ name: u.name, password: u.hy2Password })) : [];
  const hysteria2ServerYaml = primaryTarget ? buildHysteria2ServerYaml({
    port: primaryTarget.hy2Port,
    sni: primaryTarget.hy2Sni || primaryTarget.sni,
    obfsPassword: primaryTarget.hy2ObfsPassword,
    users: hy2Users
  }) : "# \u0414\u043E\u0431\u0430\u0432\u044C\u0442\u0435 \u0445\u043E\u0442\u044F \u0431\u044B \u043E\u0434\u0438\u043D \u0441\u0435\u0440\u0432\u0435\u0440 \u0441 Hysteria2";
  const [qrDataUrl, happQrDataUrl] = await Promise.all([
    QRCode.toDataURL(primaryLink || subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: "#0f172a", light: "#f8fafc" },
      errorCorrectionLevel: "M"
    }),
    QRCode.toDataURL(subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: "#0f172a", light: "#f8fafc" },
      errorCorrectionLevel: "M"
    })
  ]);
  res.json({
    userId: user.id,
    name: user.name,
    uuid: user.uuid,
    ssPassword: user.ssPassword,
    hy2Password: user.hy2Password,
    trojanPassword: user.trojanPassword || "",
    maxDevices: user.maxDevices ?? null,
    onHold: Boolean(user.onHold),
    onHoldDays: user.onHoldDays ?? null,
    trafficResetStrategy: user.trafficResetStrategy || "no_reset",
    vlessLink: primaryLink,
    vlessLinks,
    vmessLinks,
    trojanLinks,
    ssLinks,
    hy2Links,
    allLinks,
    subscriptionUrl,
    subPageUrl,
    happDeepLink,
    happRoutingDeepLink,
    happSubscriptionText,
    subscriptionRevoked: sub.revoked,
    clashYaml: buildClashYaml(user, assignedTargets, tpl),
    singboxJson: buildSingboxJson(user, assignedTargets, tpl),
    hysteria2ServerYaml,
    qrDataUrl,
    happQrDataUrl,
    eligible: isUserEligibleForConfig(user),
    status: getUserStatus(user),
    params: {
      address: primaryTarget?.address || "",
      port: primaryTarget?.port || 443,
      security: "reality",
      pbk: primaryTarget?.publicKey || "",
      sid: primaryTarget?.shortIds[0] || "",
      sni: primaryTarget?.sni || "",
      fp: primaryTarget?.fingerprint || "chrome",
      flow: primaryTarget?.flow ?? "xtls-rprx-vision",
      type: primaryTarget?.networkType || "tcp"
    }
  });
});
app.get("/api/subscriptions", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const baseUrl = resolvePublicBaseUrl(req);
  const list = db.users.filter((u) => canAdminAccessUser(actor, u)).map((u) => {
    const sub = getOrCreateSubscription(u);
    return toSubscriptionInfo(sub, u, baseUrl);
  });
  res.json({ subscriptions: list });
});
app.post("/api/users/:id/subscription/rotate", (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount, user)) {
    res.status(403).json({ error: "You do not have permission to rotate this subscription." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canManageSubscriptions")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0430\u043C\u0438." });
    return;
  }
  const nextSub = rotateUserSubscriptionToken(user);
  addAudit({
    ...auditActor(req),
    action: "subscription.rotated",
    target: user.name,
    objectType: "subscription",
    objectId: nextSub.id,
    detail: "Rotated subscription token (old URL invalidated)",
    outcome: "warning"
  });
  res.json({ subscription: toSubscriptionInfo(nextSub, user, resolvePublicBaseUrl(req)) });
});
app.delete("/api/users/:id/subscription", (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount, user)) {
    res.status(403).json({ error: "You do not have permission to revoke this subscription." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canManageSubscriptions")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043E\u0442\u0437\u044B\u0432\u0430 \u043F\u043E\u0434\u043F\u0438\u0441\u043E\u043A." });
    return;
  }
  const sub = revokeUserSubscriptionToken(user);
  addAudit({
    ...auditActor(req),
    action: "subscription.revoked",
    target: user.name,
    objectType: "subscription",
    objectId: sub.id,
    detail: "Revoked subscription token; client can no longer fetch configs",
    outcome: "warning"
  });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});
app.delete("/api/users/:id/devices/:deviceId", (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount, user)) {
    res.status(403).json({ error: "You do not have permission to manage devices for this user." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canManageSubscriptions")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u0443\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432\u0430\u043C\u0438." });
    return;
  }
  const { removed, sub } = removeSubscriptionDevice(user, req.params.deviceId);
  if (!removed) {
    res.status(404).json({ error: "Device not found" });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: "subscription.device_removed",
    target: user.name,
    objectType: "subscription",
    objectId: sub.id,
    detail: `Removed bound device ${req.params.deviceId}`,
    outcome: "success"
  });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});
app.post("/api/users/:id/devices/reset", (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: "User not found" });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount, user)) {
    res.status(403).json({ error: "You do not have permission to reset devices for this user." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canManageSubscriptions")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0431\u0440\u043E\u0441\u0430 \u0443\u0441\u0442\u0440\u043E\u0439\u0441\u0442\u0432." });
    return;
  }
  const { clearedCount, sub } = resetSubscriptionDevices(user);
  addAudit({
    ...auditActor(req),
    action: "subscription.devices_reset",
    target: user.name,
    objectType: "subscription",
    objectId: sub.id,
    detail: `Reset ${clearedCount} bound device(s) for subscription`,
    outcome: "warning"
  });
  res.json({ ok: true, clearedCount, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});
app.post("/api/users/reset-due-traffic", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canResetTraffic")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0441\u0431\u0440\u043E\u0441\u0430 \u0442\u0440\u0430\u0444\u0438\u043A\u0430." });
    return;
  }
  const resetUsers = applyScheduledTrafficResets(/* @__PURE__ */ new Date(), getClientIp(req));
  res.json({ ok: true, resetCount: resetUsers.length, resetUsers });
});
app.get("/api/squads", (_req, res) => {
  const db = loadDb();
  const list = (db.squads || []).map((sq) => ({
    ...sq,
    memberCount: db.users.filter((u) => Array.isArray(u.squadIds) && u.squadIds.includes(sq.id)).length
  }));
  res.json({ squads: list });
});
app.post("/api/squads", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canManageSquads")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u0433\u0440\u0443\u043F\u043F\u0430\u043C\u0438 (Squads)." });
    return;
  }
  const parsed = squadSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid squad payload" });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const squad = {
    id: `sq-${crypto8.randomBytes(6).toString("hex")}`,
    name: parsed.data.name,
    description: parsed.data.description || "",
    serverIds: Array.from(new Set(parsed.data.serverIds)),
    protocols: Array.from(new Set(parsed.data.protocols)),
    defaultTrafficLimitGb: parsed.data.defaultTrafficLimitGb ?? null,
    defaultMaxDevices: parsed.data.defaultMaxDevices ?? null,
    defaultResetStrategy: parsed.data.defaultResetStrategy || "no_reset",
    defaultOnHoldDays: parsed.data.defaultOnHoldDays ?? null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  db.squads.push(squad);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "squad.created",
    target: squad.name,
    objectType: "squad",
    objectId: squad.id,
    detail: `Servers: ${squad.serverIds.length} \xB7 Protocols: ${squad.protocols.join(",")}`,
    outcome: "success"
  });
  res.status(201).json({ squad: { ...squad, memberCount: 0 } });
});
app.patch("/api/squads/:id", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canManageSquads")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u0433\u0440\u0443\u043F\u043F\u0430\u043C\u0438 (Squads)." });
    return;
  }
  const parsed = squadSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid squad update" });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const sq = db.squads.find((item) => item.id === req.params.id);
  if (!sq) {
    res.status(404).json({ error: "Squad not found" });
    return;
  }
  const d = parsed.data;
  if (d.name !== void 0) sq.name = d.name;
  if (d.description !== void 0) sq.description = d.description;
  if (d.serverIds !== void 0) sq.serverIds = Array.from(new Set(d.serverIds));
  if (d.protocols !== void 0) sq.protocols = Array.from(new Set(d.protocols));
  if (d.defaultTrafficLimitGb !== void 0) sq.defaultTrafficLimitGb = d.defaultTrafficLimitGb;
  if (d.defaultMaxDevices !== void 0) sq.defaultMaxDevices = d.defaultMaxDevices;
  if (d.defaultResetStrategy !== void 0) sq.defaultResetStrategy = d.defaultResetStrategy;
  if (d.defaultOnHoldDays !== void 0) sq.defaultOnHoldDays = d.defaultOnHoldDays;
  sq.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  saveDb();
  const memberCount = db.users.filter((u) => Array.isArray(u.squadIds) && u.squadIds.includes(sq.id)).length;
  res.json({ squad: { ...sq, memberCount } });
});
app.delete("/api/squads/:id", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canManageSquads")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u0443\u043F\u0440\u0430\u0432\u043B\u0435\u043D\u0438\u044F \u0433\u0440\u0443\u043F\u043F\u0430\u043C\u0438 (Squads)." });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const idx = db.squads.findIndex((item) => item.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "Squad not found" });
    return;
  }
  const [removed] = db.squads.splice(idx, 1);
  for (const user of db.users) {
    if (Array.isArray(user.squadIds)) {
      user.squadIds = user.squadIds.filter((id) => id !== removed.id);
    }
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "squad.deleted",
    target: removed.name,
    objectType: "squad",
    objectId: removed.id,
    detail: "Squad deleted and detached from users",
    outcome: "warning"
  });
  res.json({ ok: true });
});
app.get("/api/settings", (_req, res) => {
  res.json({ settings: toSafeSettings() });
});
app.patch("/api/settings", requireOwner, (req, res) => {
  const parsed = updateSettingsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid settings" });
    return;
  }
  const db = loadDb();
  const updates = parsed.data;
  const { warp: warpPatch, ...otherUpdates } = updates;
  Object.assign(db.settings, otherUpdates);
  if (warpPatch) {
    const prevWarp = { ...defaultWarpSettings(), ...db.settings.warp || {} };
    db.settings.warp = {
      ...prevWarp,
      ...warpPatch,
      privateKey: warpPatch.privateKey && warpPatch.privateKey.trim().length > 0 ? warpPatch.privateKey.trim() : prevWarp.privateKey
    };
  }
  const primary = getPrimaryServer();
  if (primary) {
    if (updates.serverAddress !== void 0) primary.address = updates.serverAddress;
    if (updates.port !== void 0) primary.port = updates.port;
    if (updates.sni !== void 0) primary.sni = updates.sni;
    if (updates.serverNames !== void 0) primary.serverNames = updates.serverNames;
    if (updates.dest !== void 0) primary.dest = updates.dest;
    if (updates.fingerprint !== void 0) primary.fingerprint = updates.fingerprint;
    if (updates.flow !== void 0) primary.flow = updates.flow;
    if (updates.networkType !== void 0) primary.networkType = updates.networkType;
    if (updates.shortIds !== void 0) primary.shortIds = updates.shortIds;
    if (updates.statsApiPort !== void 0) primary.statsApiPort = updates.statsApiPort;
    primary.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
  }
  saveDb();
  if (updates.statsIntervalSeconds !== void 0) {
    startBackgroundScheduler();
  }
  addAudit({
    ...auditActor(req),
    action: "settings.updated",
    target: "xray-settings",
    objectType: "settings",
    objectId: primary?.id || "global",
    detail: `Updated fields: ${Object.keys(updates).join(", ")}`,
    outcome: "success"
  });
  res.json({ settings: toSafeSettings() });
});
app.post("/api/settings/generate-keys", requireOwner, (req, res) => {
  const db = loadDb();
  const kp = generateRealityKeypair();
  const shortId = generateShortId(8);
  db.settings.privateKey = kp.privateKey;
  db.settings.publicKey = kp.publicKey;
  db.settings.shortIds = [shortId];
  const primary = getPrimaryServer();
  if (primary) {
    primary.privateKeyEncrypted = encryptSecret(kp.privateKey);
    primary.publicKey = kp.publicKey;
    primary.shortIds = [shortId];
    const rotNowIso = (/* @__PURE__ */ new Date()).toISOString();
    primary.realityKeyRotatedAt = rotNowIso;
    primary.realityKeyExpiresAt = new Date(Date.now() + 90 * 86400 * 1e3).toISOString();
    primary.updatedAt = rotNowIso;
  }
  saveDb();
  appendLog("info", "panel", `Generated new X25519 Reality keypair (${kp.method}) and shortId ${shortId}`);
  addAudit({
    ...auditActor(req),
    action: "settings.keypair_rotated",
    target: primary?.name || "global-settings",
    objectType: "server",
    objectId: primary?.id || "global",
    detail: `Generated new encrypted X25519 keypair via ${kp.method} and shortId ${shortId}`,
    outcome: "warning"
  });
  res.json({
    method: kp.method,
    publicKey: kp.publicKey,
    shortId,
    settings: toSafeSettings()
  });
});
app.get("/api/xray/config", (req, res) => {
  const db = loadDb();
  const actor = req.adminAccount;
  const serverId = typeof req.query.serverId === "string" ? req.query.serverId : "";
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  let srv = serverId ? db.servers.find((s) => s.id === serverId) : void 0;
  if (srv && !canAdminAccessServer(actor, srv.id)) {
    res.status(403).json({ error: "\u041D\u0435\u0442 \u0434\u043E\u0441\u0442\u0443\u043F\u0430 \u043A \u043A\u043E\u043D\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0438 \u044D\u0442\u043E\u0433\u043E \u0441\u0435\u0440\u0432\u0435\u0440\u0430." });
    return;
  }
  if (!srv) {
    const primary = getPrimaryServer();
    srv = primary && canAdminAccessServer(actor, primary.id) ? primary : visibleServers[0];
  }
  if (!srv) {
    res.json({
      serverId: "",
      serverName: db.servers.length === 0 ? "\u041D\u0435\u0442 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432" : "\u041D\u0435\u0442 \u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B\u0445 \u0441\u0435\u0440\u0432\u0435\u0440\u043E\u0432",
      generatedConfig: "{}",
      appliedConfig: null,
      pendingChanges: false,
      includedUsers: [],
      excludedUsers: [],
      backups: db.backups.map(({ configJson: _omit, ...rest }) => rest),
      validation: {
        valid: true,
        mode: "schema",
        errors: [],
        warnings: [
          db.servers.length === 0 ? "\u0421\u0435\u0440\u0432\u0435\u0440\u044B \u0435\u0449\u0451 \u043D\u0435 \u0434\u043E\u0431\u0430\u0432\u043B\u0435\u043D\u044B." : "\u0414\u043B\u044F \u0432\u0430\u0448\u0435\u0433\u043E \u0430\u043A\u043A\u0430\u0443\u043D\u0442\u0430 \u043D\u0435 \u043D\u0430\u0437\u043D\u0430\u0447\u0435\u043D\u043E \u043D\u0438 \u043E\u0434\u043D\u043E\u0433\u043E \u0441\u0435\u0440\u0432\u0435\u0440\u0430."
        ]
      },
      xrayBinaryAvailable: detectXrayBinary().available,
      lastAppliedAt: null
    });
    return;
  }
  const now = /* @__PURE__ */ new Date();
  const assignedUsers = db.users.filter((u) => u.allowedServerIds.includes(srv.id));
  const cfgUsers = srv.shareEnabled !== false ? [...assignedUsers, getServerShareClient(srv)] : assignedUsers;
  const configObj = buildXrayConfig(
    cfgUsers,
    serverToPanelSettings(srv, db.settings),
    now,
    serverToSsOptions(srv),
    serverToVmessOptions(srv),
    serverToTrojanOptions(srv)
  );
  const generatedConfig = JSON.stringify(configObj, null, 2);
  const validation = validateXrayConfig(configObj);
  const includedUsers = assignedUsers.filter((u) => isUserEligibleForConfig(u, now)).map((u) => ({ id: u.id, name: u.name, uuid: u.uuid }));
  const excludedUsers = assignedUsers.filter((u) => !isUserEligibleForConfig(u, now)).map((u) => ({ id: u.id, name: u.name, reason: getUserStatus(u, now) }));
  const appliedConfig = db.appliedConfigByServer[srv.id] || (srv.isPrimary ? db.appliedConfigJson : null);
  res.json({
    serverId: srv.id,
    serverName: srv.name,
    generatedConfig,
    appliedConfig,
    pendingChanges: appliedConfig !== generatedConfig,
    includedUsers,
    excludedUsers,
    backups: db.backups.map(({ configJson: _omit, ...rest }) => rest),
    validation,
    xrayBinaryAvailable: detectXrayBinary().available,
    lastAppliedAt: db.lastAppliedByServer[srv.id] || db.lastAppliedAt
  });
});
app.post("/api/xray/apply", (req, res) => {
  const db = loadDb();
  const serverId = typeof req.body?.serverId === "string" ? req.body.serverId : "";
  const srv = db.servers.find((s) => s.id === serverId) || getPrimaryServer();
  if (!srv) {
    res.status(400).json({ error: "\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u0434\u043E\u0431\u0430\u0432\u044C\u0442\u0435 \u0445\u043E\u0442\u044F \u0431\u044B \u043E\u0434\u0438\u043D \u0441\u0435\u0440\u0432\u0435\u0440." });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount, srv.id)) {
    res.status(403).json({ error: "Not allowed to apply config to this server." });
    return;
  }
  if (!hasAdminPermission(req.adminAccount, "canSyncServers")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043F\u0440\u0438\u043C\u0435\u043D\u0435\u043D\u0438\u044F \u043A\u043E\u043D\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0438." });
    return;
  }
  const actor = auditActor(req);
  const result = syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  if (!result.ok) {
    res.status(400).json({ error: result.error, validation: result.validation });
    return;
  }
  res.json({
    ok: true,
    appliedAt: srv.lastSyncedAt,
    reloaded: false,
    message: `Validated and synced config for ${srv.name}.`,
    validation: result.validation
  });
});
app.post("/api/xray/rollback/:backupId", requireOwner, (req, res) => {
  const db = loadDb();
  const backup = db.backups.find((b) => b.id === req.params.backupId);
  if (!backup) {
    res.status(404).json({ error: "Backup snapshot not found." });
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(backup.configJson);
  } catch {
    res.status(400).json({ error: "Backup snapshot contains invalid JSON." });
    return;
  }
  const validation = validateXrayConfig(parsed);
  if (!validation.valid) {
    res.status(400).json({ error: "Backup snapshot failed validation.", validation });
    return;
  }
  const targetSrv = backup.serverId && db.servers.find((s) => s.id === backup.serverId) || getPrimaryServer();
  if (!targetSrv) {
    res.status(400).json({ error: "\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u0434\u043E\u0431\u0430\u0432\u044C\u0442\u0435 \u0445\u043E\u0442\u044F \u0431\u044B \u043E\u0434\u0438\u043D \u0441\u0435\u0440\u0432\u0435\u0440." });
    return;
  }
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  db.appliedConfigByServer[targetSrv.id] = backup.configJson;
  db.lastAppliedByServer[targetSrv.id] = nowIso;
  if (targetSrv.isPrimary) {
    writeAppliedConfigFile(backup.configJson);
    db.appliedConfigJson = backup.configJson;
    db.lastAppliedAt = nowIso;
  }
  saveDb();
  appendLog("warning", "core", `Rolled back ${targetSrv.name} config to backup ${backup.id}`);
  addAudit({
    ...auditActor(req),
    action: "xray.rollback",
    target: targetSrv.name,
    objectType: "backup",
    objectId: backup.id,
    detail: `Restored backup from ${backup.createdAt} (${backup.sha256.slice(0, 12)})`,
    outcome: "warning"
  });
  res.json({ ok: true, backupId: backup.id, validation });
});
app.post("/api/xray/sync-stats", (req, res) => {
  const result = runTrafficSyncAndEnforcement(req.adminUser || "admin", getClientIp(req));
  res.json(result);
});
app.get("/api/xray/logs", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canViewLogs")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043F\u0440\u043E\u0441\u043C\u043E\u0442\u0440\u0430 \u0441\u0438\u0441\u0442\u0435\u043C\u043D\u044B\u0445 \u043B\u043E\u0433\u043E\u0432." });
    return;
  }
  const db = loadDb();
  const linesParam = Math.max(10, Math.min(1e3, Number(req.query.lines || 200)));
  const level = typeof req.query.level === "string" ? req.query.level.toLowerCase() : "all";
  const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
  let filtered = db.logs;
  if (level !== "all") {
    filtered = filtered.filter((l) => l.level === level);
  }
  if (q) {
    filtered = filtered.filter(
      (l) => l.message.toLowerCase().includes(q) || l.source.toLowerCase().includes(q)
    );
  }
  const sliced = filtered.slice(-linesParam).reverse();
  res.json({ lines: sliced, totalStored: db.logs.length });
});
app.delete("/api/xray/logs", requireOwner, (req, res) => {
  const db = loadDb();
  const clearedCount = db.logs.length;
  db.logs = [];
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "logs.cleared",
    target: "xray-logs",
    objectType: "system",
    objectId: "logs",
    detail: `Cleared ${clearedCount} log line(s)`,
    outcome: "warning"
  });
  res.json({ ok: true, clearedCount });
});
app.get("/api/audit", (req, res) => {
  if (!hasAdminPermission(req.adminAccount, "canViewAudit")) {
    res.status(403).json({ error: "\u041D\u0435\u0434\u043E\u0441\u0442\u0430\u0442\u043E\u0447\u043D\u043E \u043F\u0440\u0430\u0432 \u0434\u043B\u044F \u043F\u0440\u043E\u0441\u043C\u043E\u0442\u0440\u0430 \u0436\u0443\u0440\u043D\u0430\u043B\u0430 \u0430\u0443\u0434\u0438\u0442\u0430." });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount;
  const limit = Math.max(10, Math.min(500, Number(req.query.limit || 150)));
  const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
  const roleFilter = typeof req.query.role === "string" ? req.query.role.toLowerCase() : "all";
  let entries = db.audits;
  if (actor.role !== "owner") {
    entries = entries.filter((e) => e.actorAdminId === actor.id);
  }
  if (roleFilter !== "all") {
    entries = entries.filter((e) => (e.actorRole || "system") === roleFilter);
  }
  if (q) {
    entries = entries.filter(
      (e) => e.action.toLowerCase().includes(q) || e.target.toLowerCase().includes(q) || e.detail.toLowerCase().includes(q) || e.actor.toLowerCase().includes(q) || (e.objectType || "").toLowerCase().includes(q)
    );
  }
  res.json({ entries: entries.slice(0, limit) });
});
app.post("/api/audit/prune", requireOwner, (req, res) => {
  const schema = z.object({
    keep: z.number().int().min(0).max(5e3).optional()
  });
  const parsed = schema.safeParse(req.body || {});
  if (!parsed.success) {
    res.status(400).json({ error: "\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u043E\u0435 \u0437\u043D\u0430\u0447\u0435\u043D\u0438\u0435 keep." });
    return;
  }
  const keep = parsed.data.keep ?? 200;
  const db = loadDb();
  const before = db.audits.length;
  db.audits = db.audits.slice(0, keep);
  const removed = Math.max(0, before - db.audits.length);
  addAudit({
    ...auditActor(req),
    action: "audit.pruned",
    target: "audit",
    objectType: "system",
    objectId: "audit",
    detail: `\u0423\u0434\u0430\u043B\u0435\u043D\u043E \u0441\u0442\u0430\u0440\u044B\u0445 \u0437\u0430\u043F\u0438\u0441\u0435\u0439: ${removed} (\u043E\u0441\u0442\u0430\u0432\u043B\u0435\u043D\u043E: ${db.audits.length})`,
    outcome: "success"
  });
  saveDb();
  res.json({ ok: true, removed, remaining: db.audits.length });
});
app.get("/api/backups", requireOwner, (_req, res) => {
  const db = loadDb();
  const cfg = getBackupConfig();
  const overview = {
    backups: db.fullBackups,
    retentionCount: cfg.retentionCount,
    scheduleHours: cfg.scheduleHours,
    encryptionConfigured: cfg.encryptionConfigured,
    encryptionSource: cfg.encryptionSource,
    remoteTarget: cfg.remoteTarget,
    remoteConfigured: cfg.remoteConfigured,
    lastBackupAt: db.fullBackups[0]?.createdAt || null
  };
  res.json(overview);
});
app.post("/api/backups", requireOwner, async (req, res) => {
  const result = await performFullEncryptedBackup("manual", auditActor(req));
  if (!result.ok) {
    res.status(500).json({ error: result.error });
    return;
  }
  void dispatchWebhooks(
    "backup.created",
    `\u0421\u043E\u0437\u0434\u0430\u043D\u0430 \u0437\u0430\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u043D\u043D\u0430\u044F \u0440\u0435\u0437\u0435\u0440\u0432\u043D\u0430\u044F \u043A\u043E\u043F\u0438\u044F (${req.adminAccount.username})`,
    { fileName: result.record.fileName, sizeBytes: result.record.sizeBytes }
  );
  res.status(201).json(result);
});
app.get("/api/backups/:id/download", requireOwner, (req, res) => {
  const db = loadDb();
  const rec = db.fullBackups.find((b) => b.id === req.params.id);
  if (!rec) {
    res.status(404).json({ error: "Backup record not found." });
    return;
  }
  let safePath;
  try {
    safePath = resolveSafeBackupPath(rec.fileName, getBackupConfig().dir);
  } catch {
    res.status(400).json({ error: "Invalid backup archive path." });
    return;
  }
  if (!fs6.existsSync(safePath)) {
    res.status(404).json({ error: "Backup archive file no longer exists on disk." });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: "backup.downloaded",
    target: rec.fileName,
    objectType: "backup_archive",
    objectId: rec.id,
    detail: "Downloaded encrypted backup archive",
    outcome: "success"
  });
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${rec.fileName}"`);
  res.setHeader("X-Content-Type-Options", "nosniff");
  fs6.createReadStream(safePath).pipe(res);
});
app.post("/api/backups/:id/restore", requireOwner, async (req, res) => {
  const db = loadDb();
  const rec = db.fullBackups.find((b) => b.id === req.params.id);
  if (!rec) {
    res.status(404).json({ error: "Backup record not found." });
    return;
  }
  let safePath;
  try {
    safePath = resolveSafeBackupPath(rec.fileName, getBackupConfig().dir);
  } catch {
    res.status(400).json({ error: "Invalid backup archive path." });
    return;
  }
  if (!fs6.existsSync(safePath)) {
    res.status(404).json({ error: "Backup archive file missing from disk." });
    return;
  }
  const check = decryptAndValidateBackup({ filePath: safePath, expectedSha256: rec.sha256 });
  if (!check.valid || !check.archive) {
    addAudit({
      ...auditActor(req),
      action: "backup.restore_rejected",
      target: rec.fileName,
      objectType: "backup_archive",
      objectId: rec.id,
      detail: check.errors.join("; ") || "Validation failed before restore",
      outcome: "failure"
    });
    res.status(400).json({
      error: check.errors[0] || "Backup failed validation before restore.",
      errors: check.errors,
      validationMode: check.validationMode
    });
    return;
  }
  const prevStateSnapshot = JSON.parse(JSON.stringify(db));
  const safetyRes = await performFullEncryptedBackup("pre_restore", auditActor(req));
  if (!safetyRes.ok) {
    res.status(500).json({ error: `Aborted restore: could not create pre-restore safety backup (${safetyRes.error}).` });
    return;
  }
  try {
    const currentDb = loadDb();
    const preserved = {
      fullBackups: currentDb.fullBackups
    };
    const nextDb = replaceDbStateForRestore(check.archive.db, preserved);
    for (const [sid, cfgJson] of Object.entries(check.archive.configs)) {
      nextDb.appliedConfigByServer[sid] = cfgJson;
      nextDb.lastAppliedByServer[sid] = (/* @__PURE__ */ new Date()).toISOString();
      const srv = nextDb.servers.find((s) => s.id === sid);
      if (srv && srv.isPrimary) {
        nextDb.appliedConfigJson = cfgJson;
        nextDb.lastAppliedAt = (/* @__PURE__ */ new Date()).toISOString();
        writeAppliedConfigFile(cfgJson);
      }
    }
    saveDb();
    appendLog(
      "warning",
      "backup",
      `Restored backup ${rec.fileName} (${Object.keys(check.archive.configs).length} config(s) validated via ${check.validationMode}); safety backup: ${safetyRes.record.fileName}`
    );
    addAudit({
      ...auditActor(req),
      action: "backup.restored",
      target: rec.fileName,
      objectType: "backup_archive",
      objectId: rec.id,
      detail: `Validated (${check.validationMode}) and restored DB + ${Object.keys(check.archive.configs).length} config(s). Pre-restore backup: ${safetyRes.record.id}`,
      outcome: "warning"
    });
    res.json({
      ok: true,
      restoredBackupId: rec.id,
      safetyBackupId: safetyRes.record.id,
      validationMode: check.validationMode
    });
  } catch (err) {
    const currentDb = loadDb();
    replaceDbStateForRestore(prevStateSnapshot, {
      fullBackups: currentDb.fullBackups
    });
    const safeMsg = redactSecrets(err instanceof Error ? err.message : "Restore failed and rolled back");
    res.status(500).json({ error: safeMsg });
  }
});
app.delete("/api/backups/:id", requireOwner, (req, res) => {
  const db = loadDb();
  const idx = db.fullBackups.findIndex((b) => b.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: "Backup record not found." });
    return;
  }
  const [removed] = db.fullBackups.splice(idx, 1);
  try {
    const safePath = resolveSafeBackupPath(removed.fileName, getBackupConfig().dir);
    if (fs6.existsSync(safePath)) fs6.unlinkSync(safePath);
  } catch {
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: "backup.deleted",
    target: removed.fileName,
    objectType: "backup_archive",
    objectId: removed.id,
    detail: "Deleted encrypted backup archive from local storage",
    outcome: "warning"
  });
  res.json({ ok: true, id: removed.id });
});
app.get("/api/export/vps-files", (_req, res) => {
  res.json({ files: listVpsBundleFiles() });
});
app.get("/api/export/python-repo", async (req, res) => {
  try {
    const zipBuffer = await buildVpsBundleZip();
    addAudit({
      ...auditActor(req),
      action: "repo.exported",
      target: "xray-reality-panel-vps.zip",
      objectType: "bundle",
      objectId: "vps-zip",
      detail: `Exported Python 3.12 + FastAPI + Alembic + Docker Compose VPS repo (${Math.round(zipBuffer.length / 1024)} KB)`,
      outcome: "success"
    });
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", 'attachment; filename="xray-reality-panel-vps.zip"');
    res.send(zipBuffer);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to build VPS zip archive";
    res.status(500).json({ error: msg });
  }
});
async function startServer() {
  const httpServer = http.createServer(app);
  let viteServer = null;
  if (process.env.PANEL_API_ONLY !== "1") {
    if (process.env.NODE_ENV === "production") {
      const distDir = path5.resolve(process.cwd(), "dist");
      app.use(express.static(distDir));
      app.get("*", (_req, res) => {
        const indexHtml = path5.join(distDir, "index.html");
        if (fs6.existsSync(indexHtml)) {
          res.sendFile(indexHtml);
        } else {
          res.status(500).send("Frontend build not found.");
        }
      });
    } else {
      const { createServer: createViteServer } = await import("vite");
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          hmr: process.env.DISABLE_HMR === "true" ? false : { server: httpServer }
        },
        appType: "spa"
      });
      viteServer = vite;
      app.use(vite.middlewares);
    }
  }
  const shutdown = (signal) => {
    console.log(`Received ${signal}, shutting down gracefully\u2026`);
    const forceTimer = setTimeout(() => process.exit(0), 3e3);
    forceTimer.unref?.();
    const closeVite = viteServer ? viteServer.close().catch(() => {
    }) : Promise.resolve();
    void closeVite.finally(() => {
      httpServer.close(() => process.exit(0));
    });
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
  httpServer.on("error", (err) => {
    console.error("Fatal HTTP server error:", err);
    process.exit(1);
  });
  httpServer.listen(PORT, HOST, () => {
    console.log(`Xray Reality Control server listening on http://localhost:${PORT}`);
  });
}
if (!IS_SERVERLESS2) {
  startServer().catch((err) => {
    console.error("Fatal startup error:", err);
    process.exit(1);
  });
}
export {
  app
};
