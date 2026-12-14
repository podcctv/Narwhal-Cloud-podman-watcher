import {
  ReachabilityClusterSummary,
  ReachabilitySummaryItem,
  ReachabilityQuotaInfo,
  LatestResponse,
  SecurityAlert,
  SecurityStatusItem,
  HistoryPoint,
  DiagnosticData,
  StatsResponse,
  ContainerIdentity,
  ContainerUserNoteResponse,
  NotificationBot,
  PushSettingsResponse,
  PushSettingsPayload,
  InvestigationResponse,
  HostFirewallPolicyResponse,
  FleetFirewallPolicyResponse,
  HostFirewallRule,
  HostFirewallAbusePolicy,
  ManualBandwidthLimit,
  ManualBandwidthLimitResponse,
  ManualContainerResourceLimit,
  ManualResourceLimitsResponse,
  IPReputationSettings,
  IPReputationResult,
  ConnectionEvidenceResponse,
} from './types';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export interface ServerMetricsRoute {
  method: string;
  path: string;
  count: number;
  error_count: number;
  status_304_count: number;
  slow_count: number;
  p50_ms: number;
  p95_ms: number;
  avg_ms: number;
  max_ms: number;
}

export interface ServerMetricsSlowItem {
  ts: number;
  method: string;
  path: string;
  status_code: number;
  duration_ms: number;
}

export interface ServerMetricsSnapshot {
  uptime_seconds: number;
  started_at: number;
  slow_threshold_ms: number;
  total_requests: number;
  slow_request_count: number;
  counters: {
    idle_poll_readonly_hits?: number;
    idle_poll_write_hits?: number;
    admission_readonly_hits?: number;
    admission_write_hits?: number;
    etag_304_hits?: number;
    sse_events_published?: number;
    [key: string]: number | undefined;
  };
  gauges: {
    sse_active_connections?: number;
    [key: string]: number | undefined;
  };
  routes: ServerMetricsRoute[];
  recent_slow_requests: ServerMetricsSlowItem[];
}

const ETAG_CACHE_CAP = 16;
const etagCache = new Map<string, { etag: string; data: unknown }>();

export function clearEtagCache(): void {
  etagCache.clear();
}

function setEtagCacheEntry(key: string, etag: string, data: unknown): void {
  if (etagCache.has(key)) {
    etagCache.delete(key);
  } else if (etagCache.size >= ETAG_CACHE_CAP) {
    const oldestKey = etagCache.keys().next().value;
    if (oldestKey !== undefined) {
      etagCache.delete(oldestKey);
    }
  }
  etagCache.set(key, { etag, data });
}

async function handleErrorResponse(res: Response): Promise<never> {
  if (res.status === 401) {
    clearEtagCache();
    if (window.location.pathname !== '/login') {
      window.location.replace('/login?next=' + encodeURIComponent(window.location.pathname + window.location.search));
    }
    throw new ApiError('Dashboard 认证失败或已过期 (HTTP 401)', 401);
  }

  let detail = `HTTP ${res.status}`;
  try {
    const json = await res.json();
    if (json.detail) detail = json.detail;
  } catch {
    // ignore
  }
  throw new ApiError(detail, res.status);
}

export async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...options,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
  });

  if (!res.ok) {
    await handleErrorResponse(res);
  }

  return res.json() as Promise<T>;
}

export async function requestWithEtag<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const cacheKey = `${method}:${path}`;
  const cached = method === 'GET' ? etagCache.get(cacheKey) : undefined;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (cached) {
    headers['If-None-Match'] = cached.etag;
  }

  const res = await fetch(path, {
    ...options,
    credentials: 'include',
    headers,
  });

  if (res.status === 304 && cached) {
    etagCache.delete(cacheKey);
    etagCache.set(cacheKey, cached);
    return cached.data as T;
  }

  if (!res.ok) {
    await handleErrorResponse(res);
  }

  const json = (await res.json()) as T;
  const etag = res.headers.get('etag');
  if (method === 'GET' && res.status === 200 && etag) {
    setEtagCacheEntry(cacheKey, etag, json);
  }
  return json;
}

export const api = {
  getInvestigation: (params: { host_id: string; days: number; query?: string; user_id?: string; identity_key?: string; offset?: number; limit?: number }, signal?: AbortSignal) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => { if (value !== undefined) query.set(key, String(value)); });
    return request<InvestigationResponse>(`/api/v1/security/investigation?${query}`, { signal });
  },
  getPushSettings: () => request<PushSettingsResponse>('/api/v1/settings/push'),
  getIPReputationSettings: () => request<IPReputationSettings>('/api/v1/ip-reputation/settings'),
  saveIPReputationKey: (api_key: string) => request<{ ok: boolean; configured: boolean; message: string }>('/api/v1/ip-reputation/settings', {
    method: 'POST', body: JSON.stringify({ api_key }),
  }),
  deleteIPReputationKey: () => request<{ ok: boolean; configured: boolean }>('/api/v1/ip-reputation/settings', { method: 'DELETE' }),
  checkIPReputation: (ip: string) => request<IPReputationResult>('/api/v1/ip-reputation/check', {
    method: 'POST', body: JSON.stringify({ ip }),
  }),
  testIPReputation: () => request<IPReputationResult>('/api/v1/ip-reputation/test', {
    method: 'POST', body: JSON.stringify({}),
  }),
  updatePushSettings: (data: PushSettingsPayload) =>
    request<{ ok: boolean; message: string }>('/api/v1/settings/push', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  testPushSettings: (data?: PushSettingsPayload) =>
    request<{ ok: boolean; message: string; status_code?: number; preview?: boolean; subject?: string; body?: string; audience?: string }>('/api/v1/settings/push/test', {
      method: 'POST',
      body: JSON.stringify(data || {}),
    }),
  getNotificationBots: () => request<{ items: NotificationBot[]; callback_ready: boolean; proxy_configured?: boolean; proxy_scheme?: string }>('/api/v1/notifications/bots'),
  createNotificationBot: (data: { name: string; token: string; target: string; min_severity: string }) =>
    request<{ item: NotificationBot; callback_ready: boolean; callback_error?: string }>('/api/v1/notifications/bots', { method: 'POST', body: JSON.stringify(data) }),
  deleteNotificationBot: (id: number) => request<{ ok: boolean }>(`/api/v1/notifications/bots/${id}`, { method: 'DELETE' }),
  testNotificationBot: (id: number) => request<{ ok: boolean; callback_ready: boolean }>(`/api/v1/notifications/bots/${id}/test`, { method: 'POST' }),
  getLatest: (includeStale = true) =>
    requestWithEtag<LatestResponse>(`/api/v1/latest?include_stale=${includeStale}`),

  saveContainerUserNote: (identity: ContainerIdentity, data: { user_email: string; user_note: string }) =>
    request<{ ok: boolean; user_email: string; user_note: string }>('/api/v1/containers/user-note', {
      method: 'POST',
      body: JSON.stringify({ ...identity, ...data }),
    }),
  getContainerUserNote: (identity: ContainerIdentity & { container_id: string }) => {
    const query = new URLSearchParams({
      host_id: identity.host_id,
      runtime: identity.runtime,
      project: identity.project || '',
      container_name: identity.container_name,
      container_id: identity.container_id,
    });
    return request<ContainerUserNoteResponse>(`/api/v1/containers/user-note?${query}`);
  },

  getActiveAlerts: () =>
    request<{ items?: SecurityAlert[]; alerts?: SecurityAlert[]; active_count?: number }>('/api/v1/security/alerts'),

  getSecurityStatus: async () => {
    const raw = await requestWithEtag<{ items: any[] }>('/api/v1/security/status');
    const items: SecurityStatusItem[] = (raw.items || []).map((item) => {
      const access = item.access_log || {};

      const rxBps = Number(item.total_rx_bps || 0);
      const txBps = Number(item.total_tx_bps || 0);
      const peakRxBps = Number(item.today_peak_rx_bps || 0);
      const peakTxBps = Number(item.today_peak_tx_bps || 0);
      const accessRequests = Number(access.requests || 0);

      return {
        ...item,
        enabled: Boolean(item.enabled),
        stale: Boolean(item.stale),
        interval_seconds: Number(item.interval_seconds || 0),
        thresholds: item.thresholds || {},
        sample_alerts: item.sample_alerts || [],
        host_audit: item.host_audit && typeof item.host_audit === 'object' ? item.host_audit : {},
        control_reconciliation: item.control_reconciliation && typeof item.control_reconciliation === 'object' ? item.control_reconciliation : { status: 'unconfigured', controls: [] },
        gfw_reachability: item.gfw_reachability && typeof item.gfw_reachability === 'object' ? item.gfw_reachability : {},
        access_sources: item.access_sources?.length ? item.access_sources : [{ label: '宿主机日志（旧版采集）', ...access }],
        today_peak_container_conn_count: Number(item.today_peak_container_conn_count || 0),
        host_id: String(item.host_id || ''),
        node_id: String(item.node_id || ''),
        host_config: item.host_config || {},
        rx_bps: rxBps,
        tx_bps: txBps,
        rx_mbps: (rxBps * 8) / 1000000,
        tx_mbps: (txBps * 8) / 1000000,
        rx_pps: Number(item.total_rx_pps || 0),
        tx_pps: Number(item.total_tx_pps || 0),
        syn_recv: Number(item.syn_recv_count || 0),
        http_rps: Number(access.requests_per_second || 0),
        top_ip_rps: Number(access.top_ip_requests_per_second || 0),
        http_4xx_rate: accessRequests > 0 ? Number(access.status_4xx || 0) / accessRequests : 0,
        http_5xx_rate: accessRequests > 0 ? Number(access.status_5xx || 0) / accessRequests : 0,
        access_requests: accessRequests,
        access_unique_ips: Number(access.unique_ips || 0),
        active_alerts: Number(item.active_alerts_in_sample || 0),
        timestamp_iso_utc8: item.timestamp_utc8 || '-',
        today_peak_rx_bps: peakRxBps,
        today_peak_tx_bps: peakTxBps,
        today_peak_rx_mbps: (peakRxBps * 8) / 1000000,
        today_peak_tx_mbps: (peakTxBps * 8) / 1000000,
        today_peak_conn_count: Number(item.today_peak_conn_count || 0),
        today_peak_inbound_ips: Number(item.today_peak_inbound_ips || 0),
        today_peak_outbound_ips: Number(item.today_peak_outbound_ips || 0),
      };
    });
    return { items };
  },

  updateHostConfig: (hostId: string, config: Record<string, any>) =>
    request<{ ok: boolean; action_id: number }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/config`, {
      method: 'POST', body: JSON.stringify(config),
    }),

  getHostFirewallPolicy: (hostId: string) =>
    request<HostFirewallPolicyResponse>(`/api/v1/hosts/${encodeURIComponent(hostId)}/firewall-policy`),

  getManualBandwidthLimits: (hostId: string) =>
    request<ManualBandwidthLimitResponse>(`/api/v1/ops/hosts/${encodeURIComponent(hostId)}/bandwidth-limits`),

  updateManualBandwidthLimits: (hostId: string, limits: ManualBandwidthLimit[], autoThrottle: { enabled: boolean }) =>
    request<{ ok: boolean; revision: number; limits: ManualBandwidthLimit[]; auto_throttle: ManualBandwidthLimitResponse['policy']['auto_throttle']; apply: string }>(`/api/v1/ops/hosts/${encodeURIComponent(hostId)}/bandwidth-limits`, {
      method: 'PUT', body: JSON.stringify({ limits, auto_throttle: autoThrottle }),
    }),

  updateContainerBandwidthLimit: (
    hostId: string,
    payload: {
      runtime: 'incus' | 'podman' | 'runman';
      project: string;
      container_name: string;
      container_id: string;
      upload_mbps: number;
      download_mbps: number;
      clear?: boolean;
    },
  ) =>
    request<{
      ok: boolean;
      revision: number;
      cleared: boolean;
      limits: ManualBandwidthLimit[];
      auto_throttle: ManualBandwidthLimitResponse['policy']['auto_throttle'];
      apply: string;
    }>(`/api/v1/ops/hosts/${encodeURIComponent(hostId)}/bandwidth-limits/container`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  getHostResourceLimits: (hostId: string) =>
    request<ManualResourceLimitsResponse>(`/api/v1/ops/hosts/${encodeURIComponent(hostId)}/resource-limits`),

  updateContainerResourceLimit: (
    hostId: string,
    payload: {
      runtime: 'incus' | 'podman' | 'runman';
      project: string;
      container_name: string;
      container_id: string;
      mode?: 'cooperate' | 'lock';
      cpu_cpus?: number | null;
      memory_high_mb?: number | null;
      io_device?: string;
      io_read_mbps?: number | null;
      io_write_mbps?: number | null;
      io_read_iops?: number | null;
      io_write_iops?: number | null;
      note?: string;
      clear?: boolean;
    },
  ) =>
    request<{
      ok: boolean;
      revision: number;
      cleared: boolean;
      limit: ManualContainerResourceLimit | null;
      limits: ManualContainerResourceLimit[];
      apply: string;
    }>(`/api/v1/ops/hosts/${encodeURIComponent(hostId)}/resource-limits/container`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  updateHostFirewallPolicy: (hostId: string, policy: { rules: HostFirewallRule[]; abuse: HostFirewallAbusePolicy }) =>
    request<{ ok: boolean; revision: number; action_id: number; queued: boolean }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/firewall-policy`, {
      method: 'POST', body: JSON.stringify(policy),
    }),

  recoverHostFirewallPolicy: (hostId: string, action: 'retry' | 'rollback') =>
    request<{ ok: boolean; revision: number; restored_revision?: number; action_id: number; queued: boolean }>(`/api/v1/firewall/host-policy/${action}`, {
      method: 'POST', body: JSON.stringify({ host_id: hostId }),
    }),

  deleteHostFirewallRule: (hostId: string, ruleId: number) =>
    request<{ ok: boolean; rule_id: number; action_id: number; queued: boolean }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/firewall-rules/${ruleId}`, {
      method: 'DELETE',
    }),

  getFleetFirewallPolicy: () =>
    request<FleetFirewallPolicyResponse>('/api/v1/firewall/fleet-policy'),

  updateFleetFirewallPolicy: (policy: { rules: HostFirewallRule[]; abuse: HostFirewallAbusePolicy }) =>
    request<{ ok: boolean; revision: number; queued_hosts: number; deferred_hosts: number; network_deferred_hosts: number; total_hosts: number }>('/api/v1/firewall/fleet-policy', {
      method: 'POST', body: JSON.stringify(policy),
    }),

  deleteHost: (hostId: string, mode: 'uninstall' | 'records_only') =>
    request<{ ok: boolean; action_id?: number }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/delete`, {
      method: 'POST', body: JSON.stringify({ mode }),
    }),

  getAlertHistory: (params: Record<string, string>, signal?: AbortSignal) => {
    const qs = new URLSearchParams(params).toString();
    return request<{
      items: SecurityAlert[];
      total: number;
      counts: Record<string, number>;
      alert_types: string[];
      hosts: string[];
    }>(`/api/v1/security/history?${qs}`, { signal });
  },

  dispositionAlert: (
    alertId: number,
    decision: 'deny' | 'allow_silent' | 'dismiss_once' | 'reopen' | 'resolve' | 'release_udp_throttle' | 'apply_udp_throttle' | string,
    options: Record<string, number> = {},
  ) =>
    request<{ queued?: boolean; detail?: string }>(`/api/v1/security/alerts/${alertId}/disposition`, {
      method: 'POST',
      body: JSON.stringify({ decision, ...options }),
    }),

  stopReviewedSocks: (alertId: number, reviewToken: string) =>
    request<{ queued?: boolean }>(`/api/v1/security/alerts/${alertId}/disposition`, {
      method: 'POST', body: JSON.stringify({ decision: 'stop_reviewed_socks', review_token: reviewToken }),
    }),

  confirmReplacedQuarantine: (alertId: number) =>
    request<{ queued: boolean; action_id: number }>(`/api/v1/security/alerts/${alertId}/confirm-container-replaced`, {
      method: 'POST', body: JSON.stringify({ confirmed: true }),
    }),

  previewUserNotice: (alertId: number) => request<{
    subject: string; message: string; preview_token: string; can_submit: boolean;
    audience: string; telegram: string; telegram_note: string; banner: string; banner_note: string;
    latest: { id: string; telegram_status: string; banner_status: string; last_error: string; telegram_error: string; banner_error: string;
      telegram_attempts: number; banner_attempts: number; can_retry_telegram: boolean; can_retry_banner: boolean;
      events: { channel: string; status: string; attempt: number; ts: number; detail: string }[] }[];
  }>(`/api/v1/security/alerts/${alertId}/notify-user`),

  sendUserNotice: (alertId: number, previewToken: string, requestId: string) =>
    request<{ id: string; duplicate: boolean; telegram: string; banner: string }>(`/api/v1/security/alerts/${alertId}/notify-user`, {
      method: 'POST', body: JSON.stringify({ confirm: true, preview_token: previewToken, request_id: requestId }),
    }),

  retryUserNotice: (noticeId: string, channel: 'telegram' | 'banner') =>
    request<{ ok: boolean; notice_id: string; channel: string; status: string }>(`/api/v1/security/user-notices/${noticeId}/retry`, {
      method: 'POST', body: JSON.stringify({ channel }),
    }),

  dispositionContainer: (
    identity: ContainerIdentity,
    decision: 'deny' | 'allow_silent' | 'dismiss_once' | 'reopen' | 'resolve' | 'release_udp_throttle' | 'apply_udp_throttle' | 'freeze_container' | 'unfreeze_container' | 'apply_udp_blackhole' | 'release_udp_blackhole' | 'apply_anti_spoof' | 'release_anti_spoof' | string
  ) =>
    request<{ queued?: boolean; detail?: string }>('/api/v1/containers/disposition', {
      method: 'POST',
      body: JSON.stringify({ ...identity, decision }),
    }),

  getContainerHistory: (identity: ContainerIdentity, minutes = 1440) => {
    const qs = new URLSearchParams({
      host_id: identity.host_id,
      runtime: identity.runtime,
      project: identity.project || '',
      container_name: identity.container_name,
      minutes: String(minutes),
    }).toString();
    return request<{ items: HistoryPoint[] }>(`/api/v1/history?${qs}`);
  },

  getContainerDiagnostic: (identity: ContainerIdentity) => {
    const qs = new URLSearchParams({
      host_id: identity.host_id,
      runtime: identity.runtime,
      project: identity.project || '',
      container_name: identity.container_name,
    }).toString();
    return request<DiagnosticData>(`/api/v1/containers/diagnostics?${qs}`);
  },

  getConnectionEvidence: (identity: ContainerIdentity, minutes = 1440) => {
    const qs = new URLSearchParams({
      host_id: identity.host_id,
      runtime: identity.runtime,
      project: identity.project || '',
      container_name: identity.container_name,
      minutes: String(minutes),
    }).toString();
    return request<ConnectionEvidenceResponse>(`/api/v1/ops/evidence?${qs}`);
  },

  requestContainerDiagnostic: (identity: ContainerIdentity) =>
    request<{ action: any }>('/api/v1/containers/diagnostics', {
      method: 'POST',
      body: JSON.stringify(identity),
    }),

  getStats: async (minutes = 720) => {
    const raw = await request<any>(`/api/v1/stats?minutes=${minutes}`);
    const ranks = raw.ranks || {};
    const cpu_top = (ranks.avg_cpu_top10 || []).map((x: any) => ({
      host_id: x.host_id,
      runtime: x.runtime,
      runtime_label: x.project ? `${x.runtime}/${x.project}` : x.runtime,
      project: x.project,
      container_name: x.container_name,
      avg_cpu: Number(x.avg?.cpu_percent ?? x.avg_cpu ?? 0),
      max_cpu: Number(x.max?.cpu_percent ?? x.max_cpu ?? 0),
    }));

    const traffic_top = (ranks.traffic_top10 || []).map((x: any) => ({
      host_id: x.host_id,
      runtime: x.runtime,
      runtime_label: x.project ? `${x.runtime}/${x.project}` : x.runtime,
      project: x.project,
      container_name: x.container_name,
      total_rx_bytes: Number(x.traffic_bytes?.rx ?? x.total_rx_bytes ?? 0),
      total_tx_bytes: Number(x.traffic_bytes?.tx ?? x.total_tx_bytes ?? 0),
      total_bytes: Number(x.traffic_bytes?.total ?? x.total_bytes ?? 0),
    }));

    return {
      server_version: raw.server_version,
      containers_count: Number(raw.container_count || 0),
      samples_count: Number(raw.samples || 0),
      sample_interval_seconds: Number(raw.recommendation?.suggested_interval_seconds || 60),
      window_minutes: Number(raw.window_minutes || minutes),
      cpu_top,
      conn_top: ranks.avg_conn_top10 || [],
      traffic_top,
      all_containers: raw.containers || [],
      host_summary: raw.hosts || [],
    } as StatsResponse;
  },
  getAuthStatus: async (): Promise<{ authenticated: boolean; username?: string; role?: string }> => {
    try {
      const res = await fetch('/api/v1/auth/status', { credentials: 'include' });
      if (res.ok) {
        return await res.json();
      }
      return { authenticated: false };
    } catch {
      return { authenticated: false };
    }
  },
  getReachabilitySummary: () => request<ReachabilityClusterSummary>('/api/v1/reachability/summary'),
  getReachabilityQuota: () => request<ReachabilityQuotaInfo>('/api/v1/reachability/quota'),
  saveReachabilitySettings: (settings: { globalping_api_key?: string }) => request<{ ok: boolean; message: string; quota: ReachabilityQuotaInfo }>('/api/v1/reachability/settings', { method: 'POST', body: JSON.stringify(settings) }),
  getReachabilityHost: (hostId: string) => request<{ item: ReachabilitySummaryItem }>('/api/v1/reachability/host/' + encodeURIComponent(hostId)),
  triggerReachabilityCheck: (hostId?: string) => request<{ ok: boolean; message: string }>('/api/v1/reachability/trigger', { method: 'POST', body: JSON.stringify({ host_id: hostId }) }),
  getSniAndNodeHealth: () => request<{
    server_version: string;
    sni_violations: {
      total: number;
      cn_missing_sni_count: number;
      top_disallowed_snis: { sni: string; count: number }[];
      items?: {
        id: number;
        host_id: string;
        runtime: string;
        project: string;
        container_name: string;
        severity: string;
        status: string;
        last_seen: number;
        sni: string;
        dst_port?: number;
        proto?: string;
        reason?: string;
      }[];
    };
    rfw_unhealthy_hosts: { host_id: string; status: string; reason: string; remediation: string }[];
    auto_update_issues: { host_id: string; agent_version: string; expected_version: string; auto_update?: { has_error?: boolean; last_error?: string } }[];
  }>('/api/v1/security/sni-and-node-health'),
  getSecurityPolicy: () => request<{
    sni_enforcement: boolean;
    block_cn_missing_sni: boolean;
    sni_whitelist: string[];
    service_audit_enabled: boolean;
    disallowed_protocols: string[];
    auto_block_disallowed_service?: boolean;
    updated_at?: number;
  }>('/api/v1/security/policy'),
  saveSecurityPolicy: (payload: {
    sni_enforcement?: boolean;
    block_cn_missing_sni?: boolean;
    sni_whitelist?: string[];
    service_audit_enabled?: boolean;
    disallowed_protocols?: string[];
    auto_block_disallowed_service?: boolean;
  }) => request<{ ok: boolean; policy: any }>('/api/v1/security/policy', { method: 'POST', body: JSON.stringify(payload) }),
  getServerMetrics: () => request<ServerMetricsSnapshot>('/api/v1/ops/server-metrics'),
};

// Utilities for visual formatting
export function fmtBytes(bytes: number | undefined | null): string {
  const n = Number(bytes || 0);
  if (n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function fmtMbps(bps: number | undefined | null, digits = 2): string {
  const val = (Number(bps || 0) * 8) / 1000 / 1000;
  if (!Number.isFinite(val) || val <= 0) return '0.00';
  if (val < 0.01) return '<0.01';
  return val.toFixed(digits);
}

export function fmtNumber(v: number | undefined | null, digits = 1): string {
  const n = Number(v || 0);
  return Number.isFinite(n) ? n.toFixed(digits) : '0';
}

export function fmtNetSpeed(bps: number | undefined | null): { mbps: string; bytesPerSec: string } {
  const n = Number(bps || 0);
  const mbpsVal = (n * 8) / 1000 / 1000;
  return {
    mbps: `${mbpsVal < 0.01 && mbpsVal > 0 ? '<0.01' : mbpsVal.toFixed(2)} Mbps`,
    bytesPerSec: `${fmtBytes(n)}/s`,
  };
}
