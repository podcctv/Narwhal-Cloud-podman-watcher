import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Server,
  Box,
  Cpu,
  HardDrive,
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  AlertCircle,
  Layers,
  Sparkles,
  Ban,
  Check,
  Radio,
  ArrowUpDown,
  FilterX,
  Gauge,
} from 'lucide-react';
import { ContainerItem, ContainerIdentity, SecurityAlert } from '../../api/types';
import { hasRemediationEvidence } from '../alerts/remediationEvidence';
import { StatusBadge } from '../common/StatusBadge';
import { ConfirmDialog } from '../common/ConfirmDialog';
import { api, fmtBytes, fmtMbps } from '../../api/client';
import { DashboardToolbar, ViewMode, FilterState } from './DashboardToolbar';
import { ContainerCardCompact } from './ContainerCardCompact';
import { ContainerTableView } from './ContainerTableView';
import { HostDiskPressure, hostDiskPressure } from './HostDiskPressure';
import { AdmissionStatus } from '../container/AdmissionStatus';
import { HostBandwidthPanel } from './HostBandwidthPanel';
import { HostReachabilityBadge } from './HostReachabilityBadge';
import { ContainerStateBadges, getActiveAlertsForContainer, hasContainerResourceOrProtectionActivity, hasContainerProtocolGuard, hasContainerResourceAlert, hasContainerResourceGuardFailure, hasContainerProtocolGuardNeedsReview } from './ContainerStateBadges';
import { isCurrentContainerInventoryItem } from '../../utils/containerFreshness';

export type HostQuickNavigateTarget = 'cleanup' | 'firewall' | 'bandwidth' | 'telemetry';

interface HostContainerListProps {
  containers: ContainerItem[];
  staleSnapshots: ContainerItem[];
  serverVersion: string;
  activeAlerts?: SecurityAlert[];
  onSelectContainer: (id: ContainerIdentity) => void;
  onToast?: (type: 'success' | 'error' | 'info', message: string) => void;
  onRefresh?: () => void;
  onQuickNavigate?: (target: HostQuickNavigateTarget, hostId: string) => void;
}

export interface ContainerRiskInfo {
  hasRisk: boolean;
  canRemediate: boolean;
  actionableAlert: SecurityAlert | null;
  isCritical: boolean;
  isWarning: boolean;
  reasons: string[];
  sortWeight: number;
}

const HOSTS_PER_PAGE = 10;

const formatSnapshotAge = (seconds: number | null | undefined) => {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return '时长未知';
  if (seconds < 5) return '刚刚';
  if (seconds < 60) return `${Math.floor(seconds)} 秒前`;
  if (seconds < 3600) return `约 ${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `约 ${Math.floor(seconds / 3600)} 小时前`;
  return `约 ${Math.floor(seconds / 86400)} 天前`;
};

const matchesContainerFilters = (
  container: ContainerItem,
  filterState: FilterState,
  searchQuery: string,
  activeAlerts: SecurityAlert[],
  riskOverride?: ContainerRiskInfo,
) => {
  const query = searchQuery.trim().toLocaleLowerCase();
  if (query) {
    const searchable = [container.container_name, container.host_id, container.runtime,
      container.project, container.user_email, container.user_note]
      .filter(Boolean).join(' ').toLocaleLowerCase();
    if (!searchable.includes(query)) return false;
  }
  const risk = riskOverride ?? evaluateContainerRisk(container, activeAlerts);
  switch (filterState) {
    case 'stale': return Boolean(container.alerts?.stale || container.alerts?.host_stale);
    case 'risk': return risk.hasRisk;
    case 'protection': return hasContainerResourceOrProtectionActivity(container, activeAlerts);
    case 'protocol': return hasContainerProtocolGuard(container);
    case 'hy2': return Boolean(container.alerts?.hy2_detected || container.security?.hy2_protocol?.detected);
    case 'imbalance': return Boolean(container.alerts?.traffic_imbalance);
    case 'healthy': return !risk.hasRisk && !hasContainerResourceOrProtectionActivity(container, activeAlerts) && !hasContainerProtocolGuard(container);
    default: return true;
  }
};

export function evaluateContainerRisk(
  container: ContainerItem,
  activeAlerts: SecurityAlert[] = []
): ContainerRiskInfo {
  if (container.alerts?.stale) {
    return {
      hasRisk: false,
      canRemediate: false,
      actionableAlert: null,
      isCritical: false,
      isWarning: false,
      reasons: [],
      sortWeight: 0,
    };
  }
  const reasons: string[] = [];
  let sortWeight = 0;

  // 1. Check matching active security alerts from backend (O(1) WeakMap lookup)
  const matchingAlerts = getActiveAlertsForContainer(container, activeAlerts);

  const isActionable = hasRemediationEvidence;
  const actionableAlert = matchingAlerts.find(isActionable) || null;

  for (const alert of matchingAlerts.filter((alert) => !alert.protection_only)) {
    if (alert.severity === 'critical') {
      reasons.push(alert.title || alert.message || '严重安全威胁');
      sortWeight += 1000;
    } else {
      reasons.push(alert.title || alert.message || '安全预警');
      sortWeight += 500;
    }
  }

  const sec = container.security || {};

  // 2. SOCKS proxy risks
  if (sec.socks_proxy?.detected) {
    if (sec.socks_proxy.auth_mode === 'weak_password') {
      reasons.push('SOCKS 代理弱密码隐患');
      sortWeight += 850;
    } else if (sec.socks_proxy.auth_mode === 'no_auth') {
      reasons.push('SOCKS 代理开放且无认证');
      sortWeight += 900;
    }
  }

  // 3. Panel pairing
  if (sec.panel_pairing?.detected && !sec.panel_pairing.approved) {
    reasons.push('未授权面板对接活动');
    sortWeight += 800;
  }

  // 4. Inbound IP flood anomaly
  const inIps = Number(sec.inbound_unique_ips || 0);
  const inThresh = Number(sec.inbound_unique_ip_threshold || 10);
  if (inIps > inThresh) {
    if (inIps >= inThresh * 2) {
      reasons.push(`入站 IP 来源异常密集 (${inIps} / ${inThresh})`);
      sortWeight += 750;
    } else {
      reasons.push(`入站来源 IP 去重超标 (${inIps} / ${inThresh})`);
      sortWeight += 400;
    }
  }

  // 5. Suspicious processes / miners
  if (sec.suspicious_processes && sec.suspicious_processes.length > 0) {
    reasons.push(`检测到 ${sec.suspicious_processes.length} 个可疑/挖矿进程`);
    sortWeight += 950;
  }

  // 6. Extreme connection flood
  if (container.alerts?.conn || (container.conn_count || 0) > 1500) {
    reasons.push(`并发连接异常泛洪 (${container.conn_count ?? '未知'})`);
    sortWeight += 450;
  }

  // 7. Traffic Imbalance
  if (container.alerts?.traffic_imbalance) {
    const ratio = container.alerts.traffic_imbalance_ratio || 10;
    const dir = container.alerts.traffic_imbalance_direction === 'outbound_heavy' ? '出栈严重偏高' : '入栈严重偏高';
    reasons.push(`网络流量严重不均衡 (${dir}, ${ratio}x)`);
    sortWeight += ratio >= 25 ? 700 : 450;
  }

  // 8. Hysteria 2 High Concurrency Observation
  const hy2Concurrency = container.alerts?.hy2_concurrency ?? 0;
  if ((container.alerts?.hy2_detected || sec.hy2_protocol?.detected) && hy2Concurrency >= 50) {
    reasons.push(`高并发 Hysteria 2 协议 (UDP 并发: ${hy2Concurrency})`);
    sortWeight += hy2Concurrency >= 200 ? 650 : 350;
  }

  const hasRisk = sortWeight > 0;
  const isCritical = sortWeight >= 600;
  const isWarning = hasRisk && !isCritical;

  return {
    hasRisk,
    canRemediate: Boolean(actionableAlert),
    actionableAlert,
    isCritical,
    isWarning,
    reasons: Array.from(new Set(reasons)),
    sortWeight,
  };
}

export const HostContainerList: React.FC<HostContainerListProps> = React.memo(({
  containers,
  staleSnapshots,
  serverVersion,
  activeAlerts = [],
  onSelectContainer,
  onToast,
  onRefresh,
  onQuickNavigate,
}) => {
  // View mode state with localStorage persistence (read-only on initial mount)
  const [viewMode, setViewMode] = useState<ViewMode>(() => {
    const saved = localStorage.getItem('narwhal_view_mode');
    if (saved === 'table' || saved === 'detailed' || saved === 'grid') {
      return saved;
    }
    return 'grid';
  });

  const handleViewModeChange = (mode: ViewMode) => {
    setViewMode(mode);
    localStorage.setItem('narwhal_view_mode', mode);
  };

  // State filtering & search query
  const [filterState, setFilterState] = useState<FilterState>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const [submittingKey, setSubmittingKey] = useState<string | null>(null);
  const [pendingDisposition, setPendingDisposition] = useState<{
    target: ContainerIdentity;
    decision: 'deny' | 'allow_silent';
  } | null>(null);

  const handleContainerDisposition = async (
    target: ContainerIdentity,
    decision: 'deny' | 'allow_silent'
  ) => {
    const key = `${target.host_id}-${target.runtime}-${target.project || ''}-${target.container_name}`;
    setSubmittingKey(key);
    try {
      const res = await api.dispositionContainer(target, decision);
      onToast?.(
        'success',
        decision === 'deny'
          ? (res.queued ? '处置指令已下发节点执行' : '安全处置已处理')
          : '已成功添加放行策略'
      );
      onRefresh?.();
    } catch (err: any) {
      onToast?.('error', `操作失败：${err.message || err}`);
    } finally {
      setSubmittingKey(null);
    }
  };

  // Group by host_id
  const liveContainers = useMemo(
    () => containers.filter((c) => !c.alerts?.stale && !c.alerts?.host_stale)
      .filter(isCurrentContainerInventoryItem),
    [containers]
  );
  const staleContainers = useMemo(
    () => staleSnapshots,
    [staleSnapshots]
  );
  const currentHostIds = useMemo(() => new Set(liveContainers.map((container) => container.host_id)), [liveContainers]);
  const hostsNeedingFreshnessReview = useMemo(
    () => new Set(staleContainers
      .filter((container) => container.alerts?.host_stale || !currentHostIds.has(container.host_id))
      .map((container) => container.host_id)),
    [currentHostIds, staleContainers]
  );

  const handleQuickDisposition = useCallback((
    target: ContainerIdentity,
    decision: 'deny' | 'allow_silent'
  ) => {
    setPendingDisposition({ target, decision });
  }, []);

  const riskByContainer = useMemo(() => {
    const map = new WeakMap<ContainerItem, ContainerRiskInfo>();
    for (const c of liveContainers) {
      map.set(c, evaluateContainerRisk(c, activeAlerts));
    }
    return map;
  }, [liveContainers, activeAlerts]);

  const getRisk = (c: ContainerItem) => riskByContainer.get(c) ?? evaluateContainerRisk(c, activeAlerts);

  // Global counts for filter pills
  const counts = useMemo(() => {
    let risk = 0;
    let protection = 0;
    let protocol = 0;
    let hy2 = 0;
    let imbalance = 0;
    let healthy = 0;

    liveContainers.forEach((c) => {
      const r = riskByContainer.get(c) ?? evaluateContainerRisk(c, activeAlerts);
      const hasResourceOrProtection = hasContainerResourceOrProtectionActivity(c, activeAlerts);
      if (r.hasRisk) risk++;
      if (hasResourceOrProtection) protection++;
      if (hasContainerProtocolGuard(c)) protocol++;
      if (c.alerts?.hy2_detected || c.security?.hy2_protocol?.detected) hy2++;
      if (c.alerts?.traffic_imbalance) imbalance++;
      if (!r.hasRisk && !hasResourceOrProtection && !hasContainerProtocolGuard(c)) healthy++;
    });

    return {
      all: liveContainers.length + staleContainers.length,
      risk,
      protection,
      protocol,
      hy2,
      imbalance,
      stale: hostsNeedingFreshnessReview.size,
      healthy,
    };
  }, [liveContainers, staleContainers.length, hostsNeedingFreshnessReview, activeAlerts, riskByContainer]);

  const hostMap = useMemo(() => {
    const map: Record<string, ContainerItem[]> = {};
    liveContainers.forEach((c) => {
      if (!map[c.host_id]) map[c.host_id] = [];
      map[c.host_id].push(c);
    });
    return map;
  }, [liveContainers]);

  const offlineHostMap = useMemo(() => {
    const map: Record<string, ContainerItem[]> = {};
    staleContainers.forEach((container) => {
      if (!hostsNeedingFreshnessReview.has(container.host_id)) return;
      if (!map[container.host_id]) map[container.host_id] = [];
      map[container.host_id].push(container);
    });
    return map;
  }, [hostsNeedingFreshnessReview, staleContainers]);

  // Sort hosts: hosts with higher risk come first
  const hostIds = useMemo(() => {
    const maxWeightForHost = (items: ContainerItem[]) => {
      let max = 0;
      for (const c of items) {
        const w = (riskByContainer.get(c) ?? evaluateContainerRisk(c, activeAlerts)).sortWeight;
        if (w > max) max = w;
      }
      return max;
    };
    return Object.keys(hostMap).sort((a, b) => {
      const maxA = maxWeightForHost(hostMap[a]);
      const maxB = maxWeightForHost(hostMap[b]);
      if (maxA !== maxB) {
        return maxB - maxA;
      }
      return a.localeCompare(b);
    });
  }, [hostMap, activeAlerts, riskByContainer]);

  const matchingHostIds = useMemo(() => hostIds.filter((hostId) =>
    (hostMap[hostId] || []).some((container) =>
      matchesContainerFilters(
        container,
        filterState,
        searchQuery,
        activeAlerts,
        riskByContainer.get(container)
      ))),
  [hostIds, hostMap, filterState, searchQuery, activeAlerts, riskByContainer]);

  const offlineHostIds = useMemo(
    () => Object.keys(offlineHostMap).sort((a, b) => {
      let lastSeenA = 0;
      for (const item of offlineHostMap[a]) {
        const ts = Number(item.host_last_seen || item.timestamp || 0);
        if (ts > lastSeenA) lastSeenA = ts;
      }
      let lastSeenB = 0;
      for (const item of offlineHostMap[b]) {
        const ts = Number(item.host_last_seen || item.timestamp || 0);
        if (ts > lastSeenB) lastSeenB = ts;
      }
      return lastSeenB - lastSeenA || a.localeCompare(b);
    }),
    [offlineHostMap]
  );

  const visibleOfflineHostIds = useMemo(() => {
    if (filterState !== 'all' && filterState !== 'stale') return [];
    const query = searchQuery.trim().toLowerCase();
    if (!query) return offlineHostIds;
    return offlineHostIds.filter((hostId) => hostId.toLowerCase().includes(query));
  }, [filterState, searchQuery, offlineHostIds]);

  // Keep fleet lists compact; expand only hosts with an active finding by default.
  const [expandedHosts, setExpandedHosts] = useState<Record<string, boolean>>({});
  const [bandwidthOpenHosts, setBandwidthOpenHosts] = useState<Record<string, boolean>>({});
  const [hostPage, setHostPage] = useState(0);
  const hostPageCount = Math.max(1, Math.ceil(matchingHostIds.length / HOSTS_PER_PAGE));
  const currentHostPage = Math.min(hostPage, hostPageCount - 1);
  const visibleHostIds = matchingHostIds.slice(
    currentHostPage * HOSTS_PER_PAGE,
    (currentHostPage + 1) * HOSTS_PER_PAGE,
  );

  useEffect(() => setHostPage(0), [searchQuery, filterState]);
  useEffect(() => setHostPage((page) => Math.min(page, hostPageCount - 1)), [hostPageCount]);

  // Keep expandedHosts in sync with new hosts
  useEffect(() => {
    const priorityRiskHosts = new Set(hostIds.filter((hostId) =>
      (hostMap[hostId] || []).some((container) => (riskByContainer.get(container) ?? evaluateContainerRisk(container, activeAlerts)).hasRisk))
      .slice(0, 3));
    setExpandedHosts((prev) => {
      let changed = false;
      const next = { ...prev };
      hostIds.forEach((h) => {
        if (next[h] === undefined) {
          next[h] = priorityRiskHosts.has(h);
          changed = true;
        }
      });
      return changed ? next : prev;
    });
  }, [hostIds, hostMap, activeAlerts, riskByContainer]);

  useEffect(() => {
    if (!searchQuery.trim()) return;
    const query = searchQuery.trim().toLowerCase();
    const matches = hostIds.filter((hostId) => (hostMap[hostId] || []).some((container) =>
      container.container_name.toLowerCase().includes(query)
      || hostId.toLowerCase().includes(query)
      || container.runtime.toLowerCase().includes(query)
      || (container.project || '').toLowerCase().includes(query)
    ));
    if (matches.length) setExpandedHosts((previous) => ({ ...previous, ...Object.fromEntries(matches.map((hostId) => [hostId, true])) }));
  }, [searchQuery, hostIds, hostMap]);

  const toggleHost = (hostId: string) => {
    setExpandedHosts((prev) => ({ ...prev, [hostId]: !prev[hostId] }));
  };

  const allExpanded = visibleHostIds.length > 0 && visibleHostIds.every((h) => expandedHosts[h]);

  const handleToggleAll = () => {
    setExpandedHosts((previous) => {
      const next = { ...previous };
      visibleHostIds.forEach((hostId) => { next[hostId] = !allExpanded; });
      return next;
    });
  };

  const pendingCopy = pendingDisposition?.decision === 'deny'
    ? { title: '确认定向处置？', description: `将仅处理 ${pendingDisposition.target.container_name} 中已识别的违规进程、服务或配置，不会停止容器。`, confirmLabel: '确认处置', tone: 'danger' as const }
    : { title: '确认放行策略？', description: pendingDisposition ? `${pendingDisposition.target.container_name} 的当前风险将被持续放行且不再提醒；可从告警历史撤销。` : '', confirmLabel: '确认放行', tone: 'primary' as const };

  if (hostIds.length === 0 && offlineHostIds.length === 0) {
    return (
      <section className="rn2-card border-dashed p-12 text-center">
        <Server className="mx-auto mb-3 h-10 w-10 text-[#697b9c]" aria-hidden="true" />
        <h3 className="text-sm font-bold text-[#0b1636]">暂无新鲜容器采样</h3>
        <p className="mt-1 text-xs text-[#697b9c]">
          当前列表只显示主机最新上报中的容器；过期快照已隐藏并保留在历史数据中。
        </p>
      </section>
    );
  }

  return (
    <section className="space-y-4" aria-label="主机与容器拓扑列表">
      {/* Master Control & Density Toolbar */}
      <DashboardToolbar
        viewMode={viewMode}
        onViewModeChange={handleViewModeChange}
        filterState={filterState}
        onFilterStateChange={setFilterState}
        searchQuery={searchQuery}
        onSearchChange={setSearchQuery}
        totalHosts={matchingHostIds.length + visibleOfflineHostIds.length}
        totalContainers={liveContainers.length}
        counts={counts}
        allExpanded={allExpanded}
        onToggleAllHosts={handleToggleAll}
      />

      {matchingHostIds.length > 0 && (
        <div className="rn2-card flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs text-[#31485e]">
          <span>
            显示第 <strong className="font-mono font-bold text-[#0b1636] tabular-nums">{currentHostPage * HOSTS_PER_PAGE + 1}–{Math.min((currentHostPage + 1) * HOSTS_PER_PAGE, matchingHostIds.length)}</strong> 台，共 <strong className="font-mono font-bold text-[#0b1636] tabular-nums">{matchingHostIds.length}</strong> 台匹配主机
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setHostPage((page) => Math.max(0, page - 1))}
              disabled={currentHostPage === 0}
              aria-label="上一页主机"
              className="rn2-btn rn2-btn-ghost rn2-btn-sm min-h-9"
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>上一页</span>
            </button>
            <span className="px-1 font-mono font-bold text-[#0657b8] tabular-nums">
              {currentHostPage + 1} / {hostPageCount}
            </span>
            <button
              type="button"
              onClick={() => setHostPage((page) => Math.min(hostPageCount - 1, page + 1))}
              disabled={currentHostPage >= hostPageCount - 1}
              aria-label="下一页主机"
              className="rn2-btn rn2-btn-ghost rn2-btn-sm min-h-9"
            >
              <span>下一页</span>
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Host Accordion List */}
      <div className="space-y-3">
        {visibleHostIds.map((hostId) => {
          const hostContainers = hostMap[hostId] || [];
          const isExpanded = Boolean(expandedHosts[hostId]);

          // Host aggregated metrics
          const totalContainersOnHost = hostContainers.length;
          const hostRiskyContainers = hostContainers.filter(
            (c) => getRisk(c).hasRisk
          );
          const hostRiskyCount = hostRiskyContainers.length;

          // Aggregated host bandwidth
          const allRxAvailable = hostContainers.every((c) => Number.isFinite(c.net_rx_bps));
          const allTxAvailable = hostContainers.every((c) => Number.isFinite(c.net_tx_bps));
          const sumRx = allRxAvailable ? hostContainers.reduce((acc, c) => acc + (c.net_rx_bps || 0), 0) : null;
          const sumTx = allTxAvailable ? hostContainers.reduce((acc, c) => acc + (c.net_tx_bps || 0), 0) : null;
          const sumRxLabel = sumRx === null ? '—' : `${fmtMbps(sumRx)}M`;
          const sumTxLabel = sumTx === null ? '—' : `${fmtMbps(sumTx)}M`;

          // Aggregated host CPU average
          const availableCpu = hostContainers.map((c) => c.cpu_percent).filter((value): value is number => Number.isFinite(value));
          const avgCpu = availableCpu.length
            ? `${(availableCpu.reduce((sum, value) => sum + value, 0) / availableCpu.length).toFixed(1)}%${availableCpu.length < totalContainersOnHost ? ` (${availableCpu.length}/${totalContainersOnHost})` : ''}`
            : '—';

          // Filter containers according to filterState and searchQuery
          const filteredContainers = hostContainers.filter((container) =>
            matchesContainerFilters(container, filterState, searchQuery, activeAlerts, getRisk(container)));

          // Sort filtered containers: risky first
          filteredContainers.sort((a, b) => {
            const riskA = getRisk(a);
            const riskB = getRisk(b);
            if (riskA.sortWeight !== riskB.sortWeight) {
              return riskB.sortWeight - riskA.sortWeight;
            }
            return a.container_name.localeCompare(b.container_name);
          });

          // If search query is active and this host has 0 matches, hide the entire host card
          if (searchQuery.trim() && filteredContainers.length === 0) {
            return null;
          }

          const agentVersion = hostContainers[0]?.agent_version || 'unknown';
          const isVersionMatch =
            agentVersion !== 'unknown' &&
            agentVersion !== 'dev' &&
            agentVersion === serverVersion;

          // Status indicator color for host card left border
          let hostStatusAccent = 'border-l-[#147468]';
          if (hostDiskPressure(hostContainers)) hostStatusAccent = 'border-l-[#d97706]';
          if (hostRiskyCount > 0) {
            hostStatusAccent = 'border-l-[#dc2626]';
          }

          const openHostBandwidth = () => {
            setExpandedHosts((prev) => ({ ...prev, [hostId]: true }));
            setBandwidthOpenHosts((current) => ({ ...current, [hostId]: !current[hostId] }));
            onQuickNavigate?.('bandwidth', hostId);
          };

          return (
            <div
              key={hostId}
              className={`ui-contain-card rn2-card relative overflow-hidden border-l-4 transition-colors ${hostStatusAccent} ${
                hostRiskyCount > 0 ? 'border-[#f5a3b3]' : 'hover:border-[#087bff]'
              }`}
            >
              {/* Midnight Card Header with Accordion Trigger + 1-click Host Command Bar */}
              <div
                className="flex flex-col gap-2.5 bg-[linear-gradient(125deg,#163957,#0e233c_58%,#0c1c30)] px-3.5 py-3 text-[#e6f4ff] xl:flex-row xl:items-center xl:justify-between"
                data-expanded={isExpanded}
              >
                {/* Left: Accordion Button + HostReachabilityBadge (sibling, zero nested buttons) */}
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => toggleHost(hostId)}
                    aria-expanded={isExpanded}
                    aria-controls={`host-containers-${hostId}`}
                    className="flex min-w-0 flex-1 items-center gap-2.5 rounded-lg text-left transition-colors hover:text-white focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-[#54c7ff]"
                  >
                    <div
                      className={`shrink-0 rounded-lg border p-1.5 ${
                        hostRiskyCount > 0
                          ? 'border-rose-400/50 bg-rose-500/20 text-rose-200'
                          : 'border-[#54c7ff]/40 bg-[#087bff]/20 text-[#54c7ff]'
                      }`}
                    >
                      <Server className="h-4 w-4" aria-hidden="true" />
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-mono text-sm font-bold tracking-tight text-white">
                          {hostId}
                        </span>
                        <span
                          className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none ${
                            isVersionMatch
                              ? 'border-emerald-400/45 bg-emerald-500/20 text-emerald-200'
                              : agentVersion === 'unknown' || agentVersion === 'dev'
                              ? 'border-amber-400/45 bg-amber-500/20 text-amber-200'
                              : 'border-rose-400/45 bg-rose-500/20 text-rose-200'
                          }`}
                        >
                          v{agentVersion}
                        </span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-[#b9d3ee]">
                        <span>
                          共 <span className="font-mono font-bold text-white tabular-nums">{totalContainersOnHost}</span> 台容器
                        </span>
                        {filteredContainers.length !== totalContainersOnHost && (
                          <span className="font-mono text-[11px] font-semibold text-[#54c7ff]">
                            (筛选命中: {filteredContainers.length})
                          </span>
                        )}
                      </div>
                    </div>

                    <ChevronDown
                      className={`h-4 w-4 shrink-0 text-[#9ad8ff] transition-transform duration-200 ${
                        isExpanded ? 'rotate-180' : ''
                      }`}
                      aria-hidden="true"
                    />
                  </button>

                  <HostReachabilityBadge hostId={hostId} surface="midnight" />
                </div>

                {/* Right: Aggregate Telemetry + 1-click Host Command Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-2 xl:justify-end xl:border-t-0 xl:pt-0">
                  {/* Host Aggregate Throughput */}
                  <div className="flex items-center gap-2 rounded-lg border border-[#54c7ff]/25 bg-[#02182f]/75 px-2.5 py-1 font-mono text-[11px] tabular-nums">
                    <span className="flex items-center font-semibold text-emerald-300" title={`母鸡总聚合入栈: ${sumRx === null ? '数据不可用' : `${fmtMbps(sumRx)} Mbps`}`}>
                      <ArrowDownLeft className="mr-0.5 h-3 w-3" aria-hidden="true" />
                      {sumRxLabel}
                    </span>
                    <span className="text-white/25">/</span>
                    <span className="flex items-center font-semibold text-[#54c7ff]" title={`母鸡总聚合出栈: ${sumTx === null ? '数据不可用' : `${fmtMbps(sumTx)} Mbps`}`}>
                      <ArrowUpRight className="mr-0.5 h-3 w-3" aria-hidden="true" />
                      {sumTxLabel}
                    </span>
                    <span className="text-white/25">·</span>
                    <span className="text-[#cde8ff]" title="容器平均 CPU 占用">
                      均 {avgCpu}
                    </span>
                  </div>

                  {/* Risky container badge */}
                  {hostRiskyCount > 0 && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-rose-400/60 bg-rose-500/25 px-2 py-0.5 text-xs font-bold text-rose-100">
                      <ShieldAlert className="h-3 w-3 text-rose-200" aria-hidden="true" />
                      <span>{hostRiskyCount} 异常</span>
                    </span>
                  )}

                  {/* 1-click Host Command Bar */}
                  <div className="flex flex-wrap items-center gap-1" role="group" aria-label={`${hostId} 快捷指令`}>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onQuickNavigate?.('cleanup', hostId);
                      }}
                      className="inline-flex min-h-8 items-center gap-1 rounded-lg border border-[#54c7ff]/30 bg-[#02182f]/75 px-2 py-1 text-[11px] font-semibold text-[#e6f4ff] transition-colors hover:border-[#54c7ff] hover:bg-[#087bff]/30 hover:text-white"
                      title={`打开 ${hostId} 存储与磁盘清理`}
                    >
                      <HardDrive className="h-3 w-3 text-[#54c7ff]" aria-hidden="true" />
                      <span>磁盘清理</span>
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onQuickNavigate?.('firewall', hostId);
                      }}
                      className="inline-flex min-h-8 items-center gap-1 rounded-lg border border-[#54c7ff]/30 bg-[#02182f]/75 px-2 py-1 text-[11px] font-semibold text-[#e6f4ff] transition-colors hover:border-[#54c7ff] hover:bg-[#087bff]/30 hover:text-white"
                      title={`配置 ${hostId} 母机防火墙`}
                    >
                      <ShieldCheck className="h-3 w-3 text-[#54c7ff]" aria-hidden="true" />
                      <span>母鸡防火墙</span>
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        openHostBandwidth();
                      }}
                      aria-expanded={Boolean(bandwidthOpenHosts[hostId])}
                      className={`inline-flex min-h-8 items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-semibold transition-colors ${
                        bandwidthOpenHosts[hostId]
                          ? 'border-[#ff8100] bg-[#ff6b00] text-white'
                          : 'border-[#54c7ff]/30 bg-[#02182f]/75 text-[#e6f4ff] hover:border-[#54c7ff] hover:bg-[#087bff]/30 hover:text-white'
                      }`}
                      title={`展开或配置 ${hostId} 带宽限速`}
                    >
                      <Gauge className="h-3 w-3" aria-hidden="true" />
                      <span>带宽</span>
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onQuickNavigate?.('telemetry', hostId);
                      }}
                      className="inline-flex min-h-8 items-center gap-1 rounded-lg border border-[#54c7ff]/30 bg-[#02182f]/75 px-2 py-1 text-[11px] font-semibold text-[#e6f4ff] transition-colors hover:border-[#54c7ff] hover:bg-[#087bff]/30 hover:text-white"
                      title={`查看 ${hostId} 主机安全遥测`}
                    >
                      <Activity className="h-3 w-3 text-[#54c7ff]" aria-hidden="true" />
                      <span>遥测</span>
                    </button>
                  </div>
                </div>
              </div>

              <HostDiskPressure items={hostContainers} />

              {/* Sub-container Light-Ice Canvas Area */}
              {isExpanded && (
                <div id={`host-containers-${hostId}`} className="border-t border-[#dce5ef] bg-[#f4f8fd] p-3">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[11px] text-[#4a607a]">先看主机汇总；需要时展开容器明细或设置本机限速。</p>
                    <button
                      type="button"
                      onClick={() => setBandwidthOpenHosts((current) => ({ ...current, [hostId]: !current[hostId] }))}
                      aria-expanded={Boolean(bandwidthOpenHosts[hostId])}
                      className="rn2-btn rn2-btn-ghost rn2-btn-sm min-h-9"
                    >
                      {bandwidthOpenHosts[hostId] ? '收起限速配置' : '主机 / 容器限速'}
                    </button>
                  </div>

                  {bandwidthOpenHosts[hostId] && (
                    <div className="mb-3">
                      <HostBandwidthPanel
                        hostId={hostId}
                        containers={hostContainers}
                        onToast={onToast}
                        onRefresh={onRefresh}
                        onClose={() => setBandwidthOpenHosts((current) => ({ ...current, [hostId]: false }))}
                      />
                    </div>
                  )}

                  {filteredContainers.length === 0 ? (
                    <div className="flex items-center justify-center gap-2 rounded-xl border border-dashed border-[#cedae7] bg-white py-6 text-xs text-[#697b9c]">
                      <FilterX className="h-4 w-4 text-[#697b9c]" aria-hidden="true" />
                      <span>当前筛选与搜索条件下暂无匹配容器</span>
                    </div>
                  ) : viewMode === 'grid' ? (
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 2xl:grid-cols-5">
                      {filteredContainers.map((c) => {
                        const risk = getRisk(c);
                        const key = `${c.host_id}-${c.runtime}-${c.project || ''}-${c.container_name}`;
                        return (
                          <ContainerCardCompact
                            key={key}
                            container={c}
                            risk={risk}
                            activeAlerts={activeAlerts}
                            onSelect={onSelectContainer}
                            onQuickDisposition={handleQuickDisposition}
                            isSubmitting={submittingKey === key}
                          />
                        );
                      })}
                    </div>
                  ) : viewMode === 'table' ? (
                    <ContainerTableView
                      containers={filteredContainers}
                      activeAlerts={activeAlerts}
                      onSelect={onSelectContainer}
                      onQuickDisposition={handleQuickDisposition}
                      isSubmitting={Boolean(submittingKey)}
                    />
                  ) : (
                    <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 lg:grid-cols-3">
                      {filteredContainers.map((c) => {
                        const risk = getRisk(c);
                        const isStale = Boolean(c.alerts?.stale);
                        const hasResourceAlert = hasContainerResourceAlert(c);
                        const hasProtectionState = hasContainerResourceOrProtectionActivity(c, activeAlerts) || hasContainerProtocolGuard(c);
                        const hasResourceGuardFailure = hasContainerResourceGuardFailure(c);
                        const hasProtocolGuardNeedsReview = hasContainerProtocolGuardNeedsReview(c);
                        const cpu = typeof c.cpu_percent === 'number' && Number.isFinite(c.cpu_percent) ? c.cpu_percent : null;
                        const mem = typeof c.mem_percent === 'number' && Number.isFinite(c.mem_percent) ? c.mem_percent : null;
                        const rxMbps = typeof c.net_rx_bps === 'number' && Number.isFinite(c.net_rx_bps) ? fmtMbps(c.net_rx_bps) : null;
                        const txMbps = typeof c.net_tx_bps === 'number' && Number.isFinite(c.net_tx_bps) ? fmtMbps(c.net_tx_bps) : null;
                        const memUsed = typeof c.mem_bytes === 'number' && Number.isFinite(c.mem_bytes) ? fmtBytes(c.mem_bytes) : '—';
                        const memLimit = typeof c.mem_limit_bytes === 'number' && Number.isFinite(c.mem_limit_bytes) ? fmtBytes(c.mem_limit_bytes) : '—';
                        const sec = c.security || {};
                        const key = `${c.host_id}-${c.runtime}-${c.project || ''}-${c.container_name}`;

                        let cardStyle = 'border-[#cedae7] bg-white hover:border-[#087bff]';
                        if (risk.isCritical || hasResourceGuardFailure) {
                          cardStyle = 'border-[#f5a3b3] bg-white hover:border-[#dc2626]';
                        } else if (risk.isWarning || hasResourceAlert || hasProtocolGuardNeedsReview) {
                          cardStyle = 'border-[#f7d58b] bg-white hover:border-[#d97706]';
                        }

                        return (
                          <div
                            key={key}
                            className={`group relative flex flex-col justify-between rounded-[14px] border p-3.5 shadow-[0_4px_14px_rgba(12,37,65,0.06)] transition-colors ${cardStyle}`}
                          >
                            {/* Card Content Top */}
                            <div>
                              {/* Title & Badges */}
                              <div className="mb-2.5 flex items-start justify-between gap-2">
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5">
                                    <Box
                                      className={`h-4 w-4 shrink-0 ${
                                        risk.isCritical
                                          ? 'text-[#dc2626]'
                                          : risk.isWarning
                                          ? 'text-[#d97706]'
                                          : 'text-[#087bff]'
                                      }`}
                                      aria-hidden="true"
                                    />
                                    <h4
                                      className={`truncate font-mono text-xs font-bold transition-colors ${
                                        risk.isCritical
                                          ? 'text-[#b41835]'
                                          : 'text-[#0b1636] group-hover:text-[#087bff]'
                                      }`}
                                      title={c.container_name}
                                    >
                                      {c.container_name}
                                    </h4>
                                  </div>
                                  <span className="mt-0.5 block font-mono text-[10px] text-[#697b9c]">
                                    {c.project ? `${c.runtime}/${c.project}` : c.runtime}
                                  </span>
                                </div>

                                <div className="flex shrink-0 items-center gap-1">
                                  {(c.alerts?.hy2_detected || sec.hy2_protocol?.detected) && (
                                    <span
                                      className="flex items-center gap-1 rounded-full border border-violet-300 bg-violet-50 px-1.5 py-0.5 font-mono text-[9px] font-bold text-violet-800"
                                      title="检测到 Hysteria 2 协议"
                                    >
                                      <Radio className="h-2.5 w-2.5 text-violet-600" aria-hidden="true" />
                                      <span>HY2</span>
                                    </span>
                                  )}
                                  {risk.isCritical && (
                                    <span className="flex items-center gap-1 rounded-full border border-[#f9b8c4] bg-[#ffeef1] px-1.5 py-0.5 text-[9px] font-bold text-[#b41835]">
                                      <AlertTriangle className="h-2.5 w-2.5" aria-hidden="true" />
                                      <span>异常</span>
                                    </span>
                                  )}
                                  {risk.isWarning && (
                                    <span className="flex items-center gap-1 rounded-full border border-[#f7d58b] bg-[#fef6e4] px-1.5 py-0.5 text-[9px] font-bold text-[#9a5b00]">
                                      <AlertCircle className="h-2.5 w-2.5" aria-hidden="true" />
                                      <span>预警</span>
                                    </span>
                                  )}
                                  <StatusBadge
                                    status={isStale ? 'stale' : risk.isCritical || hasResourceGuardFailure ? 'critical' : risk.isWarning || hasResourceAlert || hasProtocolGuardNeedsReview ? 'warning' : hasProtectionState ? 'info' : 'healthy'}
                                    label={hasProtectionState && !hasResourceAlert && !risk.hasRisk ? '存在管控状态' : undefined}
                                    size="sm"
                                    pulse={!isStale && !risk.hasRisk && !hasResourceAlert && !hasProtectionState}
                                  />
                                </div>
                              </div>

                              <ContainerStateBadges container={c} activeAlerts={activeAlerts} maxVisible={6} className="mb-2" />

                              {/* Resource Meters */}
                              <div className="mt-2 space-y-2 text-xs">
                                {/* CPU */}
                                <div>
                                  <div className="mb-0.5 flex justify-between font-mono text-[11px] text-[#31485e]">
                                    <span className="flex items-center gap-1 text-[#697b9c]">
                                      <Cpu className="h-3 w-3 text-[#087bff]" aria-hidden="true" /> CPU
                                    </span>
                                    <span
                                      className={`font-bold tabular-nums ${
                                        cpu !== null && cpu > 80 ? 'text-[#b41835]' : 'text-[#0b1636]'
                                      }`}
                                    >
                                      {cpu === null ? '—' : `${cpu.toFixed(1)}%`}
                                    </span>
                                  </div>
                                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e2ecf6]">
                                    <div
                                      className={`h-full transition-all duration-300 ${
                                        cpu === null ? 'bg-[#cbd7e6]' : cpu > 80 ? 'bg-[#dc2626]' : 'bg-[#087bff]'
                                      }`}
                                      style={{ width: `${Math.min(100, Math.max(0, cpu ?? 0))}%` }}
                                    />
                                  </div>
                                </div>

                                {/* Memory */}
                                <div>
                                  <div className="mb-0.5 flex justify-between font-mono text-[11px] text-[#31485e]">
                                    <span className="flex items-center gap-1 text-[#697b9c]">
                                      <HardDrive className="h-3 w-3 text-[#147468]" aria-hidden="true" /> 内存
                                    </span>
                                    <span
                                      className={`font-bold tabular-nums ${
                                        mem !== null && mem > 90 ? 'text-[#9a5b00]' : 'text-[#0b1636]'
                                      }`}
                                    >
                                      {mem === null ? '—' : `${mem.toFixed(1)}%`} ({memUsed} / {memLimit})
                                    </span>
                                  </div>
                                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e2ecf6]">
                                    <div
                                      className={`h-full transition-all duration-300 ${
                                        mem === null ? 'bg-[#cbd7e6]' : mem > 90 ? 'bg-[#d97706]' : 'bg-[#147468]'
                                      }`}
                                      style={{ width: `${Math.min(100, Math.max(0, mem ?? 0))}%` }}
                                    />
                                  </div>
                                </div>

                                {/* Bandwidth & Conns Block */}
                                <AdmissionStatus data={sec.admission} stale={Boolean(c.alerts?.stale)} compact />
                                <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                                  <div className="rounded-lg border border-[#d2dfec] bg-[#f4f8fd] p-2">
                                    <div className="flex items-center justify-between text-[10px] text-[#697b9c]">
                                      <span className="flex items-center gap-1">
                                        <Activity className="h-2.5 w-2.5 text-[#087bff]" aria-hidden="true" /> 带宽
                                      </span>
                                      {c.alerts?.traffic_imbalance && (
                                        <span
                                          className="flex items-center gap-0.5 rounded-sm border border-[#f7d58b] bg-[#fef6e4] px-1 text-[9px] font-bold text-[#9a5b00]"
                                          title={`出入流量失衡: ${c.alerts.traffic_imbalance_ratio}x`}
                                        >
                                          <ArrowUpDown className="h-2.5 w-2.5" aria-hidden="true" />
                                          <span>{c.alerts.traffic_imbalance_ratio}x</span>
                                        </span>
                                      )}
                                    </div>
                                    <div className="mt-1 flex items-center justify-between font-bold text-[#0b1636] tabular-nums">
                                      <span className="flex items-center text-[#147468]">
                                        <ArrowDownLeft className="mr-0.5 h-3 w-3" aria-hidden="true" />
                                        {rxMbps === null ? '—' : `${rxMbps}M`}
                                      </span>
                                      <span className="flex items-center text-[#087bff]">
                                        <ArrowUpRight className="mr-0.5 h-3 w-3" aria-hidden="true" />
                                        {txMbps === null ? '—' : `${txMbps}M`}
                                      </span>
                                    </div>
                                    <div className="mt-1 flex items-center justify-between border-t border-[#dce5ef] pt-1 text-[9px] text-[#4a607a]">
                                      <span title={`TCP: ↓ ${c.tcp_rx_bps == null ? '不可用' : `${fmtMbps(c.tcp_rx_bps)}M`} / ↑ ${c.tcp_tx_bps == null ? '不可用' : `${fmtMbps(c.tcp_tx_bps)}M`}`}>
                                        <span className="font-bold text-[#0657b8]">T:</span> {c.tcp_rx_bps == null ? '—' : fmtMbps(c.tcp_rx_bps)}/{c.tcp_tx_bps == null ? '—' : fmtMbps(c.tcp_tx_bps)}M
                                      </span>
                                      <span title={`UDP: ↓ ${c.udp_rx_bps == null ? '不可用' : `${fmtMbps(c.udp_rx_bps)}M`} / ↑ ${c.udp_tx_bps == null ? '不可用' : `${fmtMbps(c.udp_tx_bps)}M`}`}>
                                        <span className="font-bold text-violet-700">U:</span> {c.udp_rx_bps == null ? '—' : fmtMbps(c.udp_rx_bps)}/{c.udp_tx_bps == null ? '—' : fmtMbps(c.udp_tx_bps)}M
                                      </span>
                                    </div>
                                  </div>

                                  <div className="rounded-lg border border-[#d2dfec] bg-[#f4f8fd] p-2">
                                    <span className="flex items-center gap-1 text-[10px] text-[#697b9c]">
                                      <Layers className="h-2.5 w-2.5 text-[#ff6b00]" aria-hidden="true" /> 连接/进程
                                    </span>
                                    <div className="mt-1 flex items-center justify-between font-bold text-[#0b1636] tabular-nums">
                                      <span>{c.conn_count ?? '—'} conn</span>
                                      <span>{sec.process_count ?? '—'} proc</span>
                                    </div>
                                    <div className="mt-2 text-right font-mono text-[9px] text-[#697b9c]">
                                      更新: {c.timestamp_iso_utc8?.split(' ')[1] || '时间未知'}
                                    </div>
                                  </div>
                                </div>

                                {/* Risk Banner */}
                                {risk.hasRisk && risk.reasons.length > 0 && (
                                  <div
                                    className={`mt-2 flex items-center justify-between gap-1.5 rounded-lg border p-1.5 text-xs ${
                                      risk.isCritical
                                        ? 'border-[#f9b8c4] bg-[#ffeef1] text-[#b41835]'
                                        : 'border-[#f7d58b] bg-[#fef6e4] text-[#9a5b00]'
                                    }`}
                                  >
                                    <div className="flex min-w-0 flex-1 items-center gap-1">
                                      {risk.isCritical ? (
                                        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                                      ) : (
                                        <AlertCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
                                      )}
                                      <span className="truncate text-[11px] font-semibold">
                                        {risk.reasons[0]}
                                      </span>
                                    </div>
                                    {risk.reasons.length > 1 && (
                                      <span className="shrink-0 rounded-sm bg-white px-1 font-mono text-[9px] font-bold">
                                        +{risk.reasons.length - 1}
                                      </span>
                                    )}
                                  </div>
                                )}
                              </div>
                            </div>

                            {/* Actions Footer */}
                            <div className="mt-3 flex items-center justify-end gap-1.5 border-t border-[#dce5ef] pt-2.5">
                              {risk.canRemediate ? (
                                <div className="flex flex-wrap items-center justify-end gap-1.5">
                                  <button
                                    type="button"
                                    disabled={submittingKey === `${c.host_id}-${c.runtime}-${c.project || ''}-${c.container_name}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setPendingDisposition({
                                        target: { host_id: c.host_id, runtime: c.runtime, project: c.project, container_name: c.container_name, alert_id: risk.actionableAlert?.id },
                                        decision: 'deny',
                                      });
                                    }}
                                    className="flex items-center gap-1 rounded-lg border border-[#f9b8c4] bg-[#ffeef1] px-2.5 py-1.5 text-xs font-semibold text-[#b41835] transition-colors hover:border-[#fb7185] hover:bg-[#ffe4e6] disabled:opacity-50"
                                    title="定向处置违规进程或停止非合规服务"
                                  >
                                    <Ban className="h-3 w-3" aria-hidden="true" />
                                    <span>
                                      {submittingKey === `${c.host_id}-${c.runtime}-${c.project || ''}-${c.container_name}`
                                        ? '处理中...'
                                        : '定向处置'}
                                    </span>
                                  </button>

                                  <button
                                    type="button"
                                    disabled={submittingKey === `${c.host_id}-${c.runtime}-${c.project || ''}-${c.container_name}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setPendingDisposition({
                                        target: { host_id: c.host_id, runtime: c.runtime, project: c.project, container_name: c.container_name, alert_id: risk.actionableAlert?.id },
                                        decision: 'allow_silent',
                                      });
                                    }}
                                    className="flex items-center gap-1 rounded-lg border border-[#cedae7] bg-white px-2 py-1.5 text-xs font-semibold text-[#31485e] transition-colors hover:border-[#147468] hover:bg-[#e6f7f4] hover:text-[#147468] disabled:opacity-50"
                                    title="添加放行策略不再告警"
                                  >
                                    <Check className="h-3 w-3 text-[#147468]" aria-hidden="true" />
                                    <span>放行</span>
                                  </button>

                                  <button
                                    type="button"
                                    onClick={() =>
                                      onSelectContainer({
                                        host_id: c.host_id,
                                        runtime: c.runtime,
                                        project: c.project,
                                        container_name: c.container_name,
                                        alert_id: risk.actionableAlert?.id,
                                      })
                                    }
                                    className="flex items-center gap-1 rounded-lg border border-[#a9d1ff] bg-[#e8f3ff] px-2.5 py-1.5 text-xs font-semibold text-[#0657b8] transition-colors hover:border-[#087bff] hover:bg-[#d7eaff]"
                                    title="查看容器详细指标与诊断"
                                  >
                                    <Sparkles className="h-3 w-3" aria-hidden="true" />
                                    <span>排查</span>
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onSelectContainer({
                                      host_id: c.host_id,
                                      runtime: c.runtime,
                                      project: c.project,
                                      container_name: c.container_name,
                                      alert_id: risk.actionableAlert?.id,
                                    })
                                  }
                                  className="flex items-center gap-1.5 rounded-lg border border-[#a9d1ff] bg-[#e8f3ff] px-3 py-1.5 text-xs font-semibold text-[#0657b8] transition-colors hover:border-[#087bff] hover:bg-[#d7eaff]"
                                >
                                  <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                                  <span>深度排查</span>
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
        {matchingHostIds.length === 0 && visibleOfflineHostIds.length === 0 && (
          <div className="rn2-card border-dashed p-8 text-center text-sm text-[#697b9c]">
            {filterState === 'stale' ? '当前没有离线主机或旧容器快照。' : '当前没有新鲜容器采样；过期快照已隐藏并保留在历史数据中。'}
          </div>
        )}
      </div>

      {visibleOfflineHostIds.length > 0 && (
        <section className="space-y-3 pt-2" aria-label="离线主机与旧容器快照摘要">
          <div className="flex flex-wrap items-end justify-between gap-2 border-b border-[#cedae7] pb-2">
            <div>
              <h2 className="text-sm font-bold text-[#0b1636]">没有新鲜容器数据的主机</h2>
              <p className="mt-1 text-xs text-[#697b9c]">当前容器列表只显示主机最新上报中的容器。旧容器明细已隐藏，历史采样仍可查询。</p>
            </div>
            <span className="rn2-pill rn2-pill-amber">{visibleOfflineHostIds.length} 组需核验</span>
          </div>
          {visibleOfflineHostIds.map((hostId) => {
            const items = offlineHostMap[hostId].slice().sort((a, b) => a.container_name.localeCompare(b.container_name));
            const latestHeartbeat = items.reduce((result, item) => Number(item.host_last_seen || 0) > Number(result.host_last_seen || 0) ? item : result, items[0]);
            const latestSample = items.reduce((result, item) => Number(item.timestamp || 0) > Number(result.timestamp || 0) ? item : result, items[0]);
            const hostIsOffline = items.length > 0 && items.every((item) => item.alerts?.host_stale === true);
            const hostIsOnline = items.some((item) => item.alerts?.host_stale === false);
            const sampleIsStale = items.some((item) => item.alerts?.stale === true);
            const hostReportTime = Number(latestSample.host_report_timestamp || latestSample.timestamp || 0);
            const newerHostReportExists = hostReportTime > Number(latestSample.timestamp || 0);
            const hostStateLabel = hostIsOffline ? '主机离线' : hostIsOnline ? '主机在线' : '主机心跳未知';
            const hostStatePill = hostIsOnline
              ? 'rn2-pill-teal'
              : hostIsOffline
              ? 'rn2-pill-crimson'
              : 'rn2-pill-slate';
            const hostHeartbeatAge = Number(latestHeartbeat.host_offline_seconds);
            const containerSampleAge = Number(latestSample.offline_seconds);
            const sampleStateLabel = newerHostReportExists
              ? '旧快照未出现在最新清单'
              : sampleIsStale
                ? '仅保留过期历史快照'
                : '仅保留最后容器快照';
            return (
              <article key={`offline-${hostId}`} className="rn2-card overflow-hidden border-[#f7d58b]">
                <div className="flex min-h-14 flex-wrap items-center justify-between gap-3 p-3.5">
                  <span className="flex min-w-0 flex-wrap items-center gap-2">
                    <Server className="h-4 w-4 shrink-0 text-[#d97706]" aria-hidden="true" />
                    <strong className="break-all font-mono text-sm text-[#0b1636]">{hostId}</strong>
                    <span className={`rn2-pill rn2-pill-sm ${hostStatePill}`}>{hostStateLabel}</span>
                    <span className="rn2-pill rn2-pill-sm rn2-pill-amber">{sampleStateLabel}</span>
                    <span className="font-mono text-[11px] text-[#697b9c]">v{latestHeartbeat.agent_version || '未知'}</span>
                    <HostReachabilityBadge hostId={hostId} surface="light" />
                  </span>
                  <span className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#4a607a] tabular-nums">
                    <span>主机心跳：{latestHeartbeat.host_last_seen_iso_utc8 || '未知'} · {formatSnapshotAge(hostHeartbeatAge)}</span>
                    <span>容器采样：{latestSample.timestamp_iso_utc8 || '未知'} · {formatSnapshotAge(containerSampleAge)}</span>
                    <span className="font-semibold text-[#0b1636]">{items.length} 条旧快照已隐藏</span>
                  </span>
                </div>
              </article>
            );
          })}
        </section>
      )}

      {/* Global Confirmation Dialog */}
      <ConfirmDialog
        open={Boolean(pendingDisposition)}
        {...pendingCopy}
        isSubmitting={
          pendingDisposition
            ? submittingKey ===
              `${pendingDisposition.target.host_id}-${pendingDisposition.target.runtime}-${
                pendingDisposition.target.project || ''
              }-${pendingDisposition.target.container_name}`
            : false
        }
        onCancel={() => setPendingDisposition(null)}
        onConfirm={async () => {
          if (!pendingDisposition) return;
          const disposition = pendingDisposition;
          await handleContainerDisposition(disposition.target, disposition.decision);
          setPendingDisposition(null);
        }}
      />
    </section>
  );
});
