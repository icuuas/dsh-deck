import { useMemo, useState } from 'react';
import type {
  DownloadProgress,
  FullOverviewPayload,
  ParseLineError,
  ResidentialProxyView,
  SubscriptionSource,
  VpnChannel,
} from '@shared/types';
import {
  copyWithFeedback,
  formatBytes,
  formatDateTime,
  invokeIpc,
  IpcInvokeError,
  type ToastKind,
} from '../lib/ipc-client';
import { ModalDialog } from './ModalDialog';

export interface VpnChannelsTabProps {
  overview: FullOverviewPayload;
  downloadProgress: DownloadProgress | null;
  onRefresh: () => Promise<void>;
  notify: (kind: ToastKind, message: string) => void;
}

type VpnSubView = 'channels' | 'nodes' | 'subscriptions' | 'residential';

const FAILOVER_LABELS: Record<string, string> = {
  healthy: '正常',
  switching: '切备中',
  degraded: '降级退避',
};

const NODE_SOURCE_LABELS: Record<string, string> = {
  link: '分享链接',
  yaml: 'YAML 片段',
  subscription: '远程订阅',
  local_client: '本机导入',
};

export function VpnChannelsTab({
  overview,
  downloadProgress,
  onRefresh,
  notify,
}: VpnChannelsTabProps) {
  const [subView, setSubView] = useState<VpnSubView>('channels');
  const [busyKey, setBusyKey] = useState<string | null>(null);

  // 下载内核弹窗
  const [dlOpen, setDlOpen] = useState(false);
  const [dlVariant, setDlVariant] = useState<'auto' | 'v3' | 'v2' | 'v1' | 'compatible'>('auto');
  const [dlMirror, setDlMirror] = useState(overview.network.githubMirrorPrefix || '');

  // 通道编辑弹窗
  const [chModalOpen, setChModalOpen] = useState(false);
  const [chEditId, setChEditId] = useState<string | undefined>(undefined);
  const [chName, setChName] = useState('');
  const [chEnabled, setChEnabled] = useState(true);
  const [chHost, setChHost] = useState('');
  const [chPort, setChPort] = useState(0);
  const [chSelectedNode, setChSelectedNode] = useState('');
  const [chResidentialId, setChResidentialId] = useState('');
  const [chFallbacks, setChFallbacks] = useState<string[]>([]);
  const [chAutoRegion, setChAutoRegion] = useState(true);
  const [chAutoFailover, setChAutoFailover] = useState(true);
  const [chThreshold, setChThreshold] = useState(3);
  const [chNote, setChNote] = useState('');

  // 节点切撞 IP 二阶段确认
  const [nodeCollisionPrompt, setNodeCollisionPrompt] = useState<{
    channelId: string;
    nodeName: string;
    message: string;
  } | null>(null);

  // 分享链接 / YAML 导入弹窗
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareText, setShareText] = useState('');
  const [shareErrors, setShareErrors] = useState<ParseLineError[]>([]);
  const [yamlModalOpen, setYamlModalOpen] = useState(false);
  const [yamlText, setYamlText] = useState('');
  const [yamlErrors, setYamlErrors] = useState<ParseLineError[]>([]);

  // 节点池筛选与勾选
  const [nodeFilter, setNodeFilter] = useState('');
  const [selectedNodeIds, setSelectedNodeIds] = useState<string[]>([]);

  // 订阅弹窗
  const [subModalOpen, setSubModalOpen] = useState(false);
  const [subEditId, setSubEditId] = useState<string | undefined>(undefined);
  const [subName, setSubName] = useState('');
  const [subUrl, setSubUrl] = useState('');
  const [subUa, setSubUa] = useState('');
  const [subProxyChannelId, setSubProxyChannelId] = useState('');
  const [subAutoHours, setSubAutoHours] = useState(24);
  const [subEnabled, setSubEnabled] = useState(true);

  // 住宅落地代理弹窗
  const [resModalOpen, setResModalOpen] = useState(false);
  const [resEditTarget, setResEditTarget] = useState<ResidentialProxyView | null>(null);
  const [resName, setResName] = useState('');
  const [resProtocol, setResProtocol] = useState<'socks5' | 'http'>('socks5');
  const [resHost, setResHost] = useState('');
  const [resPort, setResPort] = useState(1080);
  const [resUsername, setResUsername] = useState('');
  const [resPassword, setResPassword] = useState('');
  const [resTls, setResTls] = useState(false);
  const [resSkipVerify, setResSkipVerify] = useState(false);
  const [resUdp, setResUdp] = useState(true);
  const [resNote, setResNote] = useState('');
  const [revealedResPwd, setRevealedResPwd] = useState<Record<string, string>>({});

  const residentialMap = useMemo(
    () => new Map(overview.residentialProxies.map((r) => [r.id, r])),
    [overview.residentialProxies],
  );

  const channelBoundInstanceGateway = useMemo(() => {
    const map = new Map<string, string>();
    for (const inst of overview.instances) {
      if (inst.proxyMode === 'vpn_channel' && inst.vpnChannelId && !map.has(inst.vpnChannelId)) {
        const rt = overview.instanceRuntimes[inst.id];
        map.set(
          inst.vpnChannelId,
          rt?.gatewayBaseUrl || `http://${inst.gatewayHost}:${inst.gatewayPort}/v1`,
        );
      }
    }
    return map;
  }, [overview.instances, overview.instanceRuntimes]);

  const filteredNodes = useMemo(() => {
    const q = nodeFilter.trim().toLowerCase();
    if (!q) return overview.clashProxies;
    return overview.clashProxies.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.type.toLowerCase().includes(q) ||
        (n.region || '').toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q),
    );
  }, [overview.clashProxies, nodeFilter]);

  // ---- Mihomo 内核操作 ----
  const handleMihomoAction = async (action: 'start' | 'stop' | 'restart' | 'detect'): Promise<void> => {
    setBusyKey(`mihomo:${action}`);
    try {
      if (action === 'start') {
        await invokeIpc('mihomo:start');
        notify('ok', 'Mihomo 副核已启动');
      } else if (action === 'stop') {
        await invokeIpc('mihomo:stop');
        notify('ok', 'Mihomo 副核已停止');
      } else if (action === 'restart') {
        await invokeIpc('mihomo:restart');
        notify('ok', 'Mihomo 副核已重启');
      } else {
        const res = await invokeIpc('mihomo:detect');
        notify(
          res.found ? 'ok' : 'warn',
          res.found ? `探测到 Mihomo：${res.exePath}` : '未检测到本地 Mihomo 内核，可手选或一键下载',
        );
      }
      await onRefresh();
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSelectMihomoPath = async (): Promise<void> => {
    try {
      const pick = await invokeIpc('app:selectFileOrDirectory', {
        mode: 'openFile',
        title: '选择 Mihomo 内核可执行文件',
        filters: [{ name: '可执行文件', extensions: ['exe', '*'] }],
      });
      if (!pick.canceled && pick.paths[0]) {
        await invokeIpc('app:updateSettings', { paths: { mihomoExe: pick.paths[0] } });
        await invokeIpc('mihomo:detect', pick.paths[0]);
        await onRefresh();
        notify('ok', '已更新 Mihomo 内核路径');
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleDownloadOfficial = async (): Promise<void> => {
    setBusyKey('mihomo:download');
    try {
      const res = await invokeIpc('mihomo:downloadOfficial', {
        variant: dlVariant,
        mirrorPrefix: dlMirror.trim() || undefined,
      });
      setDlOpen(false);
      await onRefresh();
      notify('ok', `已下载并校验 Mihomo ${res.version}`);
    } catch (err) {
      notify('danger', `下载失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  // ---- 通道操作 ----
  const openChannelModal = (ch?: VpnChannel): void => {
    if (ch) {
      setChEditId(ch.id);
      setChName(ch.name);
      setChEnabled(ch.enabled);
      setChHost(ch.listenHost);
      setChPort(ch.listenPort);
      setChSelectedNode(ch.selectedNodeName);
      setChResidentialId(ch.chainedResidentialId ?? '');
      setChFallbacks(ch.fallbackNodeNames);
      setChAutoRegion(ch.autoRegionFallback);
      setChAutoFailover(ch.autoFailoverEnabled);
      setChThreshold(ch.failoverThreshold);
      setChNote(ch.note ?? '');
    } else {
      setChEditId(undefined);
      setChName(`通道 ${overview.vpnChannels.length + 1}`);
      setChEnabled(true);
      setChHost('');
      setChPort(0);
      setChSelectedNode(overview.clashProxies[0]?.name ?? '');
      setChResidentialId('');
      setChFallbacks([]);
      setChAutoRegion(true);
      setChAutoFailover(true);
      setChThreshold(3);
      setChNote('');
    }
    setChModalOpen(true);
  };

  const handleSaveChannel = async (): Promise<void> => {
    if (!chName.trim()) {
      notify('warn', '通道名称不能为空');
      return;
    }
    setBusyKey('ch:save');
    try {
      await invokeIpc('vpn:upsertChannel', {
        ...(chEditId ? { id: chEditId } : {}),
        name: chName.trim(),
        enabled: chEnabled,
        listenHost: chHost.trim(),
        listenPort: Number(chPort) || 0,
        selectedNodeName: chSelectedNode,
        chainedResidentialId: chResidentialId,
        fallbackNodeNames: chFallbacks,
        autoRegionFallback: chAutoRegion,
        autoFailoverEnabled: chAutoFailover,
        failoverThreshold: Number(chThreshold) || 3,
        note: chNote.trim(),
      });
      setChModalOpen(false);
      await onRefresh();
      notify('ok', `已保存通道「${chName.trim()}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleChannel = async (ch: VpnChannel): Promise<void> => {
    setBusyKey(`ch:toggle:${ch.id}`);
    try {
      await invokeIpc('vpn:upsertChannel', { ...ch, enabled: !ch.enabled });
      await onRefresh();
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSelectChannelNode = async (
    channelId: string,
    nodeName: string,
    ignoreCollisionOnce = false,
  ): Promise<void> => {
    setBusyKey(`ch:node:${channelId}`);
    try {
      await invokeIpc('vpn:selectChannelNode', { channelId, nodeName, ignoreCollisionOnce });
      setNodeCollisionPrompt(null);
      await onRefresh();
      notify('ok', `已切换节点至「${nodeName}」`);
    } catch (err) {
      if (err instanceof IpcInvokeError && err.code === 'IP_COLLISION' && !ignoreCollisionOnce) {
        setNodeCollisionPrompt({ channelId, nodeName, message: err.message });
      } else {
        notify('danger', err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeChannelEgress = async (channelId: string): Promise<void> => {
    setBusyKey(`ch:probe:${channelId}`);
    try {
      const res = await invokeIpc('vpn:probeChannelEgress', channelId);
      await onRefresh();
      if (res.egress.ok) {
        notify('ok', `通道出口 IP：${res.egress.ip} (${res.egress.country || res.egress.source})`);
      } else {
        notify('warn', res.egress.error || '出口探测未成功');
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeAllEgress = async (): Promise<void> => {
    setBusyKey('probeAll');
    try {
      await invokeIpc('vpn:probeAllEgress');
      await onRefresh();
      notify('ok', '已完成全部通道出口探测');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleSelectNonColliding = async (channelId: string): Promise<void> => {
    setBusyKey(`ch:noncol:${channelId}`);
    try {
      const res = await invokeIpc('vpn:selectNonCollidingFallback', channelId);
      setNodeCollisionPrompt(null);
      await onRefresh();
      notify(res.switched ? 'ok' : 'warn', res.switched ? `已切至无碰撞节点：${res.nodeName}` : res.reason || '未找到可用无碰撞节点');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleTriggerFailover = async (channelId: string): Promise<void> => {
    setBusyKey(`ch:fail:${channelId}`);
    try {
      const res = await invokeIpc('vpn:triggerChannelFailover', channelId);
      await onRefresh();
      notify(res.switched ? 'ok' : 'warn', res.switched ? `已切备至：${res.newNode}` : res.reason || '无可用备用节点');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteChannel = async (ch: VpnChannel): Promise<void> => {
    setBusyKey(`ch:del:${ch.id}`);
    try {
      await invokeIpc('vpn:deleteChannel', ch.id);
      await onRefresh();
      notify('ok', `已删除通道「${ch.name}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  // ---- 节点导入与测速 ----
  const handleParseShareLinks = async (): Promise<void> => {
    if (!shareText.trim()) {
      notify('warn', '请粘贴至少一条代理分享链接');
      return;
    }
    setBusyKey('parse:share');
    try {
      const res = await invokeIpc('vpn:parseShareLinks', { input: shareText, saveToPool: true });
      setShareErrors(res.errors);
      await onRefresh();
      if (res.errors.length === 0) {
        setShareModalOpen(false);
        setShareText('');
        notify('ok', `成功导入 ${res.added.length} 个节点`);
      } else {
        notify('warn', `导入 ${res.added.length} 个节点，另有 ${res.errors.length} 行解析失败`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleParseYaml = async (): Promise<void> => {
    if (!yamlText.trim()) {
      notify('warn', '请粘贴 Clash YAML 节点片段');
      return;
    }
    setBusyKey('parse:yaml');
    try {
      const res = await invokeIpc('vpn:parseYamlNodes', { yamlText, saveToPool: true });
      setYamlErrors(res.errors);
      await onRefresh();
      if (res.errors.length === 0) {
        setYamlModalOpen(false);
        setYamlText('');
        notify('ok', `成功导入 ${res.added.length} 个 YAML 节点`);
      } else {
        notify('warn', `导入 ${res.added.length} 个节点，另有 ${res.errors.length} 条存在问题`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleImportLocalClient = async (): Promise<void> => {
    setBusyKey('import:local');
    try {
      const res = await invokeIpc('vpn:importLocalClient', {
        client: 'clash-verge-rev',
        saveToPool: true,
      });
      await onRefresh();
      notify(
        'ok',
        `已只读导入 ${res.added.length} 个节点（来源：${res.result.sourcePath}，过滤信息项 ${res.result.filteredInfoCount} 个）`,
      );
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleTestNodeDelay = async (nodeName: string, channelId?: string): Promise<void> => {
    setBusyKey(`delay:${nodeName}`);
    try {
      const res = await invokeIpc('vpn:testNodeDelay', { nodeName, channelId });
      await onRefresh();
      if (res.delayMs !== null) {
        notify('ok', `${nodeName} 延迟：${res.delayMs} ms`);
      } else {
        notify('warn', `${nodeName} 测速失败：${res.error || '超时'}`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleTestAllNodes = async (): Promise<void> => {
    setBusyKey('delay:all');
    try {
      const res = await invokeIpc('vpn:testAllNodesDelay', { limit: 120 });
      await onRefresh();
      const okCount = res.filter((r) => r.delayMs !== null).length;
      notify('ok', `测速完成：${okCount}/${res.length} 个节点连通`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRemoveSelectedNodes = async (): Promise<void> => {
    if (selectedNodeIds.length === 0) return;
    setBusyKey('nodes:remove');
    try {
      const res = await invokeIpc('vpn:removeNodes', selectedNodeIds);
      setSelectedNodeIds([]);
      await onRefresh();
      notify('ok', `已删除 ${res.removed} 个节点`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  // ---- 远程订阅 ----
  const openSubModal = (sub?: SubscriptionSource): void => {
    if (sub) {
      setSubEditId(sub.id);
      setSubName(sub.name);
      setSubUrl(sub.url);
      setSubUa(sub.userAgent ?? '');
      setSubProxyChannelId(sub.useProxyChannelId ?? '');
      setSubAutoHours(sub.autoUpdateHours ?? 24);
      setSubEnabled(sub.enabled);
    } else {
      setSubEditId(undefined);
      setSubName('');
      setSubUrl('');
      setSubUa('');
      setSubProxyChannelId('');
      setSubAutoHours(24);
      setSubEnabled(true);
    }
    setSubModalOpen(true);
  };

  const handleSaveSubscription = async (): Promise<void> => {
    if (!subUrl.trim()) {
      notify('warn', '请输入订阅 URL');
      return;
    }
    setBusyKey('sub:save');
    try {
      if (subEditId) {
        await invokeIpc('vpn:updateSubscription', {
          id: subEditId,
          patch: {
            name: subName.trim() || undefined,
            url: subUrl.trim(),
            enabled: subEnabled,
            userAgent: subUa.trim(),
            useProxyChannelId: subProxyChannelId,
            autoUpdateHours: Number(subAutoHours) || 0,
          },
        });
        notify('ok', '已更新订阅设置');
      } else {
        const res = await invokeIpc('vpn:addSubscription', {
          name: subName.trim() || undefined,
          url: subUrl.trim(),
          userAgent: subUa.trim() || undefined,
          useProxyChannelId: subProxyChannelId || undefined,
          autoUpdateHours: Number(subAutoHours) || 0,
        });
        notify('ok', `已添加订阅「${res.subscription.name}」，获取 ${res.nodeCount} 个节点`);
      }
      setSubModalOpen(false);
      await onRefresh();
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRefreshSub = async (id: string): Promise<void> => {
    setBusyKey(`sub:refresh:${id}`);
    try {
      const res = await invokeIpc('vpn:refreshSubscription', id);
      await onRefresh();
      notify('ok', `已刷新订阅「${res.subscription.name}」，当前 ${res.nodeCount} 个节点`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteSub = async (sub: SubscriptionSource): Promise<void> => {
    setBusyKey(`sub:del:${sub.id}`);
    try {
      await invokeIpc('vpn:deleteSubscription', { id: sub.id, removeNodes: true });
      await onRefresh();
      notify('ok', `已删除订阅「${sub.name}」及其节点`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  // ---- 住宅落地代理 ----
  const openResModal = (item?: ResidentialProxyView): void => {
    if (item) {
      setResEditTarget(item);
      setResName(item.name);
      setResProtocol(item.protocol);
      setResHost(item.host);
      setResPort(item.port);
      setResUsername(item.username ?? '');
      setResPassword('');
      setResTls(Boolean(item.tls));
      setResSkipVerify(Boolean(item.skipCertVerify));
      setResUdp(item.udp !== false);
      setResNote(item.note ?? '');
    } else {
      setResEditTarget(null);
      setResName('');
      setResProtocol('socks5');
      setResHost('');
      setResPort(1080);
      setResUsername('');
      setResPassword('');
      setResTls(false);
      setResSkipVerify(false);
      setResUdp(true);
      setResNote('');
    }
    setResModalOpen(true);
  };

  const handleSaveResidential = async (): Promise<void> => {
    if (!resName.trim() || !resHost.trim()) {
      notify('warn', '名称与主机地址不能为空');
      return;
    }
    setBusyKey('res:save');
    try {
      await invokeIpc('residential:upsert', {
        ...(resEditTarget ? { id: resEditTarget.id } : {}),
        name: resName.trim(),
        protocol: resProtocol,
        host: resHost.trim(),
        port: Number(resPort),
        username: resUsername.trim(),
        password: resPassword || undefined,
        tls: resTls,
        skipCertVerify: resSkipVerify,
        udp: resUdp,
        note: resNote.trim(),
      });
      setResModalOpen(false);
      await onRefresh();
      notify('ok', `已保存住宅落地代理「${resName.trim()}」`);
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevealResPassword = async (id: string): Promise<void> => {
    if (revealedResPwd[id] !== undefined) {
      setRevealedResPwd((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    try {
      const res = await invokeIpc('residential:revealPassword', id);
      setRevealedResPwd((prev) => ({ ...prev, [id]: res.password }));
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    }
  };

  const handleTestResidential = async (id: string): Promise<void> => {
    setBusyKey(`res:test:${id}`);
    try {
      const res = await invokeIpc('residential:test', id);
      await onRefresh();
      if (res.ok) {
        notify(
          'ok',
          `连通正常 (${res.latencyMs} ms)${res.egress?.ip ? ` · 出口 ${res.egress.ip}` : ''}`,
        );
      } else {
        notify('danger', `测试失败：${res.error || '无法连通'}`);
      }
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteResidential = async (id: string): Promise<void> => {
    setBusyKey(`res:del:${id}`);
    try {
      await invokeIpc('residential:delete', id);
      await onRefresh();
      notify('ok', '已删除住宅落地代理');
    } catch (err) {
      notify('danger', err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const { mihomo, ipCollision } = overview;

  return (
    <div className="tab-page">
      <div className="tab-header">
        <div>
          <h2 className="tab-title">VPN 通道与代理池</h2>
          <p className="tab-subtitle">单 Mihomo 副核多端口独立代理、真链式住宅落地、防撞 IP 护栏与掉线自动切备</p>
        </div>
        <div className="subtabs">
          <button
            type="button"
            className={`subtab-btn ${subView === 'channels' ? 'active' : ''}`}
            onClick={() => setSubView('channels')}
          >
            通道控制台 ({overview.vpnChannels.length})
          </button>
          <button
            type="button"
            className={`subtab-btn ${subView === 'nodes' ? 'active' : ''}`}
            onClick={() => setSubView('nodes')}
          >
            节点池与导入 ({overview.clashProxies.length})
          </button>
          <button
            type="button"
            className={`subtab-btn ${subView === 'subscriptions' ? 'active' : ''}`}
            onClick={() => setSubView('subscriptions')}
          >
            远程订阅 ({overview.subscriptions.length})
          </button>
          <button
            type="button"
            className={`subtab-btn ${subView === 'residential' ? 'active' : ''}`}
            onClick={() => setSubView('residential')}
          >
            住宅落地代理 ({overview.residentialProxies.length})
          </button>
        </div>
      </div>

      {/* 顶部 Mihomo 内核控制条 */}
      <div className={`banner ${mihomo.running ? 'ok' : mihomo.error ? 'danger' : ''}`}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className={`status-dot ${mihomo.running ? 'ok' : mihomo.error ? 'danger' : 'neutral'}`} />
            <strong>Mihomo 副核</strong>
            <span className={`badge ${mihomo.running ? 'ok' : ''}`}>
              {mihomo.running ? `运行中${mihomo.version ? ` ${mihomo.version}` : ''}` : '未启动'}
            </span>
            {mihomo.pid && <span className="badge mono-num">PID {mihomo.pid}</span>}
            {mihomo.apiBase && <span className="badge mono-num">API {mihomo.apiBase}</span>}
          </div>
          <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
            内核路径：{mihomo.exePath || overview.paths.mihomoExe || '未配置（可自动探测或一键下载官方内核）'}
            {mihomo.error ? ` · 错误：${mihomo.error}` : ''}
          </div>
          {downloadProgress && downloadProgress.stage !== 'done' && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <div className="quota-track" style={{ width: 220 }}>
                <div
                  className={`quota-fill ${downloadProgress.stage === 'error' ? 'danger' : ''}`}
                  style={{ width: `${Math.min(100, Math.max(0, downloadProgress.percent))}%` }}
                />
              </div>
              <span className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                {downloadProgress.message || downloadProgress.stage} ({downloadProgress.percent}%)
              </span>
            </div>
          )}
        </div>
        <div className="action-row">
          {!mihomo.running ? (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busyKey !== null}
              onClick={() => void handleMihomoAction('start')}
            >
              启动内核
            </button>
          ) : (
            <>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busyKey !== null}
                onClick={() => void handleMihomoAction('restart')}
              >
                重启
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={busyKey !== null}
                onClick={() => void handleMihomoAction('stop')}
              >
                停止
              </button>
            </>
          )}
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyKey !== null}
            onClick={() => void handleMihomoAction('detect')}
          >
            探测内核
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyKey !== null}
            onClick={() => void handleSelectMihomoPath()}
          >
            手选路径
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyKey !== null}
            onClick={() => {
              setDlMirror(overview.network.githubMirrorPrefix || '');
              setDlOpen(true);
            }}
          >
            一键下载官方内核
          </button>
        </div>
      </div>

      {/* 碰撞警告条 */}
      {ipCollision.hasConflict && (
        <div className={`banner ${ipCollision.guardMode === 'strict' ? 'danger' : 'warn'}`}>
          <div>
            <strong>防撞 IP 护栏告警（{ipCollision.guardMode === 'strict' ? '严格阻断' : '警告放行'}）</strong>
            <div className="mono-num" style={{ fontSize: 12, marginTop: 2 }}>
              {ipCollision.collisions
                .map((c) => `${c.ip} ← [${c.ownerNames.join(' / ')}]`)
                .join('；')}
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => void handleProbeAllEgress()}>
            重新探测全部出口
          </button>
        </div>
      )}

      {/* 分段 1：通道控制台 */}
      {subView === 'channels' && (
        <>
          <div className="action-row" style={{ justifyContent: 'space-between' }}>
            <span className="text-secondary">
              每个通道独占回环监听端口，支持链式住宅落地（dialer-proxy）与故障自动切备
            </span>
            <div className="action-row">
              <button
                type="button"
                className="btn"
                disabled={busyKey !== null}
                onClick={() => void handleProbeAllEgress()}
              >
                探测全部出口
              </button>
              <button type="button" className="btn btn-primary" onClick={() => openChannelModal()}>
                新建通道
              </button>
            </div>
          </div>

          {overview.vpnChannels.length === 0 ? (
            <div className="empty-state">尚未创建 VPN 通道，请先导入节点后点击「新建通道」。</div>
          ) : (
            <div className="terminal-list">
              {overview.vpnChannels
                .slice()
                .sort((a, b) => a.index - b.index)
                .map((ch) => {
                  const rt = overview.channelRuntimes[ch.id];
                  const resProxy = ch.chainedResidentialId
                    ? residentialMap.get(ch.chainedResidentialId)
                    : undefined;
                  const httpUrl = rt?.proxyUrl || `http://${ch.listenHost}:${ch.listenPort}`;
                  const socksUrl = rt?.socksUrl || `socks5://${ch.listenHost}:${ch.listenPort}`;
                  const apiUrl = channelBoundInstanceGateway.get(ch.id);

                  return (
                    <div key={ch.id} className="terminal-row">
                      <div
                        className="terminal-rail"
                        style={{
                          backgroundColor: !ch.enabled
                            ? 'var(--status-neutral)'
                            : rt?.failoverState === 'degraded'
                              ? 'var(--status-danger)'
                              : rt?.failoverState === 'switching'
                                ? 'var(--status-warn)'
                                : 'var(--status-ok)',
                        }}
                      />

                      <div className="terminal-col">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <input
                            type="checkbox"
                            checked={ch.enabled}
                            title="启用/停用通道"
                            onChange={() => void handleToggleChannel(ch)}
                          />
                          <strong>{ch.name}</strong>
                          <span
                            className={`badge ${
                              !ch.enabled
                                ? ''
                                : rt?.failoverState === 'degraded'
                                  ? 'danger'
                                  : rt?.failoverState === 'switching'
                                    ? 'warn'
                                    : 'ok'
                            }`}
                          >
                            {ch.enabled
                              ? FAILOVER_LABELS[rt?.failoverState || 'healthy'] || '正常'
                              : '已停用'}
                          </span>
                          {resProxy && <span className="badge info">链式 → {resProxy.name}</span>}
                        </div>
                        <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                          连续失败：{rt?.consecutiveFailures ?? 0}/{ch.failoverThreshold}
                          {rt?.frontDelayMs != null ? ` · 前置 ${rt.frontDelayMs}ms` : ''}
                          {rt?.chainDelayMs != null ? ` · 链式 ${rt.chainDelayMs}ms` : ''}
                        </div>
                      </div>

                      <div className="terminal-col">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <select
                            className="select select-sm"
                            value={ch.selectedNodeName}
                            disabled={busyKey !== null}
                            onChange={(e) => void handleSelectChannelNode(ch.id, e.target.value)}
                          >
                            <option value="">-- 选择前置节点 --</option>
                            {overview.clashProxies.map((n) => (
                              <option key={n.id} value={n.name}>
                                {n.name}
                                {n.lastDelayMs != null ? ` (${n.lastDelayMs}ms)` : ''}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={!ch.selectedNodeName || busyKey !== null}
                            onClick={() => void handleTestNodeDelay(ch.selectedNodeName, ch.id)}
                          >
                            测速
                          </button>
                        </div>
                        <div className="mono-num text-secondary" style={{ fontSize: 11.5 }}>
                          {rt?.egress?.ok
                            ? `出口 ${rt.egress.ip} (${[rt.egress.country, rt.egress.city, rt.egress.isp].filter(Boolean).join(' ')})`
                            : '暂未探测实测出口 IP'}
                        </div>
                      </div>

                      <div className="terminal-col">
                        <div className="action-row" style={{ gap: 4 }}>
                          <span className="mono-num" style={{ fontSize: 11.5 }}>
                            {httpUrl}
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void copyWithFeedback(httpUrl, 'HTTP 代理地址', notify)}
                          >
                            复制 HTTP
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void copyWithFeedback(socksUrl, 'SOCKS5 地址', notify)}
                          >
                            SOCKS5
                          </button>
                          {apiUrl && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void copyWithFeedback(apiUrl, 'OpenAI API 入口', notify)}
                            >
                              API 入口
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="action-row" style={{ justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyKey !== null}
                          onClick={() => void handleProbeChannelEgress(ch.id)}
                        >
                          探测出口
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyKey !== null}
                          onClick={() => void handleSelectNonColliding(ch.id)}
                        >
                          无碰撞备选
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyKey !== null}
                          onClick={() => void handleTriggerFailover(ch.id)}
                        >
                          切备
                        </button>
                        <button type="button" className="btn btn-sm" onClick={() => openChannelModal(ch)}>
                          编辑
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => void handleDeleteChannel(ch)}
                        >
                          删除
                        </button>
                      </div>
                    </div>
                  );
                })}
            </div>
          )}
        </>
      )}

      {/* 分段 2：节点池与多源导入 */}
      {subView === 'nodes' && (
        <>
          <div className="action-row" style={{ justifyContent: 'space-between' }}>
            <div className="action-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setShareErrors([]);
                  setShareModalOpen(true);
                }}
              >
                批量粘贴分享链接
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setYamlErrors([]);
                  setYamlModalOpen(true);
                }}
              >
                粘贴 Clash YAML 节点
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyKey !== null}
                onClick={() => void handleImportLocalClient()}
              >
                从本机代理软件只读导入
              </button>
            </div>
            <div className="action-row">
              <input
                className="input input-sm"
                style={{ width: 200 }}
                value={nodeFilter}
                onChange={(e) => setNodeFilter(e.target.value)}
                placeholder="筛选名称 / 协议 / 地区..."
              />
              <button
                type="button"
                className="btn"
                disabled={busyKey !== null || overview.clashProxies.length === 0}
                onClick={() => void handleTestAllNodes()}
              >
                全部节点测速
              </button>
              {selectedNodeIds.length > 0 && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busyKey !== null}
                  onClick={() => void handleRemoveSelectedNodes()}
                >
                  删除所选 ({selectedNodeIds.length})
                </button>
              )}
            </div>
          </div>

          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 32 }}>
                    <input
                      type="checkbox"
                      checked={
                        filteredNodes.length > 0 &&
                        filteredNodes.every((n) => selectedNodeIds.includes(n.id))
                      }
                      onChange={(e) =>
                        setSelectedNodeIds(e.target.checked ? filteredNodes.map((n) => n.id) : [])
                      }
                    />
                  </th>
                  <th>节点名称</th>
                  <th>协议</th>
                  <th>服务器与端口</th>
                  <th>地区</th>
                  <th>来源</th>
                  <th>延迟</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredNodes.map((n) => (
                  <tr key={n.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={selectedNodeIds.includes(n.id)}
                        onChange={(e) =>
                          setSelectedNodeIds((prev) =>
                            e.target.checked ? [...prev, n.id] : prev.filter((id) => id !== n.id),
                          )
                        }
                      />
                    </td>
                    <td>{n.name}</td>
                    <td>
                      <span className="badge mono-num">{n.type}</span>
                    </td>
                    <td className="mono-num">
                      {n.server}:{n.port}
                    </td>
                    <td>{n.region || '-'}</td>
                    <td>{NODE_SOURCE_LABELS[n.source] ?? n.source}</td>
                    <td className="mono-num">
                      {n.lastDelayMs != null ? (
                        <span className={n.lastDelayMs < 400 ? 'text-ok' : 'text-warn'}>
                          {n.lastDelayMs} ms
                        </span>
                      ) : n.delayError ? (
                        <span className="text-danger">{n.delayError}</span>
                      ) : (
                        <span className="text-muted">未测速</span>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyKey !== null}
                        onClick={() => void handleTestNodeDelay(n.name)}
                      >
                        测速
                      </button>
                    </td>
                  </tr>
                ))}
                {filteredNodes.length === 0 && (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: 24 }}>
                      暂无匹配节点
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* 分段 3：远程订阅 */}
      {subView === 'subscriptions' && (
        <>
          <div className="action-row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary" onClick={() => openSubModal()}>
              添加订阅源
            </button>
          </div>
          {overview.subscriptions.length === 0 ? (
            <div className="empty-state">暂无远程订阅源。点击「添加订阅源」拉取 Clash YAML 或 Base64 订阅。</div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>订阅名称</th>
                    <th>节点数</th>
                    <th>流量配额与到期</th>
                    <th>上次更新</th>
                    <th>状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.subscriptions.map((sub) => {
                    const ui = sub.userInfo;
                    const used = ui ? ui.upload + ui.download : 0;
                    const pct = ui && ui.total > 0 ? Math.min(100, (used / ui.total) * 100) : 0;
                    return (
                      <tr key={sub.id}>
                        <td>
                          <strong>{sub.name}</strong>
                          <div className="mono-num text-muted" style={{ fontSize: 11, maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {sub.url}
                          </div>
                        </td>
                        <td className="mono-num">{sub.nodeCount}</td>
                        <td>
                          {ui ? (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                              <div className="quota-track">
                                <div
                                  className={`quota-fill ${pct > 85 ? 'warn' : ''}`}
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <span className="mono-num text-secondary" style={{ fontSize: 11 }}>
                                {formatBytes(used)} / {formatBytes(ui.total)}
                                {ui.expire > 0 ? ` · 到期 ${formatDateTime(ui.expire * 1000).slice(0, 10)}` : ''}
                              </span>
                            </div>
                          ) : (
                            <span className="text-muted">未提供流量信息</span>
                          )}
                        </td>
                        <td className="mono-num">{formatDateTime(sub.lastUpdatedAt)}</td>
                        <td>
                          {sub.lastError ? (
                            <span className="badge danger">{sub.lastError}</span>
                          ) : (
                            <span className={`badge ${sub.enabled ? 'ok' : ''}`}>
                              {sub.enabled ? '正常' : '已停用'}
                            </span>
                          )}
                        </td>
                        <td>
                          <div className="action-row">
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busyKey !== null}
                              onClick={() => void handleRefreshSub(sub.id)}
                            >
                              刷新
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => openSubModal(sub)}>
                              编辑
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={busyKey !== null}
                              onClick={() => void handleDeleteSub(sub)}
                            >
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* 分段 4：住宅落地代理 */}
      {subView === 'residential' && (
        <>
          <div className="action-row" style={{ justifyContent: 'space-between' }}>
            <span className="text-secondary">
              用于「前置机场节点 + 后置住宅落地代理」真链式代理（dialer-proxy）
            </span>
            <button type="button" className="btn btn-primary" onClick={() => openResModal()}>
              新增落地代理
            </button>
          </div>
          {overview.residentialProxies.length === 0 ? (
            <div className="empty-state">尚未添加住宅或落地代理。</div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>名称</th>
                    <th>协议</th>
                    <th>地址与端口</th>
                    <th>认证</th>
                    <th>实测延迟与出口</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.residentialProxies.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <strong>{item.name}</strong>
                        {item.note && <div className="text-muted" style={{ fontSize: 11 }}>{item.note}</div>}
                      </td>
                      <td>
                        <span className="badge mono-num">{item.protocol.toUpperCase()}</span>
                        {item.tls && <span className="badge" style={{ marginLeft: 4 }}>TLS</span>}
                      </td>
                      <td className="mono-num">
                        {item.host}:{item.port}
                      </td>
                      <td>
                        <div className="action-row">
                          <span className="mono-num">{item.username || '无用户名'}</span>
                          {item.hasPassword && (
                            <>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => void handleRevealResPassword(item.id)}
                              >
                                {revealedResPwd[item.id] !== undefined ? '隐藏密码' : '查看密码'}
                              </button>
                              {revealedResPwd[item.id] !== undefined && (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() =>
                                    void copyWithFeedback(revealedResPwd[item.id], '住宅代理密码', notify)
                                  }
                                >
                                  复制 ({revealedResPwd[item.id]})
                                </button>
                              )}
                            </>
                          )}
                        </div>
                      </td>
                      <td className="mono-num">
                        {item.lastDelayMs != null ? `${item.lastDelayMs} ms` : '-'}
                        {item.lastEgress?.ip ? ` · ${item.lastEgress.ip}` : ''}
                      </td>
                      <td>
                        <div className="action-row">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyKey !== null}
                            onClick={() => void handleTestResidential(item.id)}
                          >
                            测试连通
                          </button>
                          <button type="button" className="btn btn-sm" onClick={() => openResModal(item)}>
                            编辑
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={busyKey !== null}
                            onClick={() => void handleDeleteResidential(item.id)}
                          >
                            删除
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* 一键下载官方 Mihomo 弹窗 */}
      <ModalDialog
        open={dlOpen}
        title="下载官方 Mihomo 内核"
        width="sm"
        busy={busyKey === 'mihomo:download'}
        onClose={() => setDlOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setDlOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'mihomo:download'}
              onClick={() => void handleDownloadOfficial()}
            >
              {busyKey === 'mihomo:download' ? '下载校验中...' : '开始下载'}
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field full">
            <label className="form-label">CPU 指令集变体</label>
            <select
              className="select"
              value={dlVariant}
              onChange={(e) => setDlVariant(e.target.value as typeof dlVariant)}
            >
              <option value="auto">自动匹配</option>
              <option value="v3">amd64-v3 (现代 CPU 推荐)</option>
              <option value="v2">amd64-v2</option>
              <option value="v1">amd64-v1</option>
              <option value="compatible">amd64-compatible</option>
            </select>
          </div>
          <div className="form-field full">
            <label className="form-label">可选加速镜像前缀</label>
            <input
              className="input mono-num"
              value={dlMirror}
              onChange={(e) => setDlMirror(e.target.value)}
              placeholder="留空则直连 GitHub 官方 Release"
            />
          </div>
        </div>
      </ModalDialog>

      {/* 通道新建/编辑弹窗 */}
      <ModalDialog
        open={chModalOpen}
        title={chEditId ? '编辑 VPN 通道' : '新建 VPN 通道'}
        width="lg"
        busy={busyKey === 'ch:save'}
        onClose={() => setChModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setChModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'ch:save'}
              onClick={() => void handleSaveChannel()}
            >
              保存通道
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">通道名称</label>
            <input className="input" value={chName} onChange={(e) => setChName(e.target.value)} />
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end' }}>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={chEnabled}
                onChange={(e) => setChEnabled(e.target.checked)}
              />
              启用该通道独立端口监听
            </label>
          </div>
          <div className="form-field">
            <label className="form-label">监听回环地址（留空自动分配）</label>
            <input
              className="input mono-num"
              value={chHost}
              onChange={(e) => setChHost(e.target.value)}
              placeholder="例如 127.0.0.2"
            />
          </div>
          <div className="form-field">
            <label className="form-label">监听端口（0 为自动分配）</label>
            <input
              type="number"
              className="input mono-num"
              value={chPort}
              onChange={(e) => setChPort(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">前置代理节点</label>
            <select
              className="select"
              value={chSelectedNode}
              onChange={(e) => setChSelectedNode(e.target.value)}
            >
              <option value="">暂不指定</option>
              {overview.clashProxies.map((n) => (
                <option key={n.id} value={n.name}>
                  {n.name}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">链式后置住宅落地代理</label>
            <select
              className="select"
              value={chResidentialId}
              onChange={(e) => setChResidentialId(e.target.value)}
            >
              <option value="">不使用链式落地（直出前置节点）</option>
              {overview.residentialProxies.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.protocol}://{r.host}:{r.port})
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">连续网络故障切备阈值</label>
            <input
              type="number"
              min={1}
              max={20}
              className="input mono-num"
              value={chThreshold}
              onChange={(e) => setChThreshold(Number(e.target.value))}
            />
          </div>
          <div className="form-field" style={{ justifyContent: 'flex-end', gap: 6 }}>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={chAutoFailover}
                onChange={(e) => setChAutoFailover(e.target.checked)}
              />
              开启断线自动切备
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={chAutoRegion}
                onChange={(e) => setChAutoRegion(e.target.checked)}
              />
              允许同地区节点自动补位
            </label>
          </div>
          <div className="form-field full">
            <label className="form-label">显式备用节点队列</label>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, maxHeight: 140, overflowY: 'auto' }}>
              {overview.clashProxies.map((n) => (
                <label key={n.id} className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={chFallbacks.includes(n.name)}
                    onChange={(e) =>
                      setChFallbacks((prev) =>
                        e.target.checked ? [...prev, n.name] : prev.filter((x) => x !== n.name),
                      )
                    }
                  />
                  {n.name}
                </label>
              ))}
              {overview.clashProxies.length === 0 && (
                <span className="text-muted">节点池为空，请先导入节点</span>
              )}
            </div>
          </div>
          <div className="form-field full">
            <label className="form-label">备注</label>
            <input className="input" value={chNote} onChange={(e) => setChNote(e.target.value)} />
          </div>
        </div>
      </ModalDialog>

      {/* 批量粘贴分享链接弹窗 */}
      <ModalDialog
        open={shareModalOpen}
        title="批量粘贴 VPN 分享链接"
        width="lg"
        busy={busyKey === 'parse:share'}
        onClose={() => setShareModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setShareModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'parse:share'}
              onClick={() => void handleParseShareLinks()}
            >
              解析并导入节点池
            </button>
          </>
        }
      >
        <div className="form-field">
          <label className="form-label">
            支持每行一条：vless://、vmess://、trojan://、ss://、hysteria2://、hy2://、anytls://、tuic://、socks5://、http://
          </label>
          <textarea
            className="textarea"
            rows={8}
            value={shareText}
            onChange={(e) => setShareText(e.target.value)}
            placeholder="在此粘贴分享链接或 Base64 节点列表..."
          />
        </div>
        {shareErrors.length > 0 && (
          <div className="banner warn" style={{ marginTop: 10, flexDirection: 'column', alignItems: 'flex-start' }}>
            <strong>以下行解析失败：</strong>
            {shareErrors.map((err, i) => (
              <div key={i} className="mono-num" style={{ fontSize: 11.5 }}>
                第 {err.line} 行：{err.reason}
              </div>
            ))}
          </div>
        )}
      </ModalDialog>

      {/* 粘贴 Clash YAML 弹窗 */}
      <ModalDialog
        open={yamlModalOpen}
        title="粘贴 Clash / Mihomo YAML 节点片段"
        width="lg"
        busy={busyKey === 'parse:yaml'}
        onClose={() => setYamlModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setYamlModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'parse:yaml'}
              onClick={() => void handleParseYaml()}
            >
              解析并导入节点池
            </button>
          </>
        }
      >
        <div className="form-field">
          <label className="form-label">粘贴 proxies: 片段或完整 Clash YAML 配置</label>
          <textarea
            className="textarea"
            rows={10}
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
          />
        </div>
        {yamlErrors.length > 0 && (
          <div className="banner warn" style={{ marginTop: 10, flexDirection: 'column', alignItems: 'flex-start' }}>
            <strong>部分节点被跳过或出错：</strong>
            {yamlErrors.map((err, i) => (
              <div key={i} className="mono-num" style={{ fontSize: 11.5 }}>
                第 {err.line} 项：{err.reason}
              </div>
            ))}
          </div>
        )}
      </ModalDialog>

      {/* 添加/编辑订阅弹窗 */}
      <ModalDialog
        open={subModalOpen}
        title={subEditId ? '编辑远程订阅' : '添加远程订阅'}
        width="md"
        busy={busyKey === 'sub:save'}
        onClose={() => setSubModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setSubModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'sub:save'}
              onClick={() => void handleSaveSubscription()}
            >
              保存并拉取
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field full">
            <label className="form-label">订阅地址 (URL)</label>
            <input
              className="input mono-num"
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
              placeholder="https://example.com/sub"
            />
          </div>
          <div className="form-field">
            <label className="form-label">订阅名称（可选）</label>
            <input className="input" value={subName} onChange={(e) => setSubName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">拉取代理通道（可选）</label>
            <select
              className="select"
              value={subProxyChannelId}
              onChange={(e) => setSubProxyChannelId(e.target.value)}
            >
              <option value="">直连拉取</option>
              {overview.vpnChannels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">自定义 User-Agent</label>
            <input
              className="input mono-num"
              value={subUa}
              onChange={(e) => setSubUa(e.target.value)}
              placeholder="默认 clash.meta/v1.19.0"
            />
          </div>
          <div className="form-field">
            <label className="form-label">自动更新周期（小时）</label>
            <input
              type="number"
              min={0}
              max={720}
              className="input mono-num"
              value={subAutoHours}
              onChange={(e) => setSubAutoHours(Number(e.target.value))}
            />
          </div>
          {subEditId && (
            <div className="form-field full">
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={subEnabled}
                  onChange={(e) => setSubEnabled(e.target.checked)}
                />
                启用该订阅源
              </label>
            </div>
          )}
        </div>
      </ModalDialog>

      {/* 住宅落地代理弹窗 */}
      <ModalDialog
        open={resModalOpen}
        title={resEditTarget ? `编辑落地代理：${resEditTarget.name}` : '新增住宅落地代理'}
        width="md"
        busy={busyKey === 'res:save'}
        onClose={() => setResModalOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setResModalOpen(false)}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === 'res:save'}
              onClick={() => void handleSaveResidential()}
            >
              保存代理
            </button>
          </>
        }
      >
        <div className="form-grid">
          <div className="form-field">
            <label className="form-label">代理名称</label>
            <input className="input" value={resName} onChange={(e) => setResName(e.target.value)} />
          </div>
          <div className="form-field">
            <label className="form-label">协议</label>
            <select
              className="select"
              value={resProtocol}
              onChange={(e) => setResProtocol(e.target.value as 'socks5' | 'http')}
            >
              <option value="socks5">SOCKS5</option>
              <option value="http">HTTP / HTTPS</option>
            </select>
          </div>
          <div className="form-field">
            <label className="form-label">主机地址</label>
            <input
              className="input mono-num"
              value={resHost}
              onChange={(e) => setResHost(e.target.value)}
              placeholder="IPv4 / IPv6 / 域名"
            />
          </div>
          <div className="form-field">
            <label className="form-label">端口</label>
            <input
              type="number"
              min={1}
              max={65535}
              className="input mono-num"
              value={resPort}
              onChange={(e) => setResPort(Number(e.target.value))}
            />
          </div>
          <div className="form-field">
            <label className="form-label">用户名（可选）</label>
            <input
              className="input mono-num"
              value={resUsername}
              onChange={(e) => setResUsername(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label">
              {resEditTarget?.hasPassword ? '密码（留空保留原密码）' : '密码（可选）'}
            </label>
            <input
              type="password"
              className="input mono-num"
              value={resPassword}
              onChange={(e) => setResPassword(e.target.value)}
              placeholder={resEditTarget?.hasPassword ? '留空不修改' : '输入认证密码'}
            />
          </div>
          <div className="form-field full">
            <div className="action-row">
              <label className="checkbox-label">
                <input type="checkbox" checked={resUdp} onChange={(e) => setResUdp(e.target.checked)} />
                允许 UDP
              </label>
              <label className="checkbox-label">
                <input type="checkbox" checked={resTls} onChange={(e) => setResTls(e.target.checked)} />
                启用 TLS
              </label>
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={resSkipVerify}
                  onChange={(e) => setResSkipVerify(e.target.checked)}
                />
                跳过证书校验
              </label>
            </div>
          </div>
          <div className="form-field full">
            <label className="form-label">备注</label>
            <input className="input" value={resNote} onChange={(e) => setResNote(e.target.value)} />
          </div>
        </div>
      </ModalDialog>

      {/* 切节点撞 IP 确认弹窗 */}
      <ModalDialog
        open={nodeCollisionPrompt !== null}
        title="切换节点出口 IP 碰撞拦截"
        width="sm"
        busy={busyKey !== null}
        onClose={() => setNodeCollisionPrompt(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setNodeCollisionPrompt(null)}>
              取消
            </button>
            <button
              type="button"
              className="btn"
              onClick={() =>
                nodeCollisionPrompt && void handleSelectNonColliding(nodeCollisionPrompt.channelId)
              }
            >
              自动改选无碰撞节点
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() =>
                nodeCollisionPrompt &&
                void handleSelectChannelNode(
                  nodeCollisionPrompt.channelId,
                  nodeCollisionPrompt.nodeName,
                  true,
                )
              }
            >
              忽略碰撞并强制切换
            </button>
          </>
        }
      >
        <p style={{ margin: 0 }}>{nodeCollisionPrompt?.message}</p>
      </ModalDialog>
    </div>
  );
}
