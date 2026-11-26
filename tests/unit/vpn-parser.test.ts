/**
 * VPN 通用解析器与订阅解码单元测试（覆盖 9 协议分享链接、YAML、订阅解码、Clash Verge 只读导入）
 */
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildClashProxyNodes,
  decodeBase64Flexible,
  decodeSubscriptionPayload,
  deduplicateProxyNames,
  fetchAndDecodeSubscription,
  importLocalProxyClientNodes,
  inferProxyRegion,
  parseContentDispositionFilename,
  parseShareLinks,
  parseSingleShareLink,
  parseSubscriptionUserInfo,
  parseYamlNodes,
  VpnParseError,
} from '../../src/main/vpn-parser';

const createdSandboxes: string[] = [];
const openServers: http.Server[] = [];

function makeSandboxDir(prefix = 'vpn-parser'): string {
  const dir = path.resolve(
    process.cwd(),
    'data',
    `.test-sandbox-${prefix}-${randomBytes(4).toString('hex')}`,
  );
  fs.mkdirSync(dir, { recursive: true });
  createdSandboxes.push(dir);
  return dir;
}

function toUrlSafeBase64NoPad(text: string): string {
  return Buffer.from(text, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

afterEach(async () => {
  while (openServers.length > 0) {
    const srv = openServers.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (createdSandboxes.length > 0) {
    const dir = createdSandboxes.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const dataRoot = path.resolve(process.cwd(), 'data');
  try {
    if (fs.existsSync(dataRoot) && fs.readdirSync(dataRoot).length === 0) {
      fs.rmdirSync(dataRoot);
    }
  } catch {
    // 忽略并发测试仍在占用目录时的 ENOTEMPTY/ENOENT
  }
});

describe('vpn-parser 全协议与订阅单元测试', () => {
  describe('T1: vless:// 全变体与传输层', () => {
    it('应正确解析 Reality（含 pbk/sid/spx/pqv/fp/flow）并忽略 spx', () => {
      const uri =
        'vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc+123/xyz==&sid=6ba85179e30d4fc2&spx=%2F&pqv=mlkem768key&type=tcp&alpn=h2,http/1.1#HK-Reality';
      const p = parseSingleShareLink(uri);
      expect(p.type).toBe('vless');
      expect(p.name).toBe('HK-Reality');
      expect(p.server).toBe('198.51.100.10');
      expect(p.port).toBe(443);
      expect(p.uuid).toBe('b831381d-6324-4d53-ad4f-8cda48b30811');
      expect(p.tls).toBe(true);
      expect(p.servername).toBe('www.microsoft.com');
      expect(p['client-fingerprint']).toBe('chrome');
      expect(p.flow).toBe('xtls-rprx-vision');
      expect(p.alpn).toEqual(['h2', 'http/1.1']);
      expect(p['reality-opts']).toEqual({
        'public-key': 'abc+123/xyz==',
        'short-id': '6ba85179e30d4fc2',
        'support-x25519mlkem768': true,
      });
      expect((p as Record<string, unknown>).spx).toBeUndefined();
    });

    it('应支持 ws、httpupgrade、grpc、h2、xhttp 与 tcp+http 传输层', () => {
      const ws = parseSingleShareLink(
        'vless://uuid-1@ws.example.com:443?security=tls&type=ws&host=cdn.example.com&path=/ws%3Fed%3D2048#WS',
      );
      expect(ws.network).toBe('ws');
      expect(ws['ws-opts']).toEqual({ path: '/ws?ed=2048', headers: { Host: 'cdn.example.com' } });

      const upgrade = parseSingleShareLink(
        'vless://uuid-1@up.example.com:443?security=tls&type=httpupgrade&host=up.host&path=/up#Upgrade',
      );
      expect(upgrade.network).toBe('ws');
      expect(upgrade['ws-opts']).toEqual({
        path: '/up',
        headers: { Host: 'up.host' },
        'v2ray-http-upgrade': true,
      });

      const grpc = parseSingleShareLink(
        'vless://uuid-1@grpc.example.com:443?security=tls&type=grpc&serviceName=myGrpc#gRPC',
      );
      expect(grpc.network).toBe('grpc');
      expect(grpc['grpc-opts']).toEqual({ 'grpc-service-name': 'myGrpc' });

      const h2 = parseSingleShareLink(
        'vless://uuid-1@h2.example.com:443?security=tls&type=h2&host=a.com,b.com&path=/h2#H2',
      );
      expect(h2.network).toBe('h2');
      expect(h2['h2-opts']).toEqual({ host: ['a.com', 'b.com'], path: '/h2' });

      const xhttp = parseSingleShareLink(
        'vless://uuid-1@x.example.com:443?security=tls&type=xhttp&host=x.host&path=/x&mode=packet-up#XHTTP',
      );
      expect(xhttp.network).toBe('xhttp');
      expect(xhttp['xhttp-opts']).toEqual({ path: '/x', host: 'x.host', mode: 'packet-up' });

      const tcpHttp = parseSingleShareLink(
        'vless://uuid-1@t.example.com:80?security=none&type=tcp&headerType=http&host=a.com&path=/get#TCP-HTTP',
      );
      expect(tcpHttp.tls).toBe(false);
      expect(tcpHttp.network).toBe('http');
      expect(tcpHttp['http-opts']).toEqual({
        method: 'GET',
        path: ['/get'],
        headers: { Host: ['a.com'] },
      });
    });

    it('Reality 缺少 pbk 或不支持传输层应抛出错误', () => {
      expect(() =>
        parseSingleShareLink('vless://uuid-1@1.2.3.4:443?security=reality&sni=a.com#NoPbk'),
      ).toThrow(VpnParseError);

      expect(() =>
        parseSingleShareLink('vless://uuid-1@1.2.3.4:443?security=none&type=kcp#BadNet'),
      ).toThrow(/kcp/);
    });
  });

  describe('T2: vmess:// 双格式（V2RayN Base64 JSON + 扩展 URI）', () => {
    it('应支持 URL-Safe 无 padding Base64 JSON 及数字/字符串端口', () => {
      const jsonObj = {
        v: '2',
        ps: '🇸🇬 新加坡 VMess',
        add: 'sg.example.com',
        port: '443',
        id: '11111111-2222-3333-4444-555555555555',
        aid: '0',
        scy: 'auto',
        net: 'ws',
        type: 'none',
        host: 'ws.sg.example.com',
        path: '/vmess',
        tls: 'tls',
        fp: 'chrome',
        alpn: 'h2,http/1.1',
      };
      const link = `vmess://${toUrlSafeBase64NoPad(JSON.stringify(jsonObj))}`;
      const p = parseSingleShareLink(link);
      expect(p.type).toBe('vmess');
      expect(p.name).toBe('🇸🇬 新加坡 VMess');
      expect(p.port).toBe(443);
      expect(p.alterId).toBe(0);
      expect(p.tls).toBe(true);
      expect(p.servername).toBe('ws.sg.example.com');
      expect(p['ws-opts']).toEqual({ path: '/vmess', headers: { Host: 'ws.sg.example.com' } });
    });

    it('应支持扩展 URI 格式并明确拒绝 kcp/quic 传输层', () => {
      const p = parseSingleShareLink(
        'vmess://aes-128-gcm:11111111-2222-3333-4444-555555555555@us.example.com:8443?security=tls&type=httpupgrade&host=cdn.us.com&path=/up#US-VMess',
      );
      expect(p.cipher).toBe('aes-128-gcm');
      expect(p.network).toBe('ws');
      expect(p['ws-opts']?.['v2ray-http-upgrade']).toBe(true);

      const badJson = toUrlSafeBase64NoPad(
        JSON.stringify({ add: '1.2.3.4', port: 443, id: 'uuid-1', net: 'kcp' }),
      );
      expect(() => parseSingleShareLink(`vmess://${badJson}`)).toThrow(
        /Mihomo 不支持 VMess kcp 传输层/,
      );
    });
  });

  describe('T3: trojan:// 与 ss:// 全变体', () => {
    it('应解析 Trojan（含 peer 别名、ws/grpc 传输层）', () => {
      const p = parseSingleShareLink(
        'trojan://secretPass@tj.example.com:443?peer=sni.tj.com&allowInsecure=1&type=grpc&serviceName=tjGrpc#TJ-gRPC',
      );
      expect(p.type).toBe('trojan');
      expect(p.sni).toBe('sni.tj.com');
      expect(p['skip-cert-verify']).toBe(true);
      expect(p.network).toBe('grpc');
      expect(p['grpc-opts']).toEqual({ 'grpc-service-name': 'tjGrpc' });
    });

    it('应解析 SS 三形态、uot=1 与 SIP003 插件（obfs/v2ray-plugin/shadow-tls）', () => {
      // SIP002 Base64 userinfo（密码含冒号）+ obfs-local
      const userB64 = toUrlSafeBase64NoPad('aes-256-gcm:pass:with:colon');
      const ss1 = parseSingleShareLink(
        `ss://${userB64}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcloudflare.com&uot=1#SS-Obfs`,
      );
      expect(ss1.cipher).toBe('aes-256-gcm');
      expect(ss1.password).toBe('pass:with:colon');
      expect(ss1['udp-over-tcp']).toBe(true);
      expect(ss1.plugin).toBe('obfs');
      expect(ss1['plugin-opts']).toEqual({ mode: 'tls', host: 'cloudflare.com' });

      // SIP002 明文 + v2ray-plugin
      const ss2 = parseSingleShareLink(
        'ss://chacha20-ietf-poly1305:myPass@2.3.4.5:443/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dws.com%3Bpath%3D%2Fv2#SS-V2',
      );
      expect(ss2.plugin).toBe('v2ray-plugin');
      expect(ss2['plugin-opts']).toEqual({
        mode: 'websocket',
        tls: true,
        host: 'ws.com',
        path: '/v2',
      });

      // Legacy 全 Base64 + shadow-tls
      const legacy = Buffer.from('2022-blake3-aes-128-gcm:key123@3.4.5.6:9000', 'utf8').toString(
        'base64',
      );
      const ss3 = parseSingleShareLink(
        `ss://${legacy}?plugin=shadow-tls%3Bhost%3Dapple.com%3Bpassword%3DstPass%3Bversion%3D3#SS-Legacy`,
      );
      expect(ss3.server).toBe('3.4.5.6');
      expect(ss3.port).toBe(9000);
      expect(ss3.plugin).toBe('shadow-tls');
      expect(ss3['plugin-opts']).toEqual({ host: 'apple.com', password: 'stPass', version: 3 });
    });
  });

  describe('T4: hysteria2 / hy2 / anytls / tuic', () => {
    it('应解析 Hysteria2 含 mport、salamander、pinSHA256、upmbps 并过滤 fm 脏参数', () => {
      const p = parseSingleShareLink(
        'hy2://hyPass@hy.example.com:8443?mport=20000-30000&obfs=salamander&obfs-password=obfsKey&sni=bing.com&pinSHA256=sha256pin&upmbps=100&downmbps=200Mbps&fm=dirtyPanelFlag&insecure=1#HY2-JP',
      );
      expect(p.type).toBe('hysteria2');
      expect(p.ports).toBe('20000-30000');
      expect(p.obfs).toBe('salamander');
      expect(p['obfs-password']).toBe('obfsKey');
      expect(p.fingerprint).toBe('sha256pin');
      expect(p.up).toBe('100 Mbps');
      expect(p.down).toBe('200Mbps');
      expect((p as Record<string, unknown>).fm).toBeUndefined();
    });

    it('应支持 AnyTLS 并明确拒绝 AnyTLS + Reality', () => {
      const ok = parseSingleShareLink(
        'anytls://anyPass@any.example.com?sni=any.sni&fp=chrome&alpn=h2,http/1.1&idle-session-check-interval=30#AnyTLS',
      );
      expect(ok.type).toBe('anytls');
      expect(ok.port).toBe(443);
      expect(ok['idle-session-check-interval']).toBe(30);

      expect(() =>
        parseSingleShareLink(
          'anytls://anyPass@any.example.com:443?security=reality&pbk=abc#AnyReality',
        ),
      ).toThrow(/Mihomo 官方不支持 AnyTLS \+ Reality/);
    });

    it('应解析 TUIC v5 (uuid:password) 与 v4 (token)', () => {
      const v5 = parseSingleShareLink(
        'tuic://11111111-1111-1111-1111-111111111111:tuicPass@tuic5.example.com:443?congestion_control=bbr&udp_relay_mode=quic&disable_sni=1&reduce_rtt=1#TUIC5',
      );
      expect(v5.uuid).toBe('11111111-1111-1111-1111-111111111111');
      expect(v5.password).toBe('tuicPass');
      expect(v5['udp-relay-mode']).toBe('quic');
      expect(v5['disable-sni']).toBe(true);
      expect(v5['reduce-rtt']).toBe(true);

      const v4 = parseSingleShareLink('tuic://legacyTokenOnly@tuic4.example.com#TUIC4');
      expect(v4.token).toBe('legacyTokenOnly');
      expect(v4.port).toBe(443);
      expect(v4.alpn).toEqual(['h3']);
    });
  });

  describe('T5: socks5 / socks / socks5s / http / https', () => {
    it('应支持默认端口、明文/Base64 userinfo、全 Base64 socks:// 及 TLS', () => {
      const s1 = parseSingleShareLink('socks5://user:pass@10.0.0.1#S5');
      expect(s1.port).toBe(1080);
      expect(s1.username).toBe('user');
      expect(s1.password).toBe('pass');

      const s2 = parseSingleShareLink(
        `socks://${toUrlSafeBase64NoPad('u2:p2')}@10.0.0.2:1088?tls=1&sni=s.com#S5-B64User`,
      );
      expect(s2.username).toBe('u2');
      expect(s2.password).toBe('p2');
      expect(s2.tls).toBe(true);
      expect(s2.sni).toBe('s.com');

      const s3 = parseSingleShareLink(
        `socks5s://${toUrlSafeBase64NoPad('u3:p3@10.0.0.3:2080')}#S5-FullB64`,
      );
      expect(s3.server).toBe('10.0.0.3');
      expect(s3.port).toBe(2080);
      expect(s3.tls).toBe(true);

      const h1 = parseSingleShareLink('http://proxy.example.com#HTTP-Default');
      expect(h1.type).toBe('http');
      expect(h1.port).toBe(80);

      const h2 = parseSingleShareLink(
        'https://hu:hp@proxy.example.com?sni=proxy.sni&insecure=1#HTTPS-Auth',
      );
      expect(h2.port).toBe(443);
      expect(h2.tls).toBe(true);
      expect(h2.sni).toBe('proxy.sni');
      expect(h2['skip-cert-verify']).toBe(true);
    });
  });

  describe('T6: 特殊字符密码、IPv6、重名去重与批量容错', () => {
    it('应完整保留密码中未编码的 :/@/# 并支持 IPv6、畸形 % 及重名 #2/#3 递增', () => {
      const batch = [
        '# 注释行应忽略',
        '// 双斜杠注释也应忽略',
        '',
        'trojan://p@ss:123/456#789@[2001:db8::1]:443?sni=v6.com#香港 100%可用 #2',
        'trojan://abc@1.2.3.4:443#香港 100%可用 #2',
        'trojan://def@1.2.3.5:443#Dup',
        'trojan://ghi@1.2.3.6:443#Dup',
        'trojan://jkl@1.2.3.7:443#剩余流量：99GB',
        'ssr://YWJj',
        'vless://bad-line-no-host',
      ].join('\n');

      const out = parseShareLinks(batch, { existingNames: ['Dup'] });
      expect(out.proxies).toHaveLength(4);
      expect(out.proxies[0].password).toBe('p@ss:123/456#789');
      expect(out.proxies[0].server).toBe('2001:db8::1');
      expect(out.proxies[0].name).toBe('香港 100%可用 #2');
      expect(out.proxies[1].name).toBe('香港 100%可用 #2 #2');
      expect(out.proxies[2].name).toBe('Dup #2');
      expect(out.proxies[3].name).toBe('Dup #3');

      // 信息节点过滤不进 errors，而 ssr:// 与无效行独立计入 errors
      expect(out.errors).toHaveLength(2);
      expect(out.errors[0].scheme).toBe('ssr');
      expect(out.errors[1].line).toBe(10);
    });

    it('Base64 非法长度或非法 UTF-8 字节流应抛出 VpnParseError', () => {
      expect(() => decodeBase64Flexible('a')).toThrow(VpnParseError);
      // 0xFF 0xFE 不是有效 UTF-8
      const badUtf8 = Buffer.from([0xff, 0xfe, 0xfd]).toString('base64');
      expect(() => decodeBase64Flexible(badUtf8)).toThrow(VpnParseError);
    });

    it('地区推断与重名去重辅助函数应准确工作', () => {
      expect(inferProxyRegion('🇭🇰 HK-01')).toBe('HK');
      expect(inferProxyRegion('US-LosAngeles-VLESS')).toBe('US');
      expect(inferProxyRegion('VLESS-Fast-Node')).toBeUndefined();

      const deduped = deduplicateProxyNames([
        { name: 'NodeA', type: 'ss', server: '1.1.1.1', port: 80 },
        { name: 'NodeA', type: 'ss', server: '1.1.1.2', port: 80 },
      ]);
      expect(deduped.map((p) => p.name)).toEqual(['NodeA', 'NodeA #2']);

      const nodes = buildClashProxyNodes(deduped, 'link');
      expect(nodes).toHaveLength(2);
      expect(nodes[0].id).toMatch(/^node-/);
    });
  });

  describe('T7: Clash YAML 三种粘贴形态与安全清洗', () => {
    it('应支持完整配置（含 YAML 锚点）、proxies 片段、单节点并剥离危险字段', () => {
      const fullYaml = `
x-base: &common
  udp: true
proxies:
  - name: "🇯🇵 东京 01"
    type: hysteria2
    server: jp.example.com
    ports: "20000-30000"
    password: "123"
    dialer-proxy: "evil-group"
    interface-name: "eth9"
    routing-mark: 999
    <<: *common
  - name: "套餐到期：2099-01-01"
    type: ss
    server: info.example.com
    port: 443
  - name: "AnyTLS-Illegal"
    type: anytls
    server: a.example.com
    port: 443
    password: "p"
    reality-opts:
      public-key: "abc"
`;
      const res1 = parseYamlNodes(fullYaml);
      expect(res1.proxies).toHaveLength(1);
      expect(res1.proxies[0].port).toBe(20000);
      expect(res1.proxies[0].udp).toBe(true);
      expect(res1.proxies[0]['dialer-proxy']).toBeUndefined();
      expect(res1.proxies[0]['interface-name']).toBeUndefined();
      expect(res1.proxies[0]['routing-mark']).toBeUndefined();
      expect(res1.errors).toHaveLength(1);
      expect(res1.errors[0].reason).toContain('AnyTLS + Reality');

      // 形态 2：顶层节点数组
      const arrYaml = `
- name: 2026-11-26
  type: trojan
  server: tj.example.com
  port: 443
  password: 123
`;
      const res2 = parseYamlNodes(arrYaml);
      expect(res2.proxies).toHaveLength(1);
      expect(res2.proxies[0].name).toBe('2026-11-26');
      expect(res2.proxies[0].password).toBe('123');

      // 形态 3：单节点对象
      const singleYaml = `
name: SingleNode
type: socks5
server: 127.0.0.1
port: 1080
`;
      const res3 = parseYamlNodes(singleYaml);
      expect(res3.proxies).toHaveLength(1);
      expect(res3.proxies[0].name).toBe('SingleNode');
    });
  });

  describe('T8: 订阅解码流水线与本地 Mock HTTP/代理拉取', () => {
    it('应准确解析响应头与 4 种载荷格式并拦截 file:// 与非 2xx', async () => {
      expect(
        parseSubscriptionUserInfo('upload=100; download=200; total=1000; expire=1893456000'),
      ).toEqual({ upload: 100, download: 200, total: 1000, expire: 1893456000 });

      expect(
        parseContentDispositionFilename("attachment; filename*=UTF-8''%E6%B5%8B%E8%AF%95%E8%AE%A2%E9%98%85.yaml"),
      ).toBe('测试订阅.yaml');

      const linkText = 'trojan://pw@t.example.com:443#Node1\nvless://uuid@v.example.com:443#Node2';
      expect(decodeSubscriptionPayload(linkText).format).toBe('share_links');
      expect(decodeSubscriptionPayload(toUrlSafeBase64NoPad(linkText)).format).toBe('base64_links');

      const yamlText = 'proxies:\n  - name: Y1\n    type: http\n    server: h.com\n    port: 80';
      expect(decodeSubscriptionPayload(yamlText).format).toBe('clash_yaml');
      expect(decodeSubscriptionPayload(Buffer.from(yamlText).toString('base64')).format).toBe(
        'base64_yaml',
      );

      expect(() => decodeSubscriptionPayload('not-a-valid-payload', 200)).toThrow(VpnParseError);

      // 启动本地 Mock 订阅源与 HTTP 正向代理
      let observedUa = '';
      let viaProxy = false;
      const targetSrv = http.createServer((req, res) => {
        observedUa = String(req.headers['user-agent'] || '');
        if (req.url === '/err') {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
          res.end('bad gateway upstream');
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'subscription-userinfo': 'upload=10; download=20; total=300; expire=0',
          'profile-update-interval': '12',
          'content-disposition': 'attachment; filename="SubDemo.yaml"',
        });
        res.end(yamlText);
      });
      openServers.push(targetSrv);
      await new Promise<void>((r) => targetSrv.listen(0, '127.0.0.1', r));
      const targetPort = (targetSrv.address() as net.AddressInfo).port;

      const proxySrv = http.createServer((req, res) => {
        viaProxy = true;
        const u = new URL(req.url!);
        const fwd = http.request(
          {
            hostname: u.hostname,
            port: u.port,
            path: u.pathname + u.search,
            method: req.method,
            headers: req.headers,
          },
          (upRes) => {
            res.writeHead(upRes.statusCode || 200, upRes.headers);
            upRes.pipe(res);
          },
        );
        req.pipe(fwd);
      });
      openServers.push(proxySrv);
      await new Promise<void>((r) => proxySrv.listen(0, '127.0.0.1', r));
      const proxyPort = (proxySrv.address() as net.AddressInfo).port;

      const subRes = await fetchAndDecodeSubscription(`http://127.0.0.1:${targetPort}/sub`, {
        proxyUrl: `http://127.0.0.1:${proxyPort}`,
      });
      expect(viaProxy).toBe(true);
      expect(observedUa).toBe('clash.meta/v1.19.0');
      expect(subRes.format).toBe('clash_yaml');
      expect(subRes.name).toBe('SubDemo.yaml');
      expect(subRes.updateIntervalHours).toBe(12);
      expect(subRes.userInfo).toEqual({ upload: 10, download: 20, total: 300, expire: 0 });
      expect(subRes.proxies).toHaveLength(1);

      await expect(
        fetchAndDecodeSubscription(`http://127.0.0.1:${targetPort}/err`),
      ).rejects.toThrow(/HTTP 502/);

      await expect(fetchAndDecodeSubscription('file:///C:/secret.yaml')).rejects.toThrow(
        VpnParseError,
      );
      await expect(
        fetchAndDecodeSubscription(`http://127.0.0.1:${targetPort}/sub`, {
          proxyUrl: 'socks5://127.0.0.1:1080',
        }),
      ).rejects.toThrow(/http:\/\/ 或 https:\/\//);
    });
  });

  describe('T9: Clash Verge Rev 沙箱纯只读导入', () => {
    it('应优先解析 profiles.yaml 当前配置、过滤信息节点、拦截路径穿越且绝不修改源文件', async () => {
      const appData = makeSandboxDir('verge-ro');
      const vergeDir = path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev');
      const profilesDir = path.join(vergeDir, 'profiles');
      fs.mkdirSync(profilesDir, { recursive: true });

      const profilesYaml = `
current: p1
items:
  - uid: p1
    file: sub1.yaml
    url: https://private.secret.invalid/sub?token=secret123
`;
      const subYaml = `
proxies:
  - name: "剩余流量：100GB"
    type: ss
    server: info.invalid
    port: 443
  - name: "HK-Verge-01"
    type: vless
    server: hk.example.com
    port: 443
    uuid: u1
    dialer-proxy: "should-strip"
`;
      const profilesPath = path.join(vergeDir, 'profiles.yaml');
      const subPath = path.join(profilesDir, 'sub1.yaml');
      fs.writeFileSync(profilesPath, profilesYaml, 'utf8');
      fs.writeFileSync(subPath, subYaml, 'utf8');

      const imported = await importLocalProxyClientNodes('clash-verge-rev', {
        appDataDir: appData,
      });
      expect(imported.client).toBe('clash-verge-rev');
      expect(imported.sourcePath).toBe(subPath);
      expect(imported.filteredInfoCount).toBe(1);
      expect(imported.proxies).toHaveLength(1);
      expect(imported.proxies[0]['dialer-proxy']).toBeUndefined();
      // 绝不泄露原订阅隐私 URL
      expect(JSON.stringify(imported)).not.toContain('private.secret.invalid');
      // 原文件完全未被改动
      expect(fs.readFileSync(profilesPath, 'utf8')).toBe(profilesYaml);
      expect(fs.readFileSync(subPath, 'utf8')).toBe(subYaml);

      // 路径穿越攻击拦截
      fs.writeFileSync(
        profilesPath,
        'current: evil\nitems:\n  - uid: evil\n    file: ../../outside.yaml\n',
        'utf8',
      );
      await expect(
        importLocalProxyClientNodes('clash-verge-rev', { appDataDir: appData }),
      ).rejects.toThrow(/路径穿越/);
    });

    it('profiles.yaml 缺失时应回退读取 clash-verge.yaml', async () => {
      const appData = makeSandboxDir('verge-fallback');
      const vergeDir = path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev');
      fs.mkdirSync(vergeDir, { recursive: true });
      const fallbackPath = path.join(vergeDir, 'clash-verge.yaml');
      fs.writeFileSync(
        fallbackPath,
        'proxies:\n  - name: FallbackNode\n    type: http\n    server: 1.2.3.4\n    port: 8080\n',
        'utf8',
      );

      const res = await importLocalProxyClientNodes('clash-verge-rev', { appDataDir: appData });
      expect(res.sourcePath).toBe(fallbackPath);
      expect(res.proxies.map((p) => p.name)).toEqual(['FallbackNode']);
    });
  });

  describe('T10: 第 2 轮对抗边界与安全回归测试（D1–D7 及 Minor）', () => {
    it('D1: #fragment 内含 @host:port 时绝不应劫持服务器权威', () => {
      const tj = parseSingleShareLink('trojan://pass@1.2.3.4:443#note@evil.com:80');
      expect(tj.server).toBe('1.2.3.4');
      expect(tj.port).toBe(443);
      expect(tj.password).toBe('pass');
      expect(tj.name).toBe('note@evil.com:80');

      const vless = parseSingleShareLink(
        'vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?security=tls#tag@evil.com:80',
      );
      expect(vless.server).toBe('198.51.100.2');
      expect(vless.port).toBe(8443);
      expect(vless.name).toBe('tag@evil.com:80');

      const httpNode = parseSingleShareLink('http://1.2.3.4:80#note@evil.com:80');
      expect(httpNode.server).toBe('1.2.3.4');
      expect(httpNode.port).toBe(80);
      expect(httpNode.name).toBe('note@evil.com:80');

      const ssB64 = Buffer.from('aes-256-gcm:pw@1.2.3.4:8388', 'utf8').toString('base64');
      const ssNode = parseSingleShareLink(`ss://${ssB64}#note@evil.com:80`);
      expect(ssNode.server).toBe('1.2.3.4');
      expect(ssNode.port).toBe(8388);
      expect(ssNode.name).toBe('note@evil.com:80');

      const vmessB64 = toUrlSafeBase64NoPad(
        JSON.stringify({ add: '1.2.3.4', port: 443, id: 'uuid-1', net: 'tcp' }),
      );
      const vmessNode = parseSingleShareLink(`vmess://${vmessB64}#note@evil.com:80`);
      expect(vmessNode.server).toBe('1.2.3.4');
      expect(vmessNode.port).toBe(443);
      expect(vmessNode.name).toBe('note@evil.com:80');
    });

    it('D2: 密码含未编码 ? / #、省略默认端口与 IPv6 Zone ID 应正常解析', () => {
      const hy2 = parseSingleShareLink('hy2://p#ss@[2001:db8::1]#MyNode');
      expect(hy2.type).toBe('hysteria2');
      expect(hy2.password).toBe('p#ss');
      expect(hy2.server).toBe('2001:db8::1');
      expect(hy2.port).toBe(443);
      expect(hy2.name).toBe('MyNode');

      const zoneV6 = parseSingleShareLink('trojan://p#ss@[fe80::1%eth0]:443#ZoneV6');
      expect(zoneV6.password).toBe('p#ss');
      expect(zoneV6.server).toBe('fe80::1%eth0');
      expect(zoneV6.port).toBe(443);
      expect(zoneV6.name).toBe('ZoneV6');

      const qPass = parseSingleShareLink('trojan://pa?ss@example.com:443?sni=a.com#Node');
      expect(qPass.password).toBe('pa?ss');
      expect(qPass.server).toBe('example.com');
      expect(qPass.port).toBe(443);
      expect(qPass.sni).toBe('a.com');
      expect(qPass.name).toBe('Node');

      const hashQPass = parseSingleShareLink('trojan://p#a?b@example.com:443#Node');
      expect(hashQPass.password).toBe('p#a?b');
      expect(hashQPass.server).toBe('example.com');
      expect(hashQPass.port).toBe(443);
      expect(hashQPass.name).toBe('Node');

      const queryAt = parseSingleShareLink(
        'vless://uuid-1@example.com:443/path/@v1?type=ws&email=a@b.com#QueryAt',
      );
      expect(queryAt.server).toBe('example.com');
      expect(queryAt.port).toBe(443);
      expect(queryAt.uuid).toBe('uuid-1');
    });

    it('D3: ss:// 与 socks:// 全 Base64 末尾携带 /?query 不应被斜杠污染', () => {
      const ssSlash = parseSingleShareLink(
        'ss://YWVzLTI1Ni1nY206Pz4/PkAxLjIuMy40OjgzODg=/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Da.com#SS-SlashB64',
      );
      expect(ssSlash.cipher).toBe('aes-256-gcm');
      expect(ssSlash.password).toBe('?>?>');
      expect(ssSlash.server).toBe('1.2.3.4');
      expect(ssSlash.port).toBe(8388);
      expect(ssSlash.plugin).toBe('obfs');
      expect(ssSlash['plugin-opts']).toEqual({ mode: 'http', host: 'a.com' });

      const socksQuery = parseSingleShareLink(
        'socks://dTE6cDFAMTAuMC4wLjk6MTA4MQ/?tls=1#Socks-Query',
      );
      expect(socksQuery.username).toBe('u1');
      expect(socksQuery.password).toBe('p1');
      expect(socksQuery.server).toBe('10.0.0.9');
      expect(socksQuery.port).toBe(1081);
      expect(socksQuery.tls).toBe(true);
    });

    it('D4: Clash Verge Rev 导入应通过 realpathSync 拦截 Junction/符号链接目录逃逸', async () => {
      const root = makeSandboxDir('verge-junction');
      const appData = path.join(root, 'appdata');
      const outsideDir = path.join(root, 'outside');
      const vergeDir = path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev');
      const profilesDir = path.join(vergeDir, 'profiles');
      fs.mkdirSync(profilesDir, { recursive: true });
      fs.mkdirSync(outsideDir, { recursive: true });

      fs.writeFileSync(
        path.join(outsideDir, 'secret.yaml'),
        'proxies:\n  - name: SecretNode\n    type: ss\n    server: 1.2.3.4\n    port: 443\n',
        'utf8',
      );
      const linkPath = path.join(profilesDir, 'linked');
      fs.symlinkSync(outsideDir, linkPath, 'junction');

      fs.writeFileSync(
        path.join(vergeDir, 'profiles.yaml'),
        'current: j1\nitems:\n  - uid: j1\n    file: linked/secret.yaml\n',
        'utf8',
      );

      await expect(
        importLocalProxyClientNodes('clash-verge-rev', { appDataDir: appData }),
      ).rejects.toThrow(/路径穿越/);
    });

    it('D5/D6/D7 与 Minor: socks5 单用户名不误拆、Hy2 斜杠 ports、RFC 5987 语言标签与 obfs-password 归一化', () => {
      // D5: socks5:// 巧合 Base64 单用户名保留原样，socks:// Base64 user:pass 仍兼容
      const s5Plain = parseSingleShareLink('socks5://dTpw@1.2.3.4:1080#S5-PlainUser');
      expect(s5Plain.username).toBe('dTpw');
      expect(s5Plain.password).toBeUndefined();

      const socksB64User = parseSingleShareLink(
        `socks://${toUrlSafeBase64NoPad('u2:p2')}@10.0.0.2:1088#Socks-B64User`,
      );
      expect(socksB64User.username).toBe('u2');
      expect(socksB64User.password).toBe('p2');

      // D6 & Minor: Hy2 斜杠分隔 ports 与纯数字 obfs-password 标量转字符串
      const hyYaml = parseYamlNodes(`
proxies:
  - name: HY2-SlashPorts
    type: hysteria2
    server: hy.example.com
    ports: "443/20000-30000"
    password: 456
    obfs: salamander
    obfs-password: 123456
`);
      expect(hyYaml.errors).toEqual([]);
      expect(hyYaml.proxies).toHaveLength(1);
      expect(hyYaml.proxies[0].port).toBe(443);
      expect(hyYaml.proxies[0].password).toBe('456');
      expect(hyYaml.proxies[0]['obfs-password']).toBe('123456');

      // D7: RFC 5987 带语言标签 filename*=UTF-8'zh-CN'...
      expect(
        parseContentDispositionFilename("attachment; filename*=UTF-8'zh-CN'%E4%B8%AD%E6%96%87.yaml"),
      ).toBe('中文.yaml');
    });
  });

  describe('T11: 第 3 轮残余缺陷专项回归测试（R2-F1 ~ R2-F9）', () => {
    it('R2-F1/R2-F2: 单标签主机无端口与带子路径时应防御 #fragment 权威劫持', () => {
      // R2-F1: 缺省端口协议的单标签主机
      const hy2 = parseSingleShareLink('hy2://pass@gateway#note@evil.com:80');
      expect(hy2.server).toBe('gateway');
      expect(hy2.port).toBe(443);
      expect(hy2.password).toBe('pass');
      expect(hy2.name).toBe('note@evil.com:80');

      const httpSingle = parseSingleShareLink('http://gateway#note@evil.com:80');
      expect(httpSingle.server).toBe('gateway');
      expect(httpSingle.port).toBe(80);
      expect(httpSingle.name).toBe('note@evil.com:80');

      // R2-F2: 带端口单标签主机 + 非空子路径
      const s5 = parseSingleShareLink('socks5://u:p@myhost:1080/subpath#note@evil.com:80');
      expect(s5.server).toBe('myhost');
      expect(s5.port).toBe(1080);
      expect(s5.username).toBe('u');
      expect(s5.password).toBe('p');
      expect(s5.name).toBe('note@evil.com:80');
    });

    it('R2-F3/R2-F4: path 与无 "=" query 中存在 @host:port 时绝不应劫持真实权威', () => {
      // R2-F3: path 内含 @evil.com:80
      const vlessPath = parseSingleShareLink(
        'vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443/ws@evil.com:80?type=ws#Node',
      );
      expect(vlessPath.server).toBe('1.2.3.4');
      expect(vlessPath.port).toBe(443);
      expect(vlessPath.uuid).toBe('11111111-1111-1111-1111-111111111111');
      expect(vlessPath.network).toBe('ws');
      expect(vlessPath.name).toBe('Node');

      // R2-F4: 无 '=' 标志参数 query 内含 @evil.com:80
      const vlessUnkeyedQuery = parseSingleShareLink(
        'vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?tls&note@evil.com:80#Node',
      );
      expect(vlessUnkeyedQuery.server).toBe('1.2.3.4');
      expect(vlessUnkeyedQuery.port).toBe(443);
      expect(vlessUnkeyedQuery.uuid).toBe('11111111-1111-1111-1111-111111111111');
      expect(vlessUnkeyedQuery.name).toBe('Node');

      const hy2Path = parseSingleShareLink('hy2://pass@1.2.3.4/ws@evil.com:80#Node');
      expect(hy2Path.server).toBe('1.2.3.4');
      expect(hy2Path.port).toBe(443);
      expect(hy2Path.name).toBe('Node');

      const hy2GatewayQuery = parseSingleShareLink('hy2://pass@gateway?tls&note@evil.com:80#Node');
      expect(hy2GatewayQuery.server).toBe('gateway');
      expect(hy2GatewayQuery.port).toBe(443);
      expect(hy2GatewayQuery.name).toBe('Node');
    });

    it('R2-F6/R2-F7/R2-F8: 密码内先 ? 后 #、无端口 @ip#hash、IPv4-mapped IPv6 与 Zone ID', () => {
      // R2-F6: 密码中先 '?' 后 '#'
      const qHash = parseSingleShareLink('trojan://pa?ss#hash@example.com:443#Node');
      expect(qHash.password).toBe('pa?ss#hash');
      expect(qHash.server).toBe('example.com');
      expect(qHash.port).toBe(443);
      expect(qHash.name).toBe('Node');

      // R2-F7: 必须端口协议中密码含无端口 @ip#hash
      const ipHash = parseSingleShareLink('trojan://p@1.1.1.1#hash@2.2.2.2:443#RealNode');
      expect(ipHash.password).toBe('p@1.1.1.1#hash');
      expect(ipHash.server).toBe('2.2.2.2');
      expect(ipHash.port).toBe(443);
      expect(ipHash.name).toBe('RealNode');

      // R2-F8: IPv4-mapped IPv6（含 '#' 密码、纯密码及 Zone ID 变体）
      const mappedWithHash = parseSingleShareLink('trojan://p#ss@[::ffff:192.0.2.1]:443#MappedV6');
      expect(mappedWithHash.password).toBe('p#ss');
      expect(mappedWithHash.server).toBe('::ffff:192.0.2.1');
      expect(mappedWithHash.port).toBe(443);
      expect(mappedWithHash.name).toBe('MappedV6');

      const mappedPlain = parseSingleShareLink('trojan://pass@[::ffff:192.0.2.1]:443#MappedPlain');
      expect(mappedPlain.server).toBe('::ffff:192.0.2.1');
      expect(mappedPlain.port).toBe(443);

      const mappedZone = parseSingleShareLink('hy2://p#ss@[::ffff:192.0.2.1%eth0]#MappedZone');
      expect(mappedZone.password).toBe('p#ss');
      expect(mappedZone.server).toBe('::ffff:192.0.2.1%eth0');
      expect(mappedZone.port).toBe(443);
    });

    it('R2-F5/R2-F9: profiles 目录自身为 Junction 时必须拦截，且不应误杀合法 "..legit.yaml"', async () => {
      // R2-F5: profiles 目录自身为指向外部目录的 Junction
      const rootJunc = makeSandboxDir('verge-profiles-junc');
      const appDataJunc = path.join(rootJunc, 'appdata');
      const outsideJunc = path.join(rootJunc, 'outside_sensitive');
      const vergeDirJunc = path.join(appDataJunc, 'io.github.clash-verge-rev.clash-verge-rev');
      fs.mkdirSync(vergeDirJunc, { recursive: true });
      fs.mkdirSync(outsideJunc, { recursive: true });
      fs.writeFileSync(
        path.join(outsideJunc, 'secret.yaml'),
        'proxies:\n  - name: SECRET_PROFILES_DIR_JUNC\n    type: ss\n    server: 1.2.3.4\n    port: 443\n',
        'utf8',
      );
      fs.symlinkSync(outsideJunc, path.join(vergeDirJunc, 'profiles'), 'junction');
      fs.writeFileSync(
        path.join(vergeDirJunc, 'profiles.yaml'),
        'current: junc\nitems:\n  - uid: junc\n    file: secret.yaml\n',
        'utf8',
      );

      await expect(
        importLocalProxyClientNodes('clash-verge-rev', { appDataDir: appDataJunc }),
      ).rejects.toThrow(/路径穿越/);

      // R2-F9: 同级以 ".." 开头的合法文件名 "..legit.yaml" 应正常放行，而 "../secret.yaml" 仍被拦截
      const rootLegit = makeSandboxDir('verge-dotdot-legit');
      const appDataLegit = path.join(rootLegit, 'appdata');
      const vergeDirLegit = path.join(appDataLegit, 'io.github.clash-verge-rev.clash-verge-rev');
      const profilesDirLegit = path.join(vergeDirLegit, 'profiles');
      fs.mkdirSync(profilesDirLegit, { recursive: true });
      const legitPath = path.join(profilesDirLegit, '..legit.yaml');
      fs.writeFileSync(
        legitPath,
        'proxies:\n  - name: LegitDotDotNode\n    type: http\n    server: 1.2.3.4\n    port: 8080\n',
        'utf8',
      );
      fs.writeFileSync(
        path.join(vergeDirLegit, 'profiles.yaml'),
        'current: legit\nitems:\n  - uid: legit\n    file: ..legit.yaml\n',
        'utf8',
      );

      const importedLegit = await importLocalProxyClientNodes('clash-verge-rev', {
        appDataDir: appDataLegit,
      });
      expect(importedLegit.sourcePath).toBe(legitPath);
      expect(importedLegit.proxies.map((p) => p.name)).toEqual(['LegitDotDotNode']);

      fs.writeFileSync(
        path.join(vergeDirLegit, 'profiles.yaml'),
        'current: trav\nitems:\n  - uid: trav\n    file: ../secret.yaml\n',
        'utf8',
      );
      await expect(
        importLocalProxyClientNodes('clash-verge-rev', { appDataDir: appDataLegit }),
      ).rejects.toThrow(/路径穿越/);
    });
  });

  describe('T12: 第 4 轮安全与权威定界全量回归测试（R3-F1 ~ R3-F4 与 ADV-F2/F3）', () => {
    it('G1: R3-F1 缺省端口强主机/单标签主机携带非空路径时绝不被后续 @evil.com:80 劫持', () => {
      const p1 = parseSingleShareLink('http://1.2.3.4/ws#note@evil.com:80');
      expect(p1.server).toBe('1.2.3.4');
      expect(p1.port).toBe(80);
      expect(p1.name).toBe('note@evil.com:80');

      const p2 = parseSingleShareLink('http://example.com/ws/path#note@evil.com:80');
      expect(p2.server).toBe('example.com');
      expect(p2.port).toBe(80);
      expect(p2.name).toBe('note@evil.com:80');

      const p3 = parseSingleShareLink('socks5://1.2.3.4/ws#note@evil.com:80');
      expect(p3.server).toBe('1.2.3.4');
      expect(p3.port).toBe(1080);
      expect(p3.name).toBe('note@evil.com:80');

      const p4 = parseSingleShareLink('http://example.com/ws#note@evil.com:80#tag');
      expect(p4.server).toBe('example.com');
      expect(p4.port).toBe(80);
      expect(p4.name).toBe('note@evil.com:80#tag');

      const p5 = parseSingleShareLink('hy2://pass@example.com/ws/path#note@evil.com:80#tag');
      expect(p5.server).toBe('example.com');
      expect(p5.port).toBe(443);
      expect(p5.password).toBe('pass');
      expect(p5.name).toBe('note@evil.com:80#tag');

      const p6 = parseSingleShareLink('https://u:p@example.com/ws/path#note@evil.com:80#tag');
      expect(p6.server).toBe('example.com');
      expect(p6.port).toBe(443);
      expect(p6.username).toBe('u');
      expect(p6.password).toBe('p');
      expect(p6.name).toBe('note@evil.com:80#tag');

      const p7 = parseSingleShareLink('socks5://u:p@example.com/ws#note@evil.com:80#tag');
      expect(p7.server).toBe('example.com');
      expect(p7.port).toBe(1080);
      expect(p7.username).toBe('u');
      expect(p7.password).toBe('p');
      expect(p7.name).toBe('note@evil.com:80#tag');

      const p8 = parseSingleShareLink('hy2://pass@gateway/ws@evil.com:80#Node');
      expect(p8.server).toBe('gateway');
      expect(p8.port).toBe(443);
      expect(p8.password).toBe('pass');
      expect(p8.name).toBe('Node');

      // 衍生协议与 IPv6 带路径缺省端口校验
      const p9 = parseSingleShareLink('anytls://pass@example.com/ws/path#note@evil.com:80#tag');
      expect(p9.server).toBe('example.com');
      expect(p9.port).toBe(443);
      expect(p9.name).toBe('note@evil.com:80#tag');

      const p10 = parseSingleShareLink('tuic://u1:p1@example.com/ws#note@evil.com:80#tag');
      expect(p10.server).toBe('example.com');
      expect(p10.port).toBe(443);
      expect(p10.name).toBe('note@evil.com:80#tag');

      const p11 = parseSingleShareLink('https://[2001:db8::1]/ws/path#note@evil.com:80#tag');
      expect(p11.server).toBe('2001:db8::1');
      expect(p11.port).toBe(443);
      expect(p11.name).toBe('note@evil.com:80#tag');
    });

    it('G2: ADV-F2 / ADV-F3 单标签无端口路径边界修复且与 T6 复杂密码零冲突', () => {
      const advF2 = parseSingleShareLink('hy2://pass@gateway/subpath#note@evil.com:80#FakeName');
      expect(advF2.server).toBe('gateway');
      expect(advF2.port).toBe(443);
      expect(advF2.password).toBe('pass');
      expect(advF2.name).toBe('note@evil.com:80#FakeName');

      const advF3 = parseSingleShareLink('hy2://pass@gateway/ws@evil.com:80?sni=a.com#Node');
      expect(advF3.server).toBe('gateway');
      expect(advF3.port).toBe(443);
      expect(advF3.sni).toBe('a.com');
      expect(advF3.name).toBe('Node');

      const t6Trojan = parseSingleShareLink(
        'trojan://p@ss:123/456#789@[2001:db8::1]:443?sni=v6.com#香港 100%可用 #2',
      );
      expect(t6Trojan.password).toBe('p@ss:123/456#789');
      expect(t6Trojan.server).toBe('2001:db8::1');
      expect(t6Trojan.port).toBe(443);
      expect(t6Trojan.sni).toBe('v6.com');
      expect(t6Trojan.name).toBe('香港 100%可用 #2');

      const t6MultiHash = parseSingleShareLink(
        'trojan://p@ss:123/456#789#000@[2001:db8::1]:443?sni=v6.com#香港',
      );
      expect(t6MultiHash.password).toBe('p@ss:123/456#789#000');
      expect(t6MultiHash.server).toBe('2001:db8::1');
      expect(t6MultiHash.port).toBe(443);

      const hy2PortPathGuard = parseSingleShareLink(
        'hy2://pass@myhost:8443/ws/path#note@evil.com:80#tag',
      );
      expect(hy2PortPathGuard.password).toBe('pass');
      expect(hy2PortPathGuard.server).toBe('myhost');
      expect(hy2PortPathGuard.port).toBe(8443);
      expect(hy2PortPathGuard.name).toBe('note@evil.com:80#tag');

      const t6TrojanDomain = parseSingleShareLink('trojan://p@ss:123/456#789@example.com:8443#Real');
      expect(t6TrojanDomain.password).toBe('p@ss:123/456#789');
      expect(t6TrojanDomain.server).toBe('example.com');
      expect(t6TrojanDomain.port).toBe(8443);
      expect(t6TrojanDomain.name).toBe('Real');
    });

    it('G3: R3-F2 多 # 与混合 ?/# 凭据完整解析且绝不跨出已闭合权威', () => {
      const m1 = parseSingleShareLink('trojan://p?a#b?c#d@1.2.3.4:443#Node');
      expect(m1.password).toBe('p?a#b?c#d');
      expect(m1.server).toBe('1.2.3.4');
      expect(m1.port).toBe(443);
      expect(m1.name).toBe('Node');

      const m2 = parseSingleShareLink('trojan://p#a#b@1.2.3.4:443#Node');
      expect(m2.password).toBe('p#a#b');
      expect(m2.server).toBe('1.2.3.4');
      expect(m2.port).toBe(443);
      expect(m2.name).toBe('Node');

      const m3 = parseSingleShareLink('vless://u#a#b@1.2.3.4:443#Node');
      expect(m3.uuid).toBe('u#a#b');
      expect(m3.server).toBe('1.2.3.4');
      expect(m3.port).toBe(443);
      expect(m3.name).toBe('Node');

      const m4 = parseSingleShareLink('hy2://p#a#b@1.2.3.4:443#Node');
      expect(m4.password).toBe('p#a#b');
      expect(m4.server).toBe('1.2.3.4');
      expect(m4.port).toBe(443);
      expect(m4.name).toBe('Node');

      const m4DefaultPort = parseSingleShareLink('hy2://p#a#b@1.2.3.4#Node');
      expect(m4DefaultPort.password).toBe('p#a#b');
      expect(m4DefaultPort.server).toBe('1.2.3.4');
      expect(m4DefaultPort.port).toBe(443);

      // 防跨界：已闭合权威后的多 # 与 @evil.com:80 必须整体保留为节点名
      const m5 = parseSingleShareLink('trojan://p#a@1.2.3.4:443#tag1#tag2@evil.com:80');
      expect(m5.password).toBe('p#a');
      expect(m5.server).toBe('1.2.3.4');
      expect(m5.port).toBe(443);
      expect(m5.name).toBe('tag1#tag2@evil.com:80');

      const mHttp = parseSingleShareLink('http://u#a#b@1.2.3.4:80#Node');
      expect(mHttp.username).toBe('u#a#b');
      expect(mHttp.server).toBe('1.2.3.4');
      expect(mHttp.port).toBe(80);
      expect(mHttp.name).toBe('Node');

      const mS5 = parseSingleShareLink('socks5://user#a#b@1.2.3.4:1080#Node');
      expect(mS5.username).toBe('user#a#b');
      expect(mS5.server).toBe('1.2.3.4');
      expect(mS5.port).toBe(1080);

      const mSs = parseSingleShareLink('ss://aes-256-gcm:p#a#b@1.2.3.4:8388#Node');
      expect(mSs.cipher).toBe('aes-256-gcm');
      expect(mSs.password).toBe('p#a#b');
      expect(mSs.server).toBe('1.2.3.4');
      expect(mSs.port).toBe(8388);

      const mR2F7 = parseSingleShareLink('trojan://p@1.1.1.1#a#b@2.2.2.2:443#RealNode');
      expect(mR2F7.password).toBe('p@1.1.1.1#a#b');
      expect(mR2F7.server).toBe('2.2.2.2');
      expect(mR2F7.port).toBe(443);
      expect(mR2F7.name).toBe('RealNode');
    });

    it('G4: R3-F3 vmess:// 形态 B 凭据含 # 与形态 A Base64 JSON 精准区分', () => {
      const vm1 = parseSingleShareLink('vmess://aes-128-gcm:uuid#hash@1.2.3.4:443#Node');
      expect(vm1.type).toBe('vmess');
      expect(vm1.cipher).toBe('aes-128-gcm');
      expect(vm1.uuid).toBe('uuid#hash');
      expect(vm1.server).toBe('1.2.3.4');
      expect(vm1.port).toBe(443);
      expect(vm1.name).toBe('Node');

      const vm2 = parseSingleShareLink('vmess://aes-128-gcm:u#a#b?c@1.2.3.4:443#Node');
      expect(vm2.cipher).toBe('aes-128-gcm');
      expect(vm2.uuid).toBe('u#a#b?c');
      expect(vm2.server).toBe('1.2.3.4');
      expect(vm2.port).toBe(443);

      const vm3 = parseSingleShareLink(
        'vmess://11111111-2222-3333-4444-555555555555#hash@1.2.3.4:443#Node',
      );
      expect(vm3.cipher).toBe('auto');
      expect(vm3.uuid).toBe('11111111-2222-3333-4444-555555555555#hash');
      expect(vm3.server).toBe('1.2.3.4');
      expect(vm3.port).toBe(443);

      // 形态 A 回归（URL-Safe 无 padding + #note@evil.com:80）
      const vmFormAB64 = toUrlSafeBase64NoPad(
        JSON.stringify({ add: '1.2.3.4', port: 443, id: 'uuid-1', net: 'tcp' }),
      );
      const vmFormA = parseSingleShareLink(`vmess://${vmFormAB64}#note@evil.com:80`);
      expect(vmFormA.server).toBe('1.2.3.4');
      expect(vmFormA.port).toBe(443);
      expect(vmFormA.name).toBe('note@evil.com:80');

      // 非法形态应抛出 VpnParseError
      expect(() => parseSingleShareLink('vmess://invalid!chars#Node')).toThrow(VpnParseError);
      const notJsonB64 = toUrlSafeBase64NoPad('not-json');
      expect(() => parseSingleShareLink(`vmess://${notJsonB64}#Node`)).toThrow(VpnParseError);
      const missingAddB64 = toUrlSafeBase64NoPad(JSON.stringify({ port: 443 }));
      expect(() => parseSingleShareLink(`vmess://${missingAddB64}#Node`)).toThrow(VpnParseError);
      expect(() => parseSingleShareLink('vmess://aes-128-gcm:@1.2.3.4:443#Node')).toThrow(
        VpnParseError,
      );
    });

    it('G5: R3-F4 原型污染键过滤、非法 IPv4/控制字符拦截与 Windows Zone ID 合法放行', () => {
      // 1) 原型污染键过滤：纯危险键时不挂载 plugin-opts
      const ssOnlyDangerous = parseSingleShareLink(
        'ss://aes-256-gcm:pw@1.2.3.4:8388/?plugin=custom-plug%3B__proto__%3Dpolluted%3Bconstructor%3Deval%3Bprototype%3Dx#SS',
      );
      expect(ssOnlyDangerous.plugin).toBe('custom-plug');
      expect(ssOnlyDangerous['plugin-opts']).toBeUndefined();

      // 2) 混合危险键、空键与正常键：仅保留正常键且无危险自有属性
      const ssMixed = parseSingleShareLink(
        'ss://aes-256-gcm:pw@1.2.3.4:8388/?plugin=custom-plug%3B__proto__%3Dpolluted%3Bconstructor%3Deval%3B%3Dempty%3Bmode%3Dhttp#SS',
      );
      expect(ssMixed['plugin-opts']).toEqual({ mode: 'http' });
      const pluginOpts = ssMixed['plugin-opts'] as Record<string, unknown>;
      expect(Object.prototype.hasOwnProperty.call(pluginOpts, '__proto__')).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(pluginOpts, 'constructor')).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(pluginOpts, 'prototype')).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(pluginOpts, '')).toBe(false);

      // 3) query 含原型污染键不影响正常参数解析
      const vlessProtoQuery = parseSingleShareLink(
        'vless://uuid-1@1.2.3.4:443?__proto__=p&constructor=c&prototype=x&sni=ok.com#Q',
      );
      expect(vlessProtoQuery.servername).toBe('ok.com');
      expect(Object.prototype.hasOwnProperty.call(vlessProtoQuery, 'constructor')).toBe(false);

      // 4) YAML plugin-opts 与锚点合并含原型污染键剥离
      const yamlProto = parseYamlNodes(`
x-bad: &badAnchor
  __proto__: polluted
  constructor: eval
  prototype: x
proxies:
  - name: YAML-Proto
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
    plugin: obfs
    plugin-opts:
      <<: *badAnchor
      mode: http
`);
      expect(yamlProto.errors).toEqual([]);
      expect(yamlProto.proxies).toHaveLength(1);
      const yamlOpts = yamlProto.proxies[0]['plugin-opts'] as Record<string, unknown>;
      expect(yamlOpts).toEqual({ mode: 'http' });
      expect(Object.prototype.hasOwnProperty.call(yamlOpts, '__proto__')).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(yamlOpts, 'constructor')).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(yamlOpts, 'prototype')).toBe(false);

      // 5) 非法 IPv4 拦截（URI + VMess JSON + YAML）
      expect(() => parseSingleShareLink('vless://uuid-1@999.999.999.999:443#BadIP')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@256.1.1.1:443#Bad256')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('hy2://pass@999.999.999.999#BadHy2')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@1.2.3:443#ShortIP')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@01.02.03.04:443#ZeroIP')).toThrow(
        VpnParseError,
      );
      const badVmessIp = toUrlSafeBase64NoPad(
        JSON.stringify({ add: '999.999.999.999', port: 443, id: 'uuid-1', net: 'tcp' }),
      );
      expect(() => parseSingleShareLink(`vmess://${badVmessIp}`)).toThrow(VpnParseError);
      const badYamlIp = parseYamlNodes(`
proxies:
  - name: BadYamlIP
    type: vless
    server: 999.999.999.999
    port: 443
`);
      expect(badYamlIp.proxies).toHaveLength(0);
      expect(badYamlIp.errors).toHaveLength(1);

      // 6) 控制字符与 %00-%1f/%7f 拦截（URI + VMess JSON + YAML）
      expect(() => parseSingleShareLink('vless://uuid-1@evil.com\x00.good.com:443#Null')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('http://evil.com\x00.good.com#HttpNull')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@evil.com\x1f.good.com:443#C1F')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@evil.com\x7f.good.com:443#C7F')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@evil.com%00.good.com:443#PctNull')).toThrow(
        VpnParseError,
      );
      expect(() => parseSingleShareLink('vless://uuid-1@[::1\x00]:443#V6Null')).toThrow(
        VpnParseError,
      );
      const badVmessCtrl = toUrlSafeBase64NoPad(
        JSON.stringify({ add: 'evil.com\x00.good.com', port: 443, id: 'uuid-1', net: 'tcp' }),
      );
      expect(() => parseSingleShareLink(`vmess://${badVmessCtrl}`)).toThrow(VpnParseError);
      const badYamlCtrl = parseYamlNodes(`
proxies:
  - name: BadYamlCtrl
    type: vless
    server: "evil.com\\0.good.com"
    port: 443
`);
      expect(badYamlCtrl.proxies).toHaveLength(0);
      expect(badYamlCtrl.errors).toHaveLength(1);

      // 7) 合法域名、单标签主机、IPv4-mapped IPv6 与 Windows 数字接口索引 Zone ID 放行
      expect(parseSingleShareLink('vless://uuid-1@123.example.com:443#D1').server).toBe(
        '123.example.com',
      );
      expect(parseSingleShareLink('vless://uuid-1@1.2.3.4.nip.io:443#D2').server).toBe(
        '1.2.3.4.nip.io',
      );
      expect(parseSingleShareLink('hy2://pass@gateway#D3').server).toBe('gateway');
      expect(parseSingleShareLink('http://localhost#D4').server).toBe('localhost');
      expect(parseSingleShareLink('vless://uuid-1@[::ffff:192.0.2.1]:443#V6M').server).toBe(
        '::ffff:192.0.2.1',
      );
      expect(parseSingleShareLink('vless://uuid-1@[fe80::1%eth0]:443#ZoneEth').server).toBe(
        'fe80::1%eth0',
      );
      expect(parseSingleShareLink('vless://uuid-1@[fe80::1%12]:443#ZoneWin12').server).toBe(
        'fe80::1%12',
      );

      const okYamlZone = parseYamlNodes(`
proxies:
  - name: YamlWinZone
    type: vless
    server: "fe80::1%12"
    port: 443
    uuid: uuid-1
`);
      expect(okYamlZone.errors).toEqual([]);
      expect(okYamlZone.proxies[0].server).toBe('fe80::1%12');
    });
  });

  describe('T13: 第 5 轮 R4-F1 与 R4-F2 安全回归测试', () => {
    it('R4-F1: 无 userinfo 端点与 Legacy 载体在 path/query 含 @ 且带 #Node 时绝不被劫持', () => {
      // m2_reviewer_r4_1 R4-F1-1 ~ R4-F1-9
      const f1 = parseSingleShareLink('http://1.2.3.4/ws?email=a@b.com#Node');
      expect(f1.server).toBe('1.2.3.4');
      expect(f1.port).toBe(80);
      expect(f1.username).toBeUndefined();
      expect(f1.name).toBe('Node');

      const f2 = parseSingleShareLink('http://1.2.3.4:8080/ws?email=a@b.com#Node');
      expect(f2.server).toBe('1.2.3.4');
      expect(f2.port).toBe(8080);
      expect(f2.username).toBeUndefined();
      expect(f2.name).toBe('Node');

      const f3 = parseSingleShareLink('socks5://1.2.3.4/ws@evil.com:80#Node');
      expect(f3.server).toBe('1.2.3.4');
      expect(f3.port).toBe(1080);
      expect(f3.username).toBeUndefined();
      expect(f3.name).toBe('Node');

      const f4 = parseSingleShareLink('socks5://1.2.3.4:1080/ws@evil.com:80#Node');
      expect(f4.server).toBe('1.2.3.4');
      expect(f4.port).toBe(1080);
      expect(f4.username).toBeUndefined();
      expect(f4.name).toBe('Node');

      const f5 = parseSingleShareLink('http://example.com:8080?k=a@b.com#Node');
      expect(f5.server).toBe('example.com');
      expect(f5.port).toBe(8080);
      expect(f5.username).toBeUndefined();
      expect(f5.name).toBe('Node');

      const f6 = parseSingleShareLink('https://gateway/ws@evil.com:80#Node');
      expect(f6.server).toBe('gateway');
      expect(f6.port).toBe(443);
      expect(f6.tls).toBe(true);
      expect(f6.username).toBeUndefined();
      expect(f6.name).toBe('Node');

      const f7 = parseSingleShareLink('https://[2001:db8::1]/ws?email=a@evil.com:80#Node');
      expect(f7.server).toBe('2001:db8::1');
      expect(f7.port).toBe(443);
      expect(f7.tls).toBe(true);
      expect(f7.username).toBeUndefined();
      expect(f7.name).toBe('Node');

      const f8 = parseSingleShareLink(
        'socks5s://dTM6cDNAMTAuMC4wLjM6MjA4MA==/?user=a@evil.com:80#Node',
      );
      expect(f8.server).toBe('10.0.0.3');
      expect(f8.port).toBe(2080);
      expect(f8.username).toBe('u3');
      expect(f8.password).toBe('p3');
      expect(f8.tls).toBe(true);
      expect(f8.name).toBe('Node');

      const f9 = parseSingleShareLink(
        'ss://YWVzLTI1Ni1nY206cHdAMS4yLjMuNDo4Mzg4/?plugin=custom%3Buser%3Da@evil.com:80#Node',
      );
      expect(f9.server).toBe('1.2.3.4');
      expect(f9.port).toBe(8388);
      expect(f9.cipher).toBe('aes-256-gcm');
      expect(f9.password).toBe('pw');
      expect(f9.plugin).toBe('custom');
      expect(f9.name).toBe('Node');

      // m2_challenger_r4_1 R4-F1 补充用例（含无路径直接 ?query、IPv6 带端口、socks://、vmess 形态 A 带 ?query、ss v2ray-plugin）
      const c1 = parseSingleShareLink('http://1.2.3.4:8080?email=u@evil.com:80#Node');
      expect(c1.server).toBe('1.2.3.4');
      expect(c1.port).toBe(8080);
      expect(c1.name).toBe('Node');

      const c2 = parseSingleShareLink('http://1.2.3.4/ws@evil.com:80#Node');
      expect(c2.server).toBe('1.2.3.4');
      expect(c2.port).toBe(80);
      expect(c2.name).toBe('Node');

      const c3 = parseSingleShareLink('https://example.com/api@evil.com:80#Node');
      expect(c3.server).toBe('example.com');
      expect(c3.port).toBe(443);
      expect(c3.tls).toBe(true);
      expect(c3.name).toBe('Node');

      const c5 = parseSingleShareLink(
        'socks://dTE6cDFAMTAuMC4wLjk6MTA4MQ/?tls=1&k=a@evil.com:80#Node',
      );
      expect(c5.server).toBe('10.0.0.9');
      expect(c5.port).toBe(1081);
      expect(c5.username).toBe('u1');
      expect(c5.password).toBe('p1');
      expect(c5.tls).toBe(true);
      expect(c5.name).toBe('Node');

      const c6 = parseSingleShareLink('http://[2001:db8::1]:8080/ws@evil.com:80#Node');
      expect(c6.server).toBe('2001:db8::1');
      expect(c6.port).toBe(8080);
      expect(c6.name).toBe('Node');

      const c7 = parseSingleShareLink('http://gateway?email=u@evil.com:80#Node');
      expect(c7.server).toBe('gateway');
      expect(c7.port).toBe(80);
      expect(c7.name).toBe('Node');

      const vmFormAB64 = toUrlSafeBase64NoPad(
        JSON.stringify({ add: '1.2.3.4', port: 443, id: 'uuid-1', net: 'tcp' }),
      );
      const c8WithFrag = parseSingleShareLink(`vmess://${vmFormAB64}?x=a@evil.com:80#Node`);
      expect(c8WithFrag.server).toBe('1.2.3.4');
      expect(c8WithFrag.port).toBe(443);
      expect(c8WithFrag.uuid).toBe('uuid-1');
      expect(c8WithFrag.name).toBe('Node');

      const c8NoFrag = parseSingleShareLink(`vmess://${vmFormAB64}?x=a@evil.com:80`);
      expect(c8NoFrag.server).toBe('1.2.3.4');
      expect(c8NoFrag.port).toBe(443);
      expect(c8NoFrag.uuid).toBe('uuid-1');

      const c9 = parseSingleShareLink(
        'ss://YWVzLTI1Ni1nY206cHcxMjNAMTAuMC4wLjE6ODM4OA==/?plugin=v2ray-plugin%3Bhost%3Da@evil.com:80#Node',
      );
      expect(c9.server).toBe('10.0.0.1');
      expect(c9.port).toBe(8388);
      expect(c9.cipher).toBe('aes-256-gcm');
      expect(c9.password).toBe('pw123');
      expect(c9.plugin).toBe('v2ray-plugin');
      expect(c9.name).toBe('Node');

      // 正交对照组：合法 userinfo 后带 /ws?email=... 绝不误闭合
      const ctrl1 = parseSingleShareLink('http://user@1.2.3.4/ws?email=a@b.com#Node');
      expect(ctrl1.server).toBe('1.2.3.4');
      expect(ctrl1.port).toBe(80);
      expect(ctrl1.username).toBe('user');
      expect(ctrl1.name).toBe('Node');

      const ctrl2 = parseSingleShareLink('http://user:1234@1.2.3.4/ws?email=a@b.com#Node');
      expect(ctrl2.server).toBe('1.2.3.4');
      expect(ctrl2.port).toBe(80);
      expect(ctrl2.username).toBe('user');
      expect(ctrl2.password).toBe('1234');
      expect(ctrl2.name).toBe('Node');

      const ctrl3 = parseSingleShareLink('http://u#p@1.2.3.4/ws?email=a@b.com#Node');
      expect(ctrl3.server).toBe('1.2.3.4');
      expect(ctrl3.port).toBe(80);
      expect(ctrl3.username).toBe('u#p');
      expect(ctrl3.name).toBe('Node');
    });

    it('R4-F2: 无效或残缺 vmess:// 附带 #note@evil.com:80 必须抛出 VpnParseError 且兼容含 # 形态 B', () => {
      // 非 JSON Base64 载荷 + #note@evil.com:80
      expect(() => parseSingleShareLink('vmess://bm90LWpzb24#note@evil.com:80')).toThrow(
        VpnParseError,
      );
      // 缺少 add/port 的残缺 JSON + #note@evil.com:80
      expect(() =>
        parseSingleShareLink('vmess://eyJpZCI6InV1aWQtMSIsIm5ldCI6InRjcCJ9#note@evil.com:80'),
      ).toThrow(VpnParseError);
      // 非法 Base64 字符 + #note@evil.com:80
      expect(() => parseSingleShareLink('vmess://invalid!b64#note@evil.com:80')).toThrow(
        VpnParseError,
      );

      // 形态 B 含 '#' 兼容回归（R3-F3）
      const vmCompat1 = parseSingleShareLink('vmess://aes-128-gcm:uuid#hash@1.2.3.4:443#Node');
      expect(vmCompat1.cipher).toBe('aes-128-gcm');
      expect(vmCompat1.uuid).toBe('uuid#hash');
      expect(vmCompat1.server).toBe('1.2.3.4');
      expect(vmCompat1.port).toBe(443);
      expect(vmCompat1.name).toBe('Node');

      const vmCompat2 = parseSingleShareLink('vmess://uuid#hash@1.2.3.4:443#Node');
      expect(vmCompat2.cipher).toBe('auto');
      expect(vmCompat2.uuid).toBe('uuid#hash');
      expect(vmCompat2.server).toBe('1.2.3.4');
      expect(vmCompat2.port).toBe(443);
      expect(vmCompat2.name).toBe('Node');
    });
  });
});
