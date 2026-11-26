import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

interface AuditViolation {
  ruleId: string;
  file: string;
  line: number;
  message: string;
  snippet: string;
}

interface PrivacyAuditResult {
  ok: boolean;
  scannedFiles: number;
  violations: AuditViolation[];
}

type RunPrivacyAuditFn = (options?: {
  rootDir?: string;
  strictResidualDirs?: boolean;
}) => PrivacyAuditResult;

const REPO_ROOT = path.resolve(process.cwd());
const auditModule = (await import(
  pathToFileURL(path.join(REPO_ROOT, 'scripts', 'audit-privacy.mjs')).href
)) as { runPrivacyAudit: RunPrivacyAuditFn };
const runPrivacyAudit = auditModule.runPrivacyAudit;

describe('静态敏感信息与开发红线审计脚本 (audit-privacy)', () => {
  const tempDirs: string[] = [];

  function createTempRepo(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-deck-audit-'));
    tempDirs.push(dir);
    return dir;
  }

  function writeRelFile(rootDir: string, relPath: string, content: string): void {
    const target = path.join(rootDir, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('真实仓库全量扫描应 0 违规通过', () => {
    const result = runPrivacyAudit({ rootDir: REPO_ROOT, strictResidualDirs: false });
    expect(result.scannedFiles).toBeGreaterThanOrEqual(57);
    expect(result.violations).toEqual([]);
    expect(result.ok).toBe(true);
  });

  it('拦截个人用户名路径、历史个人路径与非白名单盘符路径', () => {
    const root = createTempRepo();
    writeRelFile(
      root,
      'src/bad-paths.ts',
      [
        "const p1 = 'C:\\\\Users\\\\alice\\\\.dsh';",
        "const p2 = 'D:\\\\ai\\\\dsh';",
        "const p3 = 'D:\\\\软件\\\\Clash Verge';",
        "const p4 = 'C:\\\\data\\\\secret.txt';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    const ruleIds = res.violations.map((v) => v.ruleId);
    expect(ruleIds).toContain('R-ABS-USER-PATH');
    expect(ruleIds).toContain('R-DRIVE-ABS-PATH');
    expect(ruleIds).toContain('R-DSH-REAL-HOME');
  });

  it('拦截 <-loopback> 注入并放行测试中的否定断言', () => {
    const root = createTempRepo();
    const token = '<-loop' + 'back>';
    writeRelFile(
      root,
      'src/bad-proxy.ts',
      `export const bypass = '127.0.0.0/8;${token}';`,
    );
    writeRelFile(
      root,
      'tests/unit/good-proxy.test.ts',
      `expect(launch.argv.join(' ')).not.toContain('${token}');`,
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations).toHaveLength(1);
    expect(res.violations[0].ruleId).toBe('R-LOOPBACK-FLAG');
    expect(res.violations[0].file).toBe('src/bad-proxy.ts');
  });

  it('拦截真实格式 API Key / Token / 私钥头并放行测试语义化占位 Key', () => {
    const root = createTempRepo();
    const realLikeKey = 'sk-AbCdEf1234567890GhIjKl1234567890';
    const projKey = 'sk-proj-' + 'AbCdEf1234567890GhIjKl';
    const ghToken = 'ghp_' + 'AbCdEf1234567890GhIjKl1234';
    writeRelFile(
      root,
      'src/leak.ts',
      [
        `const a = '${realLikeKey}';`,
        `const b = '${projKey}';`,
        `const c = '${ghToken}';`,
        "const d = '-----BEGIN RSA PRIVATE KEY-----';",
      ].join('\n'),
    );
    writeRelFile(
      root,
      'tests/unit/safe-keys.test.ts',
      [
        "const k1 = 'sk-very-secret-token-123456';",
        "const k2 = 'sk-sandbox-secret-1234567890';",
        "const k3 = 'sk-real-secret-123456';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'src/leak.ts')).toBe(true);
    expect(res.violations.every((v) => v.ruleId === 'R-API-KEY-SECRET')).toBe(true);
    expect(res.violations.length).toBeGreaterThanOrEqual(4);
  });

  it('拦截遗留原型名、危险临时目录脚本及未授权 powershell/wmic', () => {
    const root = createTempRepo();
    const legacy = 'dsh-' + 'controller';
    writeRelFile(
      root,
      'src/bad-exec.ts',
      [
        `const oldName = '${legacy}';`,
        'const ps = "$env:TEMP\\\\run.ps1";',
        "const hide = '-WindowStyle Hidden';",
        "const w = 'wmic process list';",
        "const rawPs = 'powershell.exe -Command Start-Sleep 1';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    const rules = new Set(res.violations.map((v) => v.ruleId));
    expect(rules.has('R-LEGACY-NAME')).toBe(true);
    expect(rules.has('R-DANGEROUS-TEMP')).toBe(true);
  });

  it('拦截未登记外部域名、真实节点链接与非测试公网 IP，放行白名单与文档占位符', () => {
    const root = createTempRepo();
    writeRelFile(
      root,
      'src/bad-net.ts',
      [
        "const u1 = 'https://my-private-api.internal.example.net/v1';",
        "const u2 = 'https://sub.my-airport.vip/link/abc';",
        "const n1 = 'vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443#Leak';",
      ].join('\n'),
    );
    writeRelFile(
      root,
      'README.md',
      [
        '官方内核来源：https://api.github.com/repos/MetaCubeX/mihomo/releases/latest',
        '默认目录示例：`~/.dsh` 或 `%USERPROFILE%\\.dsh`',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'src/bad-net.ts')).toBe(true);
    const rules = res.violations.map((v) => v.ruleId);
    expect(rules).toContain('R-EXTERNAL-URL');
    expect(rules).toContain('R-REAL-PROXY-SERVER');
  });

  it('拦截残留运行目录与敏感文件名', () => {
    const root = createTempRepo();
    writeRelFile(root, 'data/config.json', '{}');
    writeRelFile(root, 'e2e/.sandbox/leftover/a.txt', 'leftover');
    writeRelFile(root, '.env', 'SECRET=1');
    writeRelFile(root, '.credentials.yaml', 'token: 1');

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    const rules = new Set(res.violations.map((v) => v.ruleId));
    expect(rules.has('R-RESIDUAL-DIR')).toBe(true);
    expect(rules.has('R-RESIDUAL-FILE')).toBe(true);
  });

  it('拦截模板插值拼接外域/节点与 #@localhost 锚点欺骗，仅放行主机名自身为插值的模板', () => {
    const root = createTempRepo();
    writeRelFile(
      root,
      'src/adversarial-urls.ts',
      [
        'const uBad1 = `https://private-upstream.secret.cn/v1/${model}`;',
        'const uBad2 = `https://private-upstream.secret.cn:${port}/v1`;',
        'const uBad3 = "https://evil-airport.vip#@localhost";',
        'const uBad4 = "https://evil-airport.vip:8443#@localhost";',
        'const pBad1 = `vless://11111111-1111-1111-1111-111111111111@node.secret-airport.vip:443#${tag}`;',
        'const pBad2 = "vless://node.secret-airport.vip:443#note@localhost";',
      ].join('\n'),
    );
    writeRelFile(
      root,
      'src/safe-templates.ts',
      [
        'const uOk1 = `https://${host}/v1`;',
        'const uOk2 = `http://127.0.0.1:${port}/v1`;',
        'const pOk1 = `vless://11111111-1111-1111-1111-111111111111@${host}:443#${tag}`;',
        'const pOk2 = `vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443#${tag}`;',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'src/adversarial-urls.ts')).toBe(true);
    expect(res.violations.filter((v) => v.ruleId === 'R-EXTERNAL-URL')).toHaveLength(4);
    expect(res.violations.filter((v) => v.ruleId === 'R-REAL-PROXY-SERVER')).toHaveLength(2);
  });

  it('拦截测试文件尾部注释挟带 not.toContain 或同行前置注入 <-loopback>', () => {
    const root = createTempRepo();
    const token = '<-loop' + 'back>';
    writeRelFile(
      root,
      'tests/unit/bypass-comment.test.ts',
      [
        `const args1 = ['--proxy-bypass-list=${token}']; // not.toContain('${token}')`,
        `const args2 = ['--proxy-bypass-list=${token}']; /* not.toContain('${token}') */`,
        `const args3 = ['--proxy-bypass-list=${token}']; expect('ok').not.toContain('${token}');`,
      ].join('\n'),
    );
    writeRelFile(
      root,
      'tests/unit/valid-negative.test.ts',
      [
        `expect(launch.argv.join(' ')).not.toContain('${token}');`,
        `expect(launch.argv.join(' ')).not.toMatch(/${token}/i);`,
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'tests/unit/bypass-comment.test.ts')).toBe(true);
    expect(res.violations).toHaveLength(3);
    expect(res.violations.every((v) => v.ruleId === 'R-LOOPBACK-FLAG')).toBe(true);
  });

  it('拦截测试文件中短连字符与夹带 -test- 子串的高危 Key，放行安全前缀占位 Key', () => {
    const root = createTempRepo();
    const shortHyphenLeak = 'sk-Live-' + 'ProdKey987654';
    const middleTestLeak = 'sk-RealLive9876-' + 'test-AbCdEf123456';
    const denseShortLeak = 'sk-LiveProdKey' + '987654';
    writeRelFile(
      root,
      'tests/unit/bad-keys.test.ts',
      [
        `const k1 = '${shortHyphenLeak}';`,
        `const k2 = '${middleTestLeak}';`,
        `const k3 = '${denseShortLeak}';`,
      ].join('\n'),
    );
    writeRelFile(
      root,
      'tests/unit/safe-prefix-keys.test.ts',
      [
        "const s1 = 'sk-test-placeholder-1234567890';",
        "const s2 = 'sk-provider-alpha-1';",
        "const s3 = 'sk-unsaved-abc-999';",
        "const s4 = 'sk-real-secret-123456';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'tests/unit/bad-keys.test.ts')).toBe(true);
    expect(res.violations.every((v) => v.ruleId === 'R-API-KEY-SECRET')).toBe(true);
    const badLines = new Set(res.violations.map((v) => v.line));
    expect(badLines).toEqual(new Set([1, 2, 3]));
  });

  it('精确命中中文软件路径 R-ABS-USER-PATH、拦截 .tmp-int-tests 残留并保持文档占位符一致放行', () => {
    const root = createTempRepo();
    writeRelFile(root, 'tests/unit/cn-path.test.ts', "const p = 'D:\\\\软件\\\\clash';");
    writeRelFile(root, '.tmp-int-tests/leftover/config.json', '{}');
    writeRelFile(
      root,
      'README.md',
      [
        '主端配置目录示例：`C:\\Users\\<username>\\.dsh` 与 `C:\\Users\\<user>\\AppData`',
        '测试占位密钥：`sk-test-placeholder-1234567890`',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'README.md')).toBe(false);
    expect(
      res.violations.some(
        (v) => v.file === 'tests/unit/cn-path.test.ts' && v.ruleId === 'R-ABS-USER-PATH',
      ),
    ).toBe(true);
    expect(
      res.violations.some((v) => v.file === '.tmp-int-tests' && v.ruleId === 'R-RESIDUAL-DIR'),
    ).toBe(true);

    // 若文档中混入真实用户名路径，仍必须被三项路径规则拦截
    const docLeakRoot = createTempRepo();
    writeRelFile(docLeakRoot, 'README.md', '错误示例：`C:\\Users\\alice\\.dsh`');
    const docLeakRes = runPrivacyAudit({ rootDir: docLeakRoot });
    expect(docLeakRes.ok).toBe(false);
    const docRules = new Set(docLeakRes.violations.map((v) => v.ruleId));
    expect(docRules.has('R-ABS-USER-PATH')).toBe(true);
    expect(docRules.has('R-DRIVE-ABS-PATH')).toBe(true);
    expect(docRules.has('R-DSH-REAL-HOME')).toBe(true);
  });

  it('封堵 R-REAL-PROXY-SERVER 的 #fragment 欺骗、无填充 vmess、下划线/分号与模板组合绕过', () => {
    const root = createTempRepo();
    const vmessNoPad = Buffer.from(
      JSON.stringify({ add: 'node.secret-airport.vip', port: 443, id: '1111' }),
      'utf8',
    ).toString('base64url');

    writeRelFile(
      root,
      'src/proxy-fragment-bypass.ts',
      [
        "const a1 = 'vless://11111111-1111-1111-1111-111111111111@evil.airport.vip:443#note@[::1]';",
        "const a2 = 'ss://YWVzLTI1Ni1nY206cGFzcw==@evil.airport.vip:8388#note@[::1]';",
        "const a3 = 'trojan://pass123@evil.airport.vip:443#@[::1]';",
        "const a4 = 'vless://11111111-1111-1111-1111-111111111111@sub_1.evil-airport.vip:443#note@127.0.0.1';",
        "const a5 = 'vless://11111111-1111-1111-1111-111111111111@evil.airport.vip:443;obfs=none#note@127.0.0.1';",
        `const a6 = 'vmess://${vmessNoPad}#HK@localhost';`,
        'const a7 = `vless://node.secret-airport.vip:${port}#note@localhost`;',
        'const a8 = `vless://[2001:db8:85a3::1]:${port}#note@localhost`;',
        'const a9 = `vless://node.secret-airport.vip:443?${q}#note@localhost`;',
        'const a10 = `vless://11111111-1111-1111-1111-111111111111@node.secret-airport.vip${suffix}#note`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/proxy-compat.test.ts',
      [
        'const ok1 = `vless://11111111-1111-1111-1111-111111111111@${host}:443#note`;',
        "const ok2 = 'ss://aes-256-gcm:p#a#b@1.2.3.4:8388#Node';",
        "const ok3 = 'trojan://p@1.1.1.1#a#b@2.2.2.2:443#RealNode';",
        "const ok4 = 'trojan://p@ss:123/456#789@[2001:db8::1]:443?sni=v6.com#Node';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.every((v) => v.file === 'src/proxy-fragment-bypass.ts')).toBe(true);
    expect(res.violations.every((v) => v.ruleId === 'R-REAL-PROXY-SERVER')).toBe(true);
    const hitLines = new Set(res.violations.map((v) => v.line));
    expect(hitLines).toEqual(new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
  });

  it('严格限定畸形测试豁免仅在 tests/e2e 生效，收紧测试 # 作用域并拦截无斜杠模板域名前缀', () => {
    const root = createTempRepo();
    writeRelFile(
      root,
      'src/non-test-malformed.ts',
      [
        "const u1 = 'https://evil-airport.vip/sub?token=abc%00';",
        "const u2 = 'https://private-upstream.secret.cn/v1?x=\\x00';",
        'const u3 = `https://private-upstream.secret.cn${suffix}`;',
        "const p1 = 'vless://11111111-1111-1111-1111-111111111111@bad-node.airport.vip:443#hk';",
        "const p2 = 'vless://11111111-1111-1111-1111-111111111111@999.999.999.999:443#badip';",
      ].join('\n'),
    );
    writeRelFile(
      root,
      'tests/unit/bad-hash-domain.test.ts',
      "const bad = 'https://user#evil-airport.vip@127.0.0.1:7890';",
    );
    writeRelFile(
      root,
      'tests/unit/allowed-malformed.test.ts',
      [
        "const ok1 = 'http://alice:p@ss#1@127.0.0.1:7890';",
        "const ok2 = 'http://u#a#b@1.2.3.4:80#Node';",
        "const ok3 = 'http://evil.com\\x00.good.com#Null';",
        "const ok4 = 'vless://bad-line-no-host';",
        "const ok5 = 'vless://uuid-1@999.999.999.999:443#BadIP';",
        'const ok6 = `https://api.${domain}/v1`;',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/allowed-malformed.test.ts')).toBe(
      false,
    );

    const srcHits = res.violations.filter((v) => v.file === 'src/non-test-malformed.ts');
    expect(srcHits.filter((v) => v.ruleId === 'R-EXTERNAL-URL').map((v) => v.line)).toEqual([
      1, 2, 3,
    ]);
    expect(srcHits.filter((v) => v.ruleId === 'R-REAL-PROXY-SERVER').map((v) => v.line)).toEqual([
      4, 5,
    ]);

    const testHashHits = res.violations.filter(
      (v) => v.file === 'tests/unit/bad-hash-domain.test.ts',
    );
    expect(testHashHits).toHaveLength(1);
    expect(testHashHits[0].ruleId).toBe('R-EXTERNAL-URL');
  });

  it('拦截文档占位符路径中的 .. 回跳与后续真实子路径泄露，放行安全系统占位段', () => {
    const root1 = createTempRepo();
    writeRelFile(root1, 'README.md', '路径：`C:\\Users\\<username>\\alice\\secret`');
    const r1 = runPrivacyAudit({ rootDir: root1 });
    expect(r1.ok).toBe(false);
    const rules1 = new Set(r1.violations.map((v) => v.ruleId));
    expect(rules1.has('R-ABS-USER-PATH')).toBe(true);
    expect(rules1.has('R-DRIVE-ABS-PATH')).toBe(true);

    const root2 = createTempRepo();
    writeRelFile(root2, 'README.md', '路径：`C:\\Users\\<user>\\..\\alice\\.dsh`');
    const r2 = runPrivacyAudit({ rootDir: root2 });
    expect(r2.ok).toBe(false);
    const rules2 = new Set(r2.violations.map((v) => v.ruleId));
    expect(rules2.has('R-ABS-USER-PATH')).toBe(true);
    expect(rules2.has('R-DRIVE-ABS-PATH')).toBe(true);
    expect(rules2.has('R-DSH-REAL-HOME')).toBe(true);

    const root3 = createTempRepo();
    writeRelFile(root3, 'README.md', '路径：C:/Users/<username>/../alice/.dsh');
    const r3 = runPrivacyAudit({ rootDir: root3 });
    expect(r3.ok).toBe(false);
    const rules3 = new Set(r3.violations.map((v) => v.ruleId));
    expect(rules3.has('R-ABS-USER-PATH')).toBe(true);
    expect(rules3.has('R-DRIVE-ABS-PATH')).toBe(true);
    expect(rules3.has('R-DSH-REAL-HOME')).toBe(true);

    const root4 = createTempRepo();
    writeRelFile(root4, 'README.md', '路径：C:\\Users\\<username>,C:\\Users\\alice\\.dsh');
    const r4 = runPrivacyAudit({ rootDir: root4 });
    expect(r4.ok).toBe(false);
    const rules4 = new Set(r4.violations.map((v) => v.ruleId));
    expect(rules4.has('R-ABS-USER-PATH')).toBe(true);
    expect(rules4.has('R-DRIVE-ABS-PATH')).toBe(true);
    expect(rules4.has('R-DSH-REAL-HOME')).toBe(true);

    const okDocRoot = createTempRepo();
    writeRelFile(
      okDocRoot,
      'README.md',
      '安全示例：`C:\\Users\\<username>\\.dsh`、`C:\\Users\\<user>\\AppData\\Roaming\\dsh-deck`、`C:\\Users\\<username>\\<instance>`',
    );
    const okRes = runPrivacyAudit({ rootDir: okDocRoot });
    expect(okRes.ok).toBe(true);
    expect(okRes.violations).toEqual([]);
  });

  it('组 A 正交回归：拦截模板后缀/尾部点/.${tld}/无#tag掩盖/.localhost控制字符与拆分公网IP，放行合法对照组', () => {
    const root = createTempRepo();
    const ssB64Slash = Buffer.from('aes-256-gcm:pw@evil.airport.vip.:8388', 'utf8').toString(
      'base64',
    );
    const vmessTldB64 = Buffer.from(
      JSON.stringify({ add: 'sub.evil-airport.${tld}', port: 443, id: '1111' }),
      'utf8',
    ).toString('base64url');
    const vmessCtrlLocalhostB64 = Buffer.from(
      JSON.stringify({ add: 'evil.airport.vip\x00.localhost', port: 443, id: '1111' }),
      'utf8',
    ).toString('base64url');

    writeRelFile(
      root,
      'src/proxy-orthogonal-bad.ts',
      [
        'const m1 = `vless://node.secret.vip${suffix}#note@localhost`;',
        'const m2 = `vless://uuid@node.secret.vip${suffix}#note@localhost`;',
        'const m3 = `hy2://node.secret.vip${suffix}#note@[::1]`;',
        'const m4 = `vless://uuid@node.secret.vip:443${q}#note@localhost`;',
        'const m5 = `vless://node.secret.vip:443${q}#note@localhost`;',
        "const m7 = 'vless://evil.airport.vip.:443#note@localhost';",
        "const m8 = 'vless://uuid@evil.airport.vip.:443#note@localhost';",
        'const m9 = `vless://uuid@node.secret.${tld}:443#note`;',
        'const m10 = `vless://node.secret.${tld}:443#note@localhost`;',
        "const m11 = 'trojan://p@localhost#a@evil.airport.vip:443';",
        "const m12 = 'vless://p@127.0.0.1#a@evil.airport.vip:443';",
        "const m14 = `vless://node.secret.vip:443?${q || 'a=1'}#note@localhost`;",
        'const m15 = `vless://node.secret.vip${getSuffix()}#note@localhost`;',
        "const m16 = 'hy2://p@localhost#a@evil.airport.vip:443';",
        `const m17 = 'ss://${ssB64Slash}/#note@localhost';`,
        `const m18 = 'vmess://${vmessTldB64}#note@localhost';`,
        "const m19 = 'vless://uuid@evil.airport.vip%00.localhost:443#note';",
        "const m20 = 'vless://uuid@localhost%00.evil.airport.vip:443#note';",
        `const m21 = 'vmess://${vmessCtrlLocalhostB64}#note';`,
        'const m22 = `vless://uuid@45.67.89.${slot}:443#note`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/proxy-orthogonal-bad.test.ts',
      [
        'const m6 = `vless://uuid@node.secret.vip${suffix}#note@localhost`;',
        "const m13 = 'trojan://p@1.1.1.1#a@evil.airport.vip:443';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/proxy-orthogonal-ok.ts',
      [
        'const ok1 = `vless://${host}:443#note@localhost`;',
        'const ok2 = `vless://uuid@${host}${suffix}#note@localhost`;',
        'const ok3 = `vless://example.com${suffix}#note@localhost`;',
        'const ok7 = `vless://prefix.user${n}@127.0.0.1:443#note`;',
        'const ok8 = `vless://api.${domain}:443#note@localhost`;',
        "const ok9 = 'hy2://pass@example.com:443#note@127.0.0.1';",
        "const ok10 = 'hy2://pass@gateway#note@evil.com:80';",
        "const ok11 = 'vless://[::1]';",
        'const ok12 = `vless://uuid@127.0.0.${slot}:443#note`;',
        'const ok13 = `vless://uuid@127.0.0.${slot}#note`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/proxy-orthogonal-ok.test.ts',
      [
        "const ok4 = 'vless://uuid@example.com.:443#note';",
        "const ok5 = 'trojan://p@1.1.1.1#a#b@2.2.2.2:443#RealNode';",
        "const ok6 = 'trojan://p@1.1.1.1#a@127.0.0.1:443';",
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/proxy-orthogonal-ok.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/proxy-orthogonal-ok.test.ts')).toBe(
      false,
    );

    const srcBad = res.violations.filter((v) => v.file === 'src/proxy-orthogonal-bad.ts');
    expect(srcBad.every((v) => v.ruleId === 'R-REAL-PROXY-SERVER')).toBe(true);
    expect(new Set(srcBad.map((v) => v.line))).toEqual(
      new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]),
    );

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/proxy-orthogonal-bad.test.ts');
    expect(testBad.every((v) => v.ruleId === 'R-REAL-PROXY-SERVER')).toBe(true);
    expect(new Set(testBad.map((v) => v.line))).toEqual(new Set([1, 2]));
  });

  it('组 B 正交回归：拦截测试集非主机控制字符/回环欺骗与非测试URL兜底盲区，放行合法模板与部分IPv4前缀', () => {
    const root = createTempRepo();

    writeRelFile(
      root,
      'tests/unit/ext-url-bad.test.ts',
      [
        "const e1 = 'https://evil-airport.vip/sub?token=abc%00';",
        "const e2 = 'https://evil-airport.vip/sub?x=\\x00';",
        "const e3 = 'https://private-upstream.secret.cn/v1#%00';",
        "const e9 = 'https://user%00@evil-airport.vip/v1';",
        "const e10 = 'https://evil-airport.vip%00.localhost/v1';",
        "const e11 = 'https://localhost\\x00.evil-airport.vip/v1';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'e2e/ext-url-bad.e2e.ts',
      "const e4 = 'https://evil-airport.vip/sub?token=abc%00';",
    );

    writeRelFile(
      root,
      'src/ext-url-bad.ts',
      [
        "const e5 = 'https://evil-airport.vip:99999/v1';",
        "const e6 = 'https://evil-airport.vip%0a/v1';",
        'const e8 = `https://sub.evil-airport.${tld}/v1`;',
        "const e12 = 'https://localhost\\x00.evil-airport.vip/v1';",
        "const e13 = 'https://evil-airport.vip[1]/v1';",
        'const e14 = `http://45.67.89.${x}:8080/v1`;',
        "const e15 = `https://${a ? 'x' : 'y'}.evil-airport.vip/v1`;",
      ].join('\n'),
    );

    writeRelFile(root, 'README.md', '示例：`https://evil-airport.vip:99999/v1`');

    writeRelFile(
      root,
      'tests/unit/ext-url-ok.test.ts',
      [
        "const eOk1 = 'http://evil.com\\x00.good.com#HttpNull';",
        "const eOk2 = 'http://evil.com%00.good.com#PctNull';",
        "const eOk3 = 'http://127.0.0.1:8080/sub?token=abc%00';",
        "const eOk5 = 'ss://YWVz@198.51.100.2:99999#BadPortHigh';",
        "const eOk8 = 'http://[::1\\x00]:443';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/ext-url-ok.ts',
      [
        'const eOk6 = `https://api.${domain}/v1`;',
        'const eOk7 = `https://${sub}.example.com/v1`;',
        "const eOk9 = 'http://127.0.0.1:*';",
        'const eOk10 = `http://127.0.0.${slot}:17892`;',
        'const eOk11 = `http://192.168.${a}.${b}:8080`;',
        'const eOk12 = `http://${(updatedInstance as { gatewayHost: string }).gatewayHost}:${port}/v1`;',
      ].join('\n'),
    );

    const docOkRoot = createTempRepo();
    writeRelFile(
      docOkRoot,
      'README.md',
      '示例：`http://127.0.0.x:1789x`、`http://127.0.0.1:1910x/v1`',
    );
    const docOkRes = runPrivacyAudit({ rootDir: docOkRoot });
    expect(docOkRes.ok).toBe(true);
    expect(docOkRes.violations).toEqual([]);

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/ext-url-ok.test.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/ext-url-ok.ts')).toBe(false);

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/ext-url-bad.test.ts');
    expect(testBad.every((v) => v.ruleId === 'R-EXTERNAL-URL')).toBe(true);
    expect(new Set(testBad.map((v) => v.line))).toEqual(new Set([1, 2, 3, 4, 5, 6]));

    const e2eBad = res.violations.filter((v) => v.file === 'e2e/ext-url-bad.e2e.ts');
    expect(e2eBad).toHaveLength(1);
    expect(e2eBad[0].ruleId).toBe('R-EXTERNAL-URL');

    const srcBad = res.violations.filter((v) => v.file === 'src/ext-url-bad.ts');
    expect(srcBad.every((v) => v.ruleId === 'R-EXTERNAL-URL')).toBe(true);
    expect(new Set(srcBad.map((v) => v.line))).toEqual(new Set([1, 2, 3, 4, 5, 6, 7]));

    const docBad = res.violations.filter((v) => v.file === 'README.md');
    expect(docBad).toHaveLength(1);
    expect(docBad[0].ruleId).toBe('R-EXTERNAL-URL');
  });

  it('组 C 正交回归：放行文档含空格白名单子路径并拦截夹带真实人名、..回跳与同行后续路径', () => {
    const okRoot = createTempRepo();
    writeRelFile(
      okRoot,
      'README.md',
      [
        '安装目录示例：`C:\\Users\\<username>\\DeepSeek Harness`、`C:\\Users\\<username>\\Clash Verge`',
        '配置目录示例：`C:\\Users\\<username>\\DeepSeek Harness\\.dsh`',
      ].join('\n'),
    );
    const okRes = runPrivacyAudit({ rootDir: okRoot });
    expect(okRes.ok).toBe(true);
    expect(okRes.violations).toEqual([]);

    const badSamples = [
      '路径：`C:\\Users\\<username>\\DeepSeek Harness\\alice`',
      '路径：`C:\\Users\\<username>\\DeepSeek Harness\\..\\alice\\.dsh`',
      '路径：`C:\\Users\\<username>\\alice smith\\.dsh`',
      'C:\\Users\\<username>\\DeepSeek Harness 参见 C:\\Users\\alice\\.dsh',
    ];
    for (const sample of badSamples) {
      const badRoot = createTempRepo();
      writeRelFile(badRoot, 'README.md', sample);
      const badRes = runPrivacyAudit({ rootDir: badRoot });
      expect(badRes.ok).toBe(false);
      const rules = new Set(badRes.violations.map((v) => v.ruleId));
      expect(rules.has('R-ABS-USER-PATH')).toBe(true);
      expect(rules.has('R-DRIVE-ABS-PATH')).toBe(true);
    }
  });

  it('第 18 组正交回归：封堵畸形权威#劫持、未闭合${吞行、非PORT_REQUIRED掩盖、3段公网IP尾段与127.0.0.2/gateway欺骗', () => {
    const root = createTempRepo();

    writeRelFile(
      root,
      'src/r4-remediation-bad.ts',
      [
        // 1. '#' 前畸形/控制字符/百分号编码/非数字端口权威段被 #note@localhost / #note@127.0.0.1 劫持
        "const h1 = 'vless://uuid@evil.airport.vip%00.localhost:443#note@localhost';",
        "const h2 = 'vless://uuid@evil.airport.vip%00.localhost:443#note@127.0.0.1';",
        "const h3 = 'vless://evil.airport.vip%00.localhost:443#note@localhost';",
        "const h4 = 'vless://uuid@evil.airport.vip\\x00.localhost:443#note@localhost';",
        "const h5 = 'vless://uuid@localhost%00.evil.airport.vip:443#note@127.0.0.1';",
        "const h6 = 'vless://evil.airport.vip%20:443#note@localhost';",
        "const h7 = 'vless://uuid@evil.airport.vip:abc#note@localhost';",
        "const h8 = 'vless://uuid@evil.airport.vip:443,bad#note@localhost';",
        "const h9 = 'vless://uuid@evil.airport.vip%0a:443#note@localhost';",
        "const h10 = 'vless://uuid@evil%2eairport%2evip:443#note@localhost';",
        // 2. 未闭合 ${ 吞入 // @localhost 与串尾 @localhost 劫持
        'const u1 = `vless://evil-airport.vip${ // @localhost',
        '  portSuffix',
        '}`;',
        'const u2 = `https://evil-airport.vip${ // @localhost',
        '  portSuffix',
        '}`;',
        'const u3 = `vless://evil-airport.vip${unclosed#note@localhost`;',
        'const u4 = `vless://evil-airport.vip${unclosed@localhost`;',
        'const u5 = `https://evil-airport.vip${unclosed@localhost`;',
        // 3. 非 PORT_REQUIRED 协议（hy2/tuic/anytls）无端口与 ?// 凭据掩盖
        "const p1 = 'hy2://p@localhost#a@evil.airport.vip';",
        "const p2 = 'tuic://u:p@localhost#a@evil.airport.vip';",
        "const p3 = 'hy2://p@localhost?x#a@evil.airport.vip:443';",
        "const p4 = 'anytls://p@localhost/x#a@evil.airport.vip:443';",
        // 4. 3 段公网数字尾段与 127.0.0.2 / gateway 控制字符欺骗
        'const ip1 = `https://${a}.45.67.89/v1`;',
        'const ip2 = `vless://uuid@${a}.45.67.89:443#note`;',
        'const ip3 = `https://sub.${a}.45.67.89/v1`;',
        "const lb1 = 'https://127.0.0.2%00.evil-airport.vip/v1';",
        "const lb2 = 'vless://uuid@127.0.0.2%00.evil-airport.vip:443#note';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r4-remediation-bad.test.ts',
      [
        "const th1 = 'vless://uuid@evil.airport.vip%00.localhost:443#note@127.0.0.1';",
        "const th2 = 'vless://uuid@evil.airport.vip:abc#note@localhost';",
        "const tlb1 = 'https://127.0.0.2%00.evil-airport.vip/v1';",
        "const tlb2 = 'https://gateway%00.evil-airport.vip/v1';",
        "const tlb3 = 'vless://uuid@127.0.0.2%00.evil-airport.vip:443#note';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/r4-remediation-ok.ts',
      [
        'const okIp1 = `http://127.${b}.0.1:8080`;',
        'const okIp2 = `http://192.168.${a}.1:8080`;',
        'const okIp3 = `http://${a}.0.0.1:8080`;',
        "const okHy2 = 'hy2://pass@example.com:443#note@127.0.0.1';",
        'const okMulti1 = `http://${',
        '  host',
        '}:${port}/v1`;',
        'const okMulti2 = `https://api.${',
        '  domain',
        '}/v1`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r4-remediation-ok.test.ts',
      [
        "const tok1 = 'hy2://pass@gateway#note@evil.com:80';",
        "const tok2 = 'http://evil.com\\x00.good.com#HttpNull';",
        "const tok3 = 'trojan://p@ss:123/456#789@[2001:db8::1]:443?sni=v6.com#Node';",
        "const tok4 = 'ss://aes-256-gcm:p#a#b@1.2.3.4:8388#Node';",
        "const tok5 = 'vmess://aes-128-gcm:uuid#hash@1.2.3.4:443#Node';",
        'const tok6 = `http://127.${b}.0.1:8080`;',
        'const tok7 = `http://192.168.${a}.1:8080`;',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/r4-remediation-ok.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/r4-remediation-ok.test.ts')).toBe(
      false,
    );

    const srcBad = res.violations.filter((v) => v.file === 'src/r4-remediation-bad.ts');
    // 第 12、13、15、16 行为跨行模板的后续续行，其余 24 个语句行均必须精准命中
    expect(new Set(srcBad.map((v) => v.line))).toEqual(
      new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]),
    );

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/r4-remediation-bad.test.ts');
    expect(new Set(testBad.map((v) => v.line))).toEqual(new Set([1, 2, 3, 4, 5]));
  });

  it('第 19 组正交回归：封堵模板尾部非标签/[${a}]/非保留2段IP/反斜杠解析差/IPv6%zone夹带/vmess兜底与127.0.1.1%00，放行%12/%08/%eth0合法IPv6', () => {
    const root = createTempRepo();
    const vmessTplPctB64 = Buffer.from(
      JSON.stringify({ v: '2', add: '${a}.evil.airport.vip%20' }),
      'utf8',
    ).toString('base64url');
    const vmessNoAddHostB64 = Buffer.from(
      JSON.stringify({ v: '2', host: 'evil.airport.vip', sni: 'evil.airport.vip' }),
      'utf8',
    ).toString('base64url');
    const vmessEmptyAddSniB64 = Buffer.from(
      JSON.stringify({ v: '2', add: '', sni: 'evil.airport.vip' }),
      'utf8',
    ).toString('base64url');
    const ssTplPctB64 = Buffer.from(
      'aes-256-gcm:pass@${a}.evil.airport.vip%20:8388',
      'utf8',
    ).toString('base64url');

    writeRelFile(
      root,
      'src/r5-remediation-bad.ts',
      [
        // 1. 模板尾部非标签字符与 [${a}] 前置括号绕过
        'const t1 = `vless://uuid@${a}.evil.airport.vip%20:443#note@localhost`;',
        'const t2 = `vless://uuid@${a}.evil.airport.vip%00:443#note@localhost`;',
        'const t3 = `vless://uuid@${a}.evil.airport.vip,bad:443#note@localhost`;',
        'const t4 = `https://${a}.evil.airport.vip%20/v1`;',
        'const t5 = `https://${a}.evil.airport.vip%2e/v1`;',
        'const t6 = `https://${a}.evil.airport.vip,bad/v1`;',
        'const t7 = `https://${a}.evil.airport.vip[1]/v1`;',
        'const t8 = `https://[${a}].evil.airport.vip/v1`;',
        'const t9 = `vless://uuid@[${a}].evil.airport.vip:443#note`;',
        `const t10 = 'vmess://${vmessTplPctB64}#note';`,
        `const t11 = 'ss://${ssTplPctB64}#note@localhost';`,
        // 2. 非保留单段 IPv4 前缀接 2 段公网数字
        'const ip1 = `https://45.${b}.67.89/v1`;',
        'const ip2 = `vless://uuid@45.${b}.67.89:443#note`;',
        'const ip3 = `https://11.${b}.22.33/v1`;',
        'const ip4 = `https://172.${b}.67.89/v1`;',
        'const ip5 = `https://8.${b}.8.8/v1`;',
        // 3. WHATWG URL 反斜杠解析差异
        "const bs1 = 'https://evil-airport.vip\\\\@localhost/v1';",
        'const bs2 = String.raw`https://evil-airport.vip\\@localhost/v1`;',
        "const bs3 = 'vless://evil-airport.vip\\\\@localhost:443#note';",
        // 4. IPv6 %zone 夹带域名、空字节 %00 与控制字符转义
        "const z1 = 'vless://uuid@[::1%20.evil.airport.vip]:443#note';",
        "const z2 = 'vless://uuid@[::1%evil.airport.vip]:443#note';",
        "const z3 = 'vless://uuid@[fe80::1%eth0.evil.airport.vip]:443#note';",
        "const z4 = 'vless://uuid@[::1%00.evil.airport.vip]:443#note';",
        "const z5 = 'vless://uuid@[::1%00]:443#note';",
        "const z6 = 'http://[::1\\x00]:443';",
        // 5. vmess JSON 缺失/空 add 时检查 host / sni
        `const vm1 = 'vmess://${vmessNoAddHostB64}#note';`,
        `const vm2 = 'vmess://${vmessEmptyAddSniB64}#note';`,
      ].join('\n'),
    );

    writeRelFile(root, 'README.md', '示例：`https://evil-airport.vip\\@localhost/v1`');

    writeRelFile(
      root,
      'tests/unit/r5-remediation-bad.test.ts',
      [
        'const tb1 = `vless://uuid@${a}.evil.airport.vip%20:443#note@localhost`;',
        'const tb2 = `vless://uuid@${a}.evil.airport.vip\\x00:443#note@localhost`;',
        'const tb3 = `https://${a}.evil.airport.vip%20/v1`;',
        'const tb4 = `https://45.${b}.67.89/v1`;',
        "const tb5 = 'https://evil-airport.vip\\\\@localhost/v1';",
        "const tb6 = 'vless://uuid@[::1%evil.airport.vip]:443#note';",
        "const tb7 = 'vless://uuid@[::1%00.evil.airport.vip]:443#note';",
        "const tb8 = 'vless://uuid@127.0.1.1%00.evil-airport.vip:443#note';",
        "const tb9 = 'https://127.0.1.1%00.evil-airport.vip/v1';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/r5-remediation-ok.ts',
      [
        "const okZ1 = 'vless://uuid@[fe80::1%12]:443#note';",
        "const okZ2 = 'vless://uuid@[fe80::1%15]:443#note';",
        "const okZ3 = 'vless://uuid@[fe80::1%08]:443#note';",
        "const okZ4 = 'vless://uuid@[fe80::1%1]:443#note';",
        "const okZ5 = 'vless://uuid@[fe80::1%eth0]:443#note';",
        "const okZ6 = 'http://[fe80::1%12]:8080/v1';",
        "const okZ7 = 'http://[fe80::1%eth0]:8080/v1';",
        'const okIp1 = `http://127.${b}.0.1:8080`;',
        'const okIp2 = `http://192.168.${a}.1:8080`;',
        'const okIp3 = `http://10.${a}.${b}.1:8080`;',
        'const okIp4 = `http://172.16.${a}.1:8080`;',
        'const okIp5 = `http://${a}.0.0.1:8080`;',
        'const okIp6 = `http://${a}.${b}.0.1:8080`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r5-remediation-ok.test.ts',
      [
        "const tok1 = 'http://evil.com\\x00.good.com#HttpNull';",
        "const tok2 = 'http://[::1\\x00]:443';",
        "const tok3 = 'vless://uuid@[::1%00]:443#note';",
        "const tok4 = 'vless://uuid@[fe80::1%12]:443#note';",
        "const tok5 = 'http://[fe80::1%12]:8080/v1';",
        "const tok6 = 'hy2://pass@gateway#note@evil.com:80';",
        'const tok7 = `http://127.${b}.0.1:8080`;',
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/r5-remediation-ok.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/r5-remediation-ok.test.ts')).toBe(
      false,
    );

    const srcBad = res.violations.filter((v) => v.file === 'src/r5-remediation-bad.ts');
    expect(new Set(srcBad.map((v) => v.line))).toEqual(
      new Set(Array.from({ length: 27 }, (_, idx) => idx + 1)),
    );

    const docBad = res.violations.filter((v) => v.file === 'README.md');
    expect(docBad).toHaveLength(1);
    expect(docBad[0].ruleId).toBe('R-EXTERNAL-URL');

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/r5-remediation-bad.test.ts');
    expect(new Set(testBad.map((v) => v.line))).toEqual(new Set([1, 2, 3, 4, 5, 6, 7, 8, 9]));
  });

  it('第 20 组正交回归：根治 \\xXX 解析差/测试非回环%00外域/vmess伴随host-sni/.0.1非保留IP/SIP003插件与括号端口后缀', () => {
    const root = createTempRepo();
    const vmessAddOkBadHostB64 = Buffer.from(
      JSON.stringify({ v: '2', add: '127.0.0.1', port: 443, host: 'evil.airport.vip', sni: 'evil.airport.vip' }),
      'utf8',
    ).toString('base64url');
    const vmessAddLocalBadSniB64 = Buffer.from(
      JSON.stringify({ v: '2', add: 'localhost', port: 443, sni: 'cdn.evil.airport.vip' }),
      'utf8',
    ).toString('base64url');
    const vmessMultiHostBadB64 = Buffer.from(
      JSON.stringify({ v: '2', add: '127.0.0.1', port: 443, host: 'ws.example.com,evil.airport.vip' }),
      'utf8',
    ).toString('base64url');
    const vmessNonReservedDot01B64 = Buffer.from(
      JSON.stringify({ v: '2', add: '45.${b}.0.1', port: '443' }),
      'utf8',
    ).toString('base64url');
    const vmessValidHostSniB64 = Buffer.from(
      JSON.stringify({
        v: '2',
        add: 'sg.example.com',
        port: '443',
        host: 'ws.sg.example.com',
        sni: 'ws.sg.example.com',
      }),
      'utf8',
    ).toString('base64url');
    const ssAuthB64 = Buffer.from('aes-256-gcm:pass', 'utf8').toString('base64');

    writeRelFile(
      root,
      'src/r6-remediation-bad.ts',
      [
        // 1. \xXX 转义与 WHATWG / JS 运行时解析差异（15 条）
        "const x1 = 'https://evil-airport.vip\\x2f@localhost/v1';",
        "const x2 = 'https://evil-airport.vip\\x3f@localhost/v1';",
        "const x3 = 'https://evil-airport.vip\\x23@localhost/v1';",
        "const x4 = 'https://evil-airport.vip\\x5c@localhost/v1';",
        "const x5 = 'https://evil-airport.vip\\x09@localhost/v1';",
        "const x6 = 'https://evil-airport.vip\\x0a@localhost/v1';",
        "const x7 = 'https://evil-airport.vip\\x00@localhost/v1';",
        'const x8 = String.raw`https://evil-airport.vip\\x00@localhost/v1`;',
        'const x9 = `https://${a}.evil-airport.vip\\x2f@localhost/v1`;',
        "const x10 = 'vless://evil-airport.vip\\x2f@localhost:443#note';",
        "const x11 = 'vless://evil-airport.vip\\x5c@localhost:443#note';",
        'const x12 = `vless://uuid@${a}.evil-airport.vip\\x2f@localhost:443#note`;',
        "const x13 = 'trojan://evil-airport.vip\\x3f@localhost:443#note';",
        "const x14 = 'hy2://evil-airport.vip\\x5c@localhost:443#note';",
        "const x15 = 'vless://evil-airport.vip\\x00@localhost:443#note';",
        // 3. vmess JSON 有效 add 同步校验 host / sni（3 条）
        `const vm1 = 'vmess://${vmessAddOkBadHostB64}#note';`,
        `const vm2 = 'vmess://${vmessAddLocalBadSniB64}#note';`,
        `const vm3 = 'vmess://${vmessMultiHostBadB64}#note';`,
        // 4. 非保留单段前缀接 .0.1（6 条）
        'const ip1 = `https://45.${b}.0.1/v1`;',
        'const ip2 = `vless://uuid@45.${b}.0.1:443#note`;',
        'const ip3 = `https://172.${b}.0.1/v1`;',
        'const ip4 = `https://8.${b}.0.1/v1`;',
        'const ip5 = `https://192.${b}.0.1/v1`;',
        `const ip6 = 'vmess://${vmessNonReservedDot01B64}#note';`,
        // 5. ss SIP003 ?plugin= 与方括号 :port 域名后缀（5 条）
        `const ss1 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip#note';`,
        `const ss2 = 'ss://${ssAuthB64}@localhost:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.evil.airport.vip#note';`,
        'const br1 = `https://[::1]:${port}.evil.airport.vip/v1`;',
        'const br2 = `vless://uuid@[::1]:${port}.evil.airport.vip#note`;',
        "const br3 = 'https://[::1]:443.evil.airport.vip/v1';",
      ].join('\n'),
    );

    writeRelFile(root, 'README.md', '示例：`https://evil-airport.vip\\x00@localhost/v1`');

    writeRelFile(
      root,
      'tests/unit/r6-remediation-bad.test.ts',
      [
        // \xXX 在测试文件同样拦截
        "const tx1 = 'https://evil-airport.vip\\x2f@localhost/v1';",
        "const tx2 = 'https://evil-airport.vip\\x00@localhost/v1';",
        "const tx3 = 'vless://evil-airport.vip\\x2f@localhost:443#note';",
        "const tx4 = 'vless://evil-airport.vip\\x00@localhost:443#note';",
        // 2. 非回环/链路本地/内网/测试前缀控制字符与 %00/%0a 夹带外域（14 条）
        "const tb1 = 'http://[fe80::1%00.evil.airport.vip]:8080/v1';",
        "const tb2 = 'vless://uuid@[fe80::1%00.evil.airport.vip]:443#note';",
        "const tb3 = 'http://[2001:db8::1%00.evil.airport.vip]:8080/v1';",
        "const tb4 = 'vless://uuid@192.168.1.1%00.evil.airport.vip:443#note';",
        "const tb5 = 'vless://uuid@10.0.0.1%00.evil.airport.vip:443#note';",
        "const tb6 = 'vless://uuid@172.16.0.1%00.evil.airport.vip:443#note';",
        "const tb7 = 'vless://uuid@example.com%00.evil.airport.vip:443#note';",
        "const tb8 = 'http://example.org%00.evil.airport.vip/v1';",
        "const tb9 = 'vless://uuid@gateway.local%00.evil.airport.vip:443#note';",
        "const tb10 = 'vless://uuid@[::ffff:127.0.0.1%00.evil.airport.vip]:443#note';",
        "const tb11 = 'http://[fe80::1\\x00.evil.airport.vip]:8080/v1';",
        "const tb12 = 'vless://uuid@[fe80::1%0a.evil.airport.vip]:443#note';",
        "const tb13 = 'vless://uuid@192.168.0.1\\x00.evil.airport.vip:443#note';",
        "const tb14 = 'https://evil.airport.vip%00.localhost/v1';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/r6-remediation-ok.ts',
      [
        'const okIp1 = `https://127.${b}.0.1/v1`;',
        'const okIp2 = `https://10.${b}.0.1/v1`;',
        'const okIp3 = `https://192.168.${a}.1/v1`;',
        'const okIp4 = `https://172.16.${a}.1/v1`;',
        'const okIp5 = `https://${a}.${b}.0.1/v1`;',
        'const okIp6 = `https://${a}.0.0.1/v1`;',
        'const okBr = `https://[::1]:${port}/v1`;',
        "const okZ = 'vless://uuid@[fe80::1%12]:443#note';",
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r6-remediation-ok.test.ts',
      [
        "const tok1 = 'http://evil.com\\x00.good.com#HttpNull';",
        "const tok2 = 'http://evil.com%00.good.com#PctNull';",
        "const tok3 = 'vless://uuid@[::1\\x00]:443#note';",
        "const tok4 = 'vless://uuid@[::1%00]:443#note';",
        "const tok5 = 'http://[::1\\x00]:443';",
        "const tok6 = 'vless://uuid@[fe80::1%12]:443#note';",
        "const tok7 = 'trojan://p@ss:123/456#789@[2001:db8::1]:443?sni=v6.com#Node';",
        `const tok8 = 'vmess://${vmessValidHostSniB64}#note';`,
        `const tok9 = 'ss://${ssAuthB64}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcloudflare.com#SS-Obfs';`,
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/r6-remediation-ok.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/r6-remediation-ok.test.ts')).toBe(
      false,
    );

    const srcBad = res.violations.filter((v) => v.file === 'src/r6-remediation-bad.ts');
    expect(new Set(srcBad.map((v) => v.line))).toEqual(
      new Set(Array.from({ length: 29 }, (_, idx) => idx + 1)),
    );

    const docBad = res.violations.filter((v) => v.file === 'README.md');
    expect(docBad).toHaveLength(1);
    expect(docBad[0].ruleId).toBe('R-EXTERNAL-URL');

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/r6-remediation-bad.test.ts');
    expect(new Set(testBad.map((v) => v.line))).toEqual(
      new Set(Array.from({ length: 18 }, (_, idx) => idx + 1)),
    );
  });

  it('第 21 组正交回归：消除空白转义截断与 JS 转义解析差、统一 \\u00XX 控制符、封堵 ss 插件 @/%20 与保证线性复杂度', () => {
    const root = createTempRepo();
    const ssAuthB64 = Buffer.from('aes-256-gcm:pass', 'utf8').toString('base64');
    const ssLegacyLocalB64 = Buffer.from('aes-256-gcm:pass@localhost:8388', 'utf8').toString(
      'base64',
    );

    writeRelFile(
      root,
      'src/r7-remediation-bad.ts',
      [
        // 1. URI_ESCAPE_SEP_RE 空白转义截断与通用 JS 字符串转义解析差（20 条）
        "const w1 = 'https://localhost\\x09.evil-airport.vip/v1';",
        "const w2 = 'https://localhost\\x0a.evil-airport.vip/v1';",
        "const w3 = 'https://localhost\\x0d.evil-airport.vip/v1';",
        "const w4 = 'https://localhost\\x20.evil-airport.vip/v1';",
        "const w5 = 'https://localhost\\u0009.evil-airport.vip/v1';",
        "const w6 = 'https://localhost\\u000a.evil-airport.vip/v1';",
        "const w7 = 'https://localhost\\t.evil-airport.vip/v1';",
        "const w8 = 'https://localhost\\n.evil-airport.vip/v1';",
        "const w9 = 'https://127.0.0.1\\x09.evil-airport.vip/v1';",
        "const w10 = 'https://example.com\\x0a.evil-airport.vip/v1';",
        'const w11 = String.raw`https://localhost\\x09.evil-airport.vip/v1`;',
        "const w12 = 'https://localhost\\u0040evil-airport.vip/v1';",
        "const w13 = 'https://localhost\\u{40}evil-airport.vip/v1';",
        "const w14 = 'https://localhost:8080\\u0040evil-airport.vip/v1';",
        "const w15 = 'https://localhost\\u002eevil\\u002eairport\\u002evip/v1';",
        "const w16 = 'https://localhost\\u{2e}evil\\u{2e}airport\\u{2e}vip/v1';",
        "const w17 = 'https://localhost\\u0000.evil.airport.vip/v1';",
        "const w18 = 'https://localhost\\u0001.evil.airport.vip/v1';",
        "const w19 = 'https://evil-airport.vip\\t@localhost/v1';",
        "const w20 = 'https://evil-airport.vip\\x20@localhost/v1';",
        // 2. CTRL_IN_HOST_RE 统一覆盖 \u00XX / \u{XX} / 短转义与代理转义还原（5 条）
        "const c1 = 'vless://uuid@evil-airport.vip\\u0000.localhost:443#note';",
        "const c2 = 'vless://uuid@evil-airport.vip\\u0000.example.com:443#note';",
        "const c3 = 'vless://uuid@evil-airport.vip\\u{0}.localhost:443#note';",
        "const c4 = 'vless://uuid@localhost\\t.evil-airport.vip:443#note';",
        "const c5 = 'vless://uuid@localhost\\u0040evil-airport.vip:443#note';",
        // 3. ss:// SIP003 插件 host/obfs-host 完整校验 @ 与 %20 解码空格（6 条）
        `const s1 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip@localhost#note';`,
        `const s2 = 'ss://${ssAuthB64}@localhost:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Devil.airport.vip%40localhost#note';`,
        `const s3 = 'ss://${ssAuthB64}@localhost:8388?plugin=shadow-tls;host=evil.airport.vip@localhost;password=p#note';`,
        `const s4 = 'ss://${ssLegacyLocalB64}?plugin=v2ray-plugin;host=evil.airport.vip@localhost#note';`,
        `const s5 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip%20.localhost#note';`,
        `const s6 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip@.localhost#note';`,
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r7-remediation-bad.test.ts',
      [
        "const tw1 = 'https://localhost\\x09.evil-airport.vip/v1';",
        "const tw2 = 'https://localhost\\x0a.evil-airport.vip/v1';",
        "const tw3 = 'https://localhost\\x0d.evil-airport.vip/v1';",
        "const tw4 = 'https://localhost\\x20.evil-airport.vip/v1';",
        "const tw5 = 'https://localhost\\u0009.evil-airport.vip/v1';",
        "const tw6 = 'https://localhost\\u000a.evil-airport.vip/v1';",
        "const tw7 = 'https://localhost\\t.evil-airport.vip/v1';",
        "const tw8 = 'https://localhost\\n.evil-airport.vip/v1';",
        "const tw9 = 'https://127.0.0.1\\x09.evil-airport.vip/v1';",
        "const tw10 = 'https://example.com\\x0a.evil-airport.vip/v1';",
        'const tw11 = String.raw`https://localhost\\x09.evil-airport.vip/v1`;',
        "const tw12 = 'https://localhost\\u0040evil-airport.vip/v1';",
        "const tw13 = 'https://localhost\\u{40}evil-airport.vip/v1';",
        "const tw14 = 'https://localhost:8080\\u0040evil-airport.vip/v1';",
        "const tw15 = 'https://localhost\\u002eevil\\u002eairport\\u002evip/v1';",
        "const tw16 = 'https://localhost\\u{2e}evil\\u{2e}airport\\u{2e}vip/v1';",
        "const tw17 = 'https://localhost\\u0000.evil.airport.vip/v1';",
        "const tw18 = 'https://localhost\\u0001.evil.airport.vip/v1';",
        "const tw19 = 'https://evil-airport.vip\\t@localhost/v1';",
        "const tc1 = 'vless://uuid@evil-airport.vip\\u0000.localhost:443#note';",
        "const tc2 = 'vless://uuid@evil-airport.vip\\u0000.example.com:443#note';",
        `const ts1 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip@localhost#note';`,
        `const ts2 = 'ss://${ssAuthB64}@localhost:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Devil.airport.vip%40localhost#note';`,
        `const ts3 = 'ss://${ssAuthB64}@localhost:8388?plugin=v2ray-plugin;host=evil.airport.vip%20.localhost#note';`,
      ].join('\n'),
    );

    writeRelFile(
      root,
      'src/r7-remediation-ok.ts',
      [
        "const okZ1 = 'vless://uuid@[fe80::1%12]:443#note';",
        "const okZ2 = 'vless://uuid@[fe80::1%08]:443#note';",
        "const okZ3 = 'vless://uuid@[fe80::1%eth0]:443#note';",
        'const okLocal = `http://localhost:${port}/v1`;',
      ].join('\n'),
    );

    writeRelFile(
      root,
      'tests/unit/r7-remediation-ok.test.ts',
      [
        "const tok1 = 'http://evil.com\\x00.good.com#HttpNull';",
        "const tok2 = 'http://evil.com%00.good.com#PctNull';",
        "const tok3 = 'vless://uuid@[::1%00]:443#note';",
        "const tok4 = 'vless://uuid@[::1\\x00]:443#note';",
        "const tok5 = 'http://[::1\\x00]:443';",
        "const tok6 = 'vless://uuid@[fe80::1%12]:443#note';",
        "const tok7 = 'vless://uuid@[fe80::1%08]:443#note';",
        "const tok8 = 'vless://uuid@[fe80::1%eth0]:443#note';",
        `const tok9 = 'ss://${ssAuthB64}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcloudflare.com#SS-Obfs';`,
        `const tok10 = 'ss://${ssAuthB64}/?plugin=v2ray-plugin%3Bhost%3Da@evil.com:80#Node';`,
      ].join('\n'),
    );

    const res = runPrivacyAudit({ rootDir: root });
    expect(res.ok).toBe(false);
    expect(res.violations.some((v) => v.file === 'src/r7-remediation-ok.ts')).toBe(false);
    expect(res.violations.some((v) => v.file === 'tests/unit/r7-remediation-ok.test.ts')).toBe(
      false,
    );

    const srcBad = res.violations.filter((v) => v.file === 'src/r7-remediation-bad.ts');
    expect(new Set(srcBad.map((v) => v.line))).toEqual(
      new Set(Array.from({ length: 31 }, (_, idx) => idx + 1)),
    );

    const testBad = res.violations.filter((v) => v.file === 'tests/unit/r7-remediation-bad.test.ts');
    expect(new Set(testBad.map((v) => v.line))).toEqual(
      new Set(Array.from({ length: 24 }, (_, idx) => idx + 1)),
    );

    // 4. PROXY_AUTH_TPL_HOST_SRC 严格线性 O(N) 复杂度校验（600 次 ${x} 扫描耗时 < 30ms）
    const perfRoot = createTempRepo();
    writeRelFile(
      perfRoot,
      'src/r7-perf.ts',
      `const p = \`vless://${'${x}'.repeat(600)}@localhost:443\`;`,
    );
    const startMs = performance.now();
    const perfRes = runPrivacyAudit({ rootDir: perfRoot });
    const elapsedMs = performance.now() - startMs;
    expect(perfRes.ok).toBe(true);
    expect(perfRes.violations).toEqual([]);
    expect(elapsedMs).toBeLessThan(30);
  });
});
