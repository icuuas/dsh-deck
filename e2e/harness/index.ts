/**
 * DSH Deck E2E 不透明盒测试夹具统一出口
 */
import http from 'node:http';
import { delayMs } from './sandbox';

export * from './sandbox';
export * from './electron-driver';
export * from './mock-servers';
export * from './fake-binaries';

export interface WaitForConditionOptions {
  timeoutMs?: number;
  intervalMs?: number;
  message?: string;
}

/**
 * 轮询等待指定条件函数返回真值或非空结果
 */
export async function waitForCondition<T>(
  predicate: () => T | Promise<T>,
  opts?: WaitForConditionOptions,
): Promise<Exclude<T, null | undefined | false | 0 | ''>> {
  const timeoutMs = opts?.timeoutMs ?? 10000;
  const intervalMs = opts?.intervalMs ?? 50;
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;

  while (Date.now() < deadline) {
    try {
      const value = await predicate();
      if (value) {
        return value as Exclude<T, null | undefined | false | 0 | ''>;
      }
    } catch (err) {
      lastError = err;
    }
    await delayMs(intervalMs);
  }

  const extra = lastError instanceof Error ? `: ${lastError.message}` : '';
  throw new Error(`${opts?.message ?? '等待条件成立超时'} (${timeoutMs}ms)${extra}`);
}

export interface ProxyHttpRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
}

export interface ProxyHttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/**
 * 通过指定 HTTP 代理（如 FakeMihomo listener 或 MockHttpProxy）向目标 HTTP URL 发起请求
 */
export async function httpRequestViaProxy(
  proxyUrl: string,
  targetUrl: string,
  opts?: ProxyHttpRequestOptions,
): Promise<ProxyHttpResponse> {
  const parsedProxy = new URL(proxyUrl);
  const parsedTarget = new URL(targetUrl);
  const timeoutMs = opts?.timeoutMs ?? 8000;

  return new Promise<ProxyHttpResponse>((resolve, reject) => {
    const headers: Record<string, string> = {
      host: parsedTarget.host,
      connection: 'close',
      ...(opts?.headers ?? {}),
    };

    if (parsedProxy.username || parsedProxy.password) {
      const cred = `${decodeURIComponent(parsedProxy.username)}:${decodeURIComponent(parsedProxy.password)}`;
      headers['proxy-authorization'] = `Basic ${Buffer.from(cred, 'utf8').toString('base64')}`;
    }

    const req = http.request(
      {
        hostname: parsedProxy.hostname,
        port: Number(parsedProxy.port || 80),
        method: opts?.method ?? 'GET',
        path: targetUrl,
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`通过代理请求超时 (${timeoutMs}ms): ${targetUrl}`));
    });
    req.on('error', reject);

    if (opts?.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}
