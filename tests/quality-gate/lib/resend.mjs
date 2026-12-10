/**
 * Resend test double.
 *
 * Records what the auth Worker sends (path, bearer token, User-Agent, JSON body)
 * so the suite can assert the real request shape, and can be told to fail with
 * the same JSON error body Resend returns, which is how a revoked or wrong key
 * and an unverified sender domain actually present.
 */

import { createServer } from 'node:http';

export const RESEND_KEY = 're_quality_gate_test_key';

/** `opts.status` makes every send fail with that HTTP status and a Resend-shaped error. */
export function startResendMock(port, opts = {}) {
  const status = opts.status || 200;
  const received = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      let parsed = null;
      try { parsed = JSON.parse(body); } catch { /* recorded as null; asserted on */ }
      received.push({
        method: req.method,
        path: req.url,
        authorization: req.headers['authorization'] || '',
        userAgent: req.headers['user-agent'] || '',
        contentType: req.headers['content-type'] || '',
        body,
        parsed,
      });
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(status === 200
        ? { id: 'qg-resend-0001' }
        : { statusCode: status, name: 'invalid_api_key', message: 'API key is invalid' }));
    });
  });

  return new Promise(resolve => server.listen(port, '127.0.0.1', () => resolve({
    base: `http://127.0.0.1:${port}`,
    received,
    close: () => new Promise(r => server.close(r)),
  })));
}
