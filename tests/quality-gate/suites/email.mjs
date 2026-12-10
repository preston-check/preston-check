/**
 * E-mail delivery via SES.
 *
 * Previously unreachable: with no credentials set the Worker always fell
 * through to the "manual log" branch, so the hand-rolled SigV4 signer — the
 * riskiest code in the auth Worker — was never executed by any test.
 *
 * The auth Worker for this suite is booted with SES credentials and
 * SES_API_BASE pointing at the mock. The request is still signed for the real
 * SES host, so the signature asserted here is the one production would send.
 */

import { req, json } from '../lib/harness.mjs';

const jsonPost = (body) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

export async function run(r, worker, ses) {
  r.suite('E-mail delivery (auth → SES SigV4)');

  const email = 'ses-gate@preston-check.com';
  const resp = await req(worker.base, '/request-code', jsonPost({ email }));
  r.status('auth.email.ses', 'request-code succeeds with SES configured', resp, 200);

  const body = await json(resp);
  r.equal('auth.email.ses', 'delivery reported as sent', body && body.sent, true);
  r.equal('auth.email.ses', 'delivery channel reported as ses', body && body.via, 'ses');

  const call = ses.received[ses.received.length - 1];
  if (!call) {
    r.record('auth.email.ses', 'SES received a send request', false,
      'no request reached the SES mock');
    return;
  }

  r.equal('auth.email.ses', 'posts to the SES v2 outbound-emails path',
    call.path, '/v2/email/outbound-emails');
  r.contains('auth.email.ses', 'authorization uses AWS4-HMAC-SHA256',
    call.authorization, 'AWS4-HMAC-SHA256');
  r.contains('auth.email.ses', 'credential scope names the ses service',
    call.authorization, `/ses/aws4_request`);
  r.contains('auth.email.ses', 'signs the real SES host, not the mock',
    call.expected || '', 'Signature=');

  // The assertion that matters: an independently derived signature agrees.
  r.truthy('auth.email.ses', 'SigV4 signature is correct',
    call.signatureValid,
    `worker sent:\n  ${call.authorization}\nindependently derived:\n  ${call.expected}`);

  // The payload hash is part of the canonical request, so a wrong one would
  // already have failed the signature check above; assert only that the header
  // is present and well formed, which is what SES itself requires.
  r.truthy('auth.email.ses', 'x-amz-content-sha256 is a sha256 digest',
    /^[a-f0-9]{64}$/.test(call.contentSha), `got ${JSON.stringify(call.contentSha)}`);

  // And the message must actually carry the code the user needs.
  const code = worker.kvGet('CODES', `code:${email}`);
  r.truthy('auth.email.ses', 'the issued code is present in the e-mail body',
    code && call.body.includes(code),
    `code ${code} not found in SES payload`);
  r.contains('auth.email.ses', 'e-mail is addressed to the requester', call.body, email);
}

/**
 * Resend as primary, and the fallback order.
 *
 * In December 2026 the AWS account behind SES went inactive while its credentials
 * were still configured. The Worker used "SES if set, else Resend", so a dead SES
 * blocked a working Resend and every sign-in code failed. Each configured provider
 * is now tried in order until one delivers. Three Workers, three outcomes:
 * Resend delivers even with a dead SES configured beside it (production's state); Resend down falls through to SES; everything down is
 * reported as not sent (so the page can say so) and never as success.
 */
export async function runResend(r, ok, okMock, sesDead, fallback, fallbackResend, fallbackSes, allDown) {
  r.suite('E-mail delivery (auth → Resend, with SES fallback)');
  const email = 'resend-gate@preston-check.com';

  // --- Resend delivers, with a dead SES configured beside it ---
  const resp = await req(ok.base, '/request-code', jsonPost({ email }));
  r.status('auth.email.resend', 'request-code succeeds with Resend configured', resp, 200);
  const body = await json(resp);
  r.equal('auth.email.resend', 'delivery reported as sent', body && body.sent, true);
  r.equal('auth.email.resend', 'delivery channel reported as resend', body && body.via, 'resend');
  r.equal('auth.email.resend', 'a configured-but-dead SES does not block a working Resend',
    sesDead.received.length, 0);

  const call = okMock.received[okMock.received.length - 1];
  if (!call) {
    r.record('auth.email.resend', 'Resend received a send request', false, 'no request reached the Resend mock');
  } else {
    r.equal('auth.email.resend', 'posts to /emails', call.path, '/emails');
    r.equal('auth.email.resend', 'uses POST', call.method, 'POST');
    r.equal('auth.email.resend', 'authenticates with the configured bearer key',
      call.authorization, 'Bearer re_quality_gate_test_key');
    r.truthy('auth.email.resend', 'sends a User-Agent (Resend rejects requests without one)',
      call.userAgent.length > 0, `got ${JSON.stringify(call.userAgent)}`);
    r.contains('auth.email.resend', 'body is JSON', call.contentType, 'application/json');
    r.truthy('auth.email.resend', 'body parses as JSON', call.parsed !== null, call.body.slice(0, 120));
    const to = call.parsed && call.parsed.to;
    r.truthy('auth.email.resend', 'is addressed to the requester',
      Array.isArray(to) && to.includes(email), `to was ${JSON.stringify(to)}`);
    r.contains('auth.email.resend', 'is sent from the verified sender',
      (call.parsed && call.parsed.from) || '', 'preston@preston-check.com');
    const code = ok.kvGet('CODES', `code:${email}`);
    r.truthy('auth.email.resend', 'the issued code is in the text and html bodies',
      code && call.parsed && call.parsed.text.includes(code) && call.parsed.html.includes(code),
      `code ${code} not found in the Resend payload`);
  }

  // --- Resend down, SES up: falls through ---
  const fbEmail = 'fallback-gate@preston-check.com';
  const fb = await json(await req(fallback.base, '/request-code', jsonPost({ email: fbEmail })));
  r.equal('auth.email.fallback', 'a failing Resend falls through and still delivers', fb && fb.sent, true);
  r.equal('auth.email.fallback', 'delivery channel reported as ses', fb && fb.via, 'ses');
  r.truthy('auth.email.fallback', 'Resend was tried first',
    fallbackResend.received.length >= 1, 'the Resend mock saw no request');
  const sesCall = fallbackSes.received[fallbackSes.received.length - 1];
  r.truthy('auth.email.fallback', 'SES then delivered with a valid signature',
    sesCall && sesCall.signatureValid, 'the SES mock saw no validly signed request');

  // --- Everything down: never reported as sent ---
  const adEmail = 'all-down-gate@preston-check.com';
  const ad = await json(await req(allDown.base, '/request-code', jsonPost({ email: adEmail })));
  r.equal('auth.email.all-down', 'when every provider fails, the send is reported as not sent',
    ad && ad.sent, false);
  r.truthy('auth.email.all-down', 'the failure names a provider so it is diagnosable',
    ad && /-error$/.test(String(ad.via)), `via was ${JSON.stringify(ad && ad.via)}`);
}
