// /api/inquiry — Acumen Finance mandate form handler (Vercel serverless function)
// Verifies the Cloudflare Turnstile token server-side, applies spam checks,
// then forwards the submission to Formspree. The Turnstile SECRET key is read
// from the TURNSTILE_SECRET_KEY environment variable (set in Vercel) — never
// hard-coded here. Written in CommonJS for zero-config Vercel compatibility.

const FORMSPREE_ENDPOINT = 'https://formspree.io/f/xzdqnbzl';

const FREE_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'hotmail.com',
  'outlook.com', 'live.com', 'aol.com', 'icloud.com', 'me.com', 'mail.com',
  'gmx.com', 'gmx.net', 'protonmail.com', 'proton.me', 'zoho.com',
  'yandex.com', 'yandex.ru', 'msn.com'
]);

const SITE = 'https://acumen-finance.com';

function page(title, heading, body) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<title>' + title + '</title></head>'
    + '<body style="font-family:Montserrat,Helvetica,Arial,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1.5rem;color:#16202E;line-height:1.7">'
    + '<h1 style="font-family:\'Playfair Display\',Georgia,serif;color:#0A192F;font-weight:500">' + heading + '</h1>'
    + '<p>' + body + '</p>'
    + '<p><a href="' + SITE + '" style="color:#B8A47E;text-decoration:none">Return to Acumen Finance</a></p>'
    + '</body></html>';
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, error: 'Method not allowed.' });
  }

  const wantsJSON = (req.headers['accept'] || '').includes('application/json');

  // Body may arrive parsed (object) or as a raw string depending on runtime
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }
  if (!body || typeof body !== 'object') body = {};

  const token = body['cf-turnstile-response'];
  const honeypot = body['_gotcha'];
  const email = String(body['email'] || '').trim().toLowerCase();
  const domain = email.split('@')[1] || '';

  const fail = function (code, msg) {
    if (wantsJSON) return res.status(code).json({ ok: false, error: msg });
    return res.status(code).send(page('Submission error', "We couldn't process your inquiry",
      msg + ' Please return to the site and try again.'));
  };

  // 1. Honeypot — real users never fill this hidden field
  if (honeypot) return fail(400, 'Submission rejected.');

  // 2. Turnstile token must be present
  if (!token) return fail(400, 'Security verification is missing.');

  // 3. Verify the Turnstile token with Cloudflare
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret) return fail(500, 'The form is not fully configured yet.');

  const remoteip = String(
    req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || ''
  ).split(',')[0].trim();

  try {
    const verifyRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: secret, response: token, remoteip: remoteip || undefined })
    });
    const verify = await verifyRes.json();
    if (!verify.success) return fail(400, 'Security verification failed. Please try again.');
  } catch (e) {
    return fail(502, 'Could not reach the verification service.');
  }

  // 4. Server-side free-domain block (defence in depth; client blocks too)
  if (domain && FREE_DOMAINS.has(domain)) {
    return fail(422, 'Please use a professional email address.');
  }

  // 5. Minimal required-field check
  if (!email || !String(body['full_name'] || '').trim()) {
    return fail(422, 'Please complete all required fields.');
  }

  // 6. Forward to Formspree (without the Turnstile token)
  const payload = Object.assign({}, body);
  delete payload['cf-turnstile-response'];

  try {
    const fs = await fetch(FORMSPREE_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!fs.ok) {
      let detail = 'The inquiry service rejected the submission.';
      try { const d = await fs.json(); if (d && typeof d.error === 'string') detail = d.error; } catch (e) {}
      return fail(502, detail);
    }
  } catch (e) {
    return fail(502, 'Could not deliver your inquiry. Please try again shortly.');
  }

  // 7. Success
  if (wantsJSON) return res.status(200).json({ ok: true });
  return res.status(200).send(page('Inquiry received', 'Inquiry received',
    'Thank you. Your submission will be reviewed by a principal and handled with absolute confidentiality.'));
};
