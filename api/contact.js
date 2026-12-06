// Kontaktformular F-Tax: nimmt die Anfrage entgegen, prüft sie und schickt sie per Resend an office@f-tax.at.
// Umgebungsvariablen: RESEND_API_KEY (Pflicht), MAIL_TO (Standard office@f-tax.at), MAIL_FROM (Standard Website F-Tax <website@f-tax.at>)

const LIMITS = { name: [2, 100], email: 254, phone: 40, message: [10, 2000], body: 16384, minFillMs: 3000, maxFillMs: 86400000 };
const TOPICS = { steuerberatung: 'Steuerberatung', prozessoptimierung: 'Prozessoptimierung', beides: 'Beides' };
const AUDIENCES = { unternehmen: 'Unternehmen', selbststaendig: 'Selbstständig', privat: 'Privatperson' };
const MODES = { persoenlich: 'Persönlich', video: 'Video', telefon: 'Telefon' };
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]{2,}$/;
const PHONE_RE = /^[0-9+()\/\-\s]{5,}$/;
const CTRL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F​-‏‪-‮⁦-⁩]/g;

// Einfache Begrenzung pro Instanz: max. 5 Anfragen je IP in 10 Minuten (IP nur im Arbeitsspeicher)
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter((t) => now - t < 600000);
  list.push(now);
  hits.set(ip, list);
  if (hits.size > 5000) hits.clear();
  return list.length > 5;
}

function clean(v, multiline = false) {
  if (typeof v !== 'string') return '';
  let s = v.normalize('NFC').replace(CTRL_RE, '');
  s = multiline ? s.replace(/\r\n?/g, '\n') : s.replace(/[\r\n\t]+/g, ' ');
  return s.trim();
}

function esc(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function validate(b) {
  const errors = {};
  const name = clean(b.name);
  const email = clean(b.email).toLowerCase();
  const phone = clean(b.phone);
  const topic = clean(b.topic);
  const audience = clean(b.audience);
  const mode = clean(b.mode);
  const message = clean(b.message, true);
  if (!name) errors.name = 'Bitte gib deinen Namen ein.';
  else if (name.length < LIMITS.name[0] || name.length > LIMITS.name[1]) errors.name = 'Bitte gib einen Namen mit 2 bis 100 Zeichen ein.';
  if (!email) errors.email = 'Bitte gib deine E-Mail-Adresse ein.';
  else if (email.length > LIMITS.email || !EMAIL_RE.test(email)) errors.email = 'Bitte gib eine vollständige E-Mail-Adresse ein, z. B. name@firma.at.';
  if (phone && (phone.length > LIMITS.phone || !PHONE_RE.test(phone))) errors.phone = 'Bitte gib nur Ziffern, Leerzeichen und + ( ) / - ein, z. B. +43 732 123456.';
  if (!TOPICS[topic]) errors.topic = 'Bitte wähle aus, ob es um Steuerberatung, Prozessoptimierung oder beides geht.';
  if (!AUDIENCES[audience]) errors.audience = 'Bitte wähle aus, ob du Unternehmen, selbstständig oder Privatperson bist.';
  if (!message) errors.message = 'Bitte beschreib kurz, worum es geht.';
  else if (message.length < LIMITS.message[0] || message.length > LIMITS.message[1]) errors.message = 'Bitte schreib zwischen 10 und 2000 Zeichen.';
  if (!(b.privacy === 'yes' || b.privacy === true)) errors.privacy = 'Bitte bestätige, dass du die Datenschutzerklärung gelesen hast.';
  return Object.keys(errors).length ? { ok: false, errors } : { ok: true, data: { name, email, phone, topic, audience, mode: MODES[mode] ? mode : '', message } };
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  let raw = typeof req.body === 'string' ? req.body : '';
  if (!raw) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > LIMITS.body) throw new Error('too_large');
      chunks.push(c);
    }
    raw = Buffer.concat(chunks).toString('utf8');
  }
  if (raw.length > LIMITS.body) throw new Error('too_large');
  return Object.fromEntries(new URLSearchParams(raw));
}

export default async function handler(req, res) {
  const wantsJson = (req.headers.accept || '').includes('application/json');
  const reply = (status, payload, redirect) => {
    if (wantsJson) return res.status(status).json(payload);
    res.setHeader('Location', redirect);
    return res.status(303).end();
  };
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, message: 'Nur POST erlaubt.' });
  }

  // Herkunft prüfen (nur Anfragen von der eigenen Website)
  const origin = req.headers.origin;
  if (origin && req.headers.host && new URL(origin).host !== req.headers.host) {
    return reply(403, { ok: false, message: 'Anfrage abgelehnt.' }, '/kontakt/fehler/');
  }

  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unbekannt';
  if (rateLimited(ip)) {
    return reply(429, { ok: false, message: 'Zu viele Anfragen. Bitte versuch es in ein paar Minuten noch einmal.' }, '/kontakt/fehler/');
  }

  let body;
  try {
    body = await readBody(req);
  } catch {
    return reply(413, { ok: false, message: 'Die Anfrage ist zu lang.' }, '/kontakt/fehler/');
  }

  // Spamschutz: verstecktes Feld und Ausfüllzeit. Bots bekommen eine scheinbare Erfolgsmeldung.
  const started = Number(body.started);
  const elapsed = Date.now() - started;
  if (clean(body.website) || (started && (elapsed < LIMITS.minFillMs || elapsed > LIMITS.maxFillMs))) {
    return reply(200, { ok: true }, '/kontakt/danke/');
  }

  const result = validate(body);
  if (!result.ok) return reply(422, { ok: false, errors: result.errors }, '/kontakt/fehler/');
  const d = result.data;

  const key = process.env.RESEND_API_KEY;
  if (!key) {
    console.error('RESEND_API_KEY fehlt');
    return reply(500, { ok: false, message: 'Die Nachricht konnte gerade nicht gesendet werden. Bitte schreib uns an office@f-tax.at.' }, '/kontakt/fehler/');
  }

  const rows = [
    ['Name', d.name],
    ['E-Mail', d.email],
    ['Telefon', d.phone || '–'],
    ['Thema', TOPICS[d.topic]],
    ['Anfrage als', AUDIENCES[d.audience]],
    ['Gesprächsform', d.mode ? MODES[d.mode] : '–'],
  ];
  const text = rows.map(([k, v]) => `${k}: ${v}`).join('\n') + `\n\nNachricht:\n${d.message}\n`;
  const html =
    '<table style="font-family:Arial,sans-serif;font-size:14px;border-collapse:collapse">' +
    rows.map(([k, v]) => `<tr><td style="padding:4px 12px 4px 0;color:#555">${esc(k)}</td><td style="padding:4px 0"><strong>${esc(v)}</strong></td></tr>`).join('') +
    `</table><p style="font-family:Arial,sans-serif;font-size:14px;white-space:pre-wrap;margin-top:16px">${esc(d.message)}</p>` +
    '<p style="font-family:Arial,sans-serif;font-size:12px;color:#888">Gesendet über das Kontaktformular auf f-tax.at. Antworten gehen direkt an die anfragende Person.</p>';

  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: process.env.MAIL_FROM || 'Website F-Tax <website@f-tax.at>',
        to: [process.env.MAIL_TO || 'office@f-tax.at'],
        reply_to: d.email,
        subject: `Neue Anfrage: ${TOPICS[d.topic]} – ${d.name}`,
        text,
        html,
      }),
    });
    if (!r.ok) {
      console.error('Resend-Fehler', r.status, await r.text());
      throw new Error('send_failed');
    }
  } catch {
    return reply(502, { ok: false, message: 'Die Nachricht konnte gerade nicht gesendet werden. Bitte versuch es später noch einmal oder schreib uns an office@f-tax.at.' }, '/kontakt/fehler/');
  }

  return reply(200, { ok: true }, '/kontakt/danke/');
}
