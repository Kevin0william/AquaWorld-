import { createHmac } from 'node:crypto';

const ALLOWED_HOSTNAME = 'aquaworld-five.vercel.app';
const COOKIE_NAME = 'aw_verified';
const SESSION_SECONDS = 24 * 60 * 60;

function sign(payload, secret) {
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ success: false, message: 'Méthode non autorisée.' });
  }

  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret) return res.status(500).json({ success: false, message: 'Configuration serveur manquante.' });

  try {
    const token = req.body?.token;
    if (typeof token !== 'string' || !token) {
      return res.status(400).json({ success: false, message: 'Jeton de vérification manquant.' });
    }

    const forwardedFor = req.headers['x-forwarded-for'];
    const form = new URLSearchParams({
      secret,
      response: token,
      remoteip: typeof forwardedFor === 'string' ? forwardedFor.split(',')[0].trim() : ''
    });

    const verification = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form
    });
    const result = await verification.json();

    if (!result.success || result.hostname !== ALLOWED_HOSTNAME) {
      return res.status(403).json({ success: false, message: 'Vérification refusée. Veuillez réessayer.' });
    }

    const now = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({ iat: now, exp: now + SESSION_SECONDS, host: ALLOWED_HOSTNAME })).toString('base64url');
    const value = `${payload}.${sign(payload, secret)}`;
    res.setHeader('Set-Cookie', `${COOKIE_NAME}=${value}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Lax`);
    return res.status(200).json({ success: true });
  } catch {
    return res.status(500).json({ success: false, message: 'Erreur pendant la vérification. Réessayez.' });
  }
}
