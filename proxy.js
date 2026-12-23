import { next } from '@vercel/functions';
import { createHmac, timingSafeEqual } from 'node:crypto';

const COOKIE_NAME = 'aw_verified';
const MAX_AGE = 24 * 60 * 60;

function signature(payload, secret) {
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

function isValidSession(value, secret) {
  if (!value || !secret) return false;
  const [payload, supplied] = value.split('.');
  if (!payload || !supplied) return false;
  const expected = signature(payload, secret);
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  try {
    const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return session.exp > Math.floor(Date.now() / 1000) && session.host === 'aquaworld-five.vercel.app';
  } catch {
    return false;
  }
}

export default function proxy(request) {
  const url = new URL(request.url);
  const secret = process.env.TURNSTILE_SECRET_KEY;
  const cookie = request.headers.get('cookie') || '';
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));

  if (isValidSession(match?.[1], secret)) return next();

  const next = `${url.pathname}${url.search}`;
  const destination = new URL('/verification.html', url.origin);
  destination.searchParams.set('next', next);
  return Response.redirect(destination, 307);
}
