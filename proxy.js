import { next as continueRequest } from '@vercel/functions';
import { createHmac, timingSafeEqual } from 'node:crypto';

const COOKIE_NAME = 'aw_verified';
const ALLOWED_HOSTNAME = 'aquaworld-five.vercel.app';

function createSignature(payload, secret) {
    return createHmac('sha256', secret)
        .update(payload)
        .digest('base64url');
}

function isValidSession(cookieValue, secret) {
    if (!cookieValue || !secret) {
        return false;
    }

    const cookieParts = cookieValue.split('.');
    const payload = cookieParts[0];
    const providedSignature = cookieParts[1];

    if (!payload || !providedSignature) {
        return false;
    }

    const expectedSignature = createSignature(payload, secret);

    const providedBuffer = Buffer.from(providedSignature);
    const expectedBuffer = Buffer.from(expectedSignature);

    if (providedBuffer.length !== expectedBuffer.length) {
        return false;
    }

    if (!timingSafeEqual(providedBuffer, expectedBuffer)) {
        return false;
    }

    try {
        const decodedPayload = Buffer.from(payload, 'base64url').toString('utf8');
        const sessionData = JSON.parse(decodedPayload);
        const currentTimestamp = Math.floor(Date.now() / 1000);

        if (!sessionData.exp || sessionData.exp <= currentTimestamp) {
            return false;
        }

        if (sessionData.host !== ALLOWED_HOSTNAME) {
            return false;
        }

        return true;

    } catch (error) {
        return false;
    }
}

export default function proxy(request) {
    const requestUrl = new URL(request.url);
    const secret = process.env.TURNSTILE_SECRET_KEY;

    const cookieHeader = request.headers.get('cookie') || '';

    const cookiePattern = new RegExp(
        '(?:^|;\\s*)' + COOKIE_NAME + '=([^;]+)'
    );

    const cookieMatch = cookieHeader.match(cookiePattern);

    let cookieValue = null;

    if (cookieMatch && cookieMatch.length > 1) {
        cookieValue = cookieMatch[1];
    }

    const sessionIsValid = isValidSession(cookieValue, secret);

    if (sessionIsValid) {
        return continueRequest();
    }

    const requestedPath = requestUrl.pathname + requestUrl.search;

    const verificationUrl = new URL(
        '/verification.html',
        requestUrl.origin
    );

    verificationUrl.searchParams.set('next', requestedPath);

    return Response.redirect(verificationUrl, 307);
}