#!/usr/bin/env node
/*
 * Human-check gate — zero-dependency Node server, no third-party services.
 *
 *   public/gate.html   shown to visitors without a valid session
 *   private/page.html  served only after a correct challenge answer
 *
 * How the check works:
 *   1. GET / issues a one-time arithmetic challenge (answer kept server-side,
 *      5-minute expiry) and renders it on a canvas in gate.html.
 *   2. POST /verify checks the answer, rate-limits failures per IP, and on
 *      success sets an HMAC-signed session cookie for 15 minutes.
 *
 * Env vars:
 *   PORT            (default 3000)
 *   COOKIE_SECRET   long random string used to sign the session cookie
 *   NODE_ENV=production   enables the Secure flag on the cookie
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const COOKIE_SECRET = process.env.COOKIE_SECRET || crypto.randomBytes(32).toString('hex');
const COOKIE_NAME = 'verified_human';
const COOKIE_MAX_AGE = 15 * 60; // seconds

const CHALLENGE_TTL = 5 * 60 * 1000;      // challenge valid for 5 minutes
const MIN_SOLVE_MS = 700;                  // answers faster than this are treated as bots
const MAX_ATTEMPTS_PER_CHALLENGE = 3;
const MAX_FAILURES = 8;                    // failed verifies per IP per window
const FAILURE_WINDOW = 5 * 60 * 1000;
const BLOCK_TIME = 10 * 60 * 1000;

const GATE_FILE = path.join(__dirname, 'public', 'gate.html');
const PRIVATE_DIR = path.join(__dirname, 'private');

const challenges = new Map(); // id -> { answer, createdAt, expiresAt, attempts }
const failures = new Map();   // ip -> { count, resetAt, blockedUntil }

if (!process.env.COOKIE_SECRET) {
  console.warn('[warn] COOKIE_SECRET not set — using a random value; sessions reset on restart.');
}

/* ---------- signed cookie helpers (HMAC-SHA256) ---------- */
function sign(value) {
  const sig = crypto.createHmac('sha256', COOKIE_SECRET).update(value).digest('base64url');
  return value + '.' + sig;
}

function unsign(signed) {
  if (typeof signed !== 'string') return null;
  const dot = signed.lastIndexOf('.');
  if (dot <= 0) return null;
  const value = signed.slice(0, dot);
  const sig = signed.slice(dot + 1);
  const expected = crypto.createHmac('sha256', COOKIE_SECRET).update(value).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;
  return value;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(';').forEach(function (part) {
    const i = part.indexOf('=');
    if (i === -1) return;
    const key = part.slice(0, i).trim();
    const val = part.slice(i + 1).trim();
    try { out[key] = decodeURIComponent(val); } catch (e) { out[key] = val; }
  });
  return out;
}

function isVerified(req) {
  const cookies = parseCookies(req.headers.cookie);
  const raw = cookies[COOKIE_NAME];
  if (!raw) return false;
  return unsign(raw) === 'true';
}

/* ---------- challenge + rate-limit bookkeeping ---------- */
function pruneChallenges() {
  const now = Date.now();
  for (const [id, item] of challenges) {
    if (item.expiresAt <= now) challenges.delete(id);
  }
}

function createChallenge() {
  pruneChallenges();
  let a = crypto.randomInt(2, 10);
  let b = crypto.randomInt(2, 10);
  const op = crypto.randomInt(0, 2) === 0 ? '+' : '-';
  if (op === '-' && a < b) { const t = a; a = b; b = t; }
  const answer = op === '+' ? a + b : a - b;

  const id = crypto.randomBytes(16).toString('hex');
  const now = Date.now();
  challenges.set(id, {
    answer: String(answer),
    createdAt: now,
    expiresAt: now + CHALLENGE_TTL,
    attempts: 0
  });
  return { id: id, a: a, b: b, op: op };
}

function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || (req.socket.remoteAddress || 'unknown');
}

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = failures.get(ip);
  if (!entry) return 0;
  if (entry.blockedUntil && entry.blockedUntil > now) {
    return Math.ceil((entry.blockedUntil - now) / 1000);
  }
  if (entry.resetAt <= now) {
    failures.delete(ip);
  }
  return 0;
}

function recordFailure(ip) {
  const now = Date.now();
  let entry = failures.get(ip);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + FAILURE_WINDOW, blockedUntil: 0 };
  }
  entry.count++;
  if (entry.count >= MAX_FAILURES) {
    entry.blockedUntil = now + BLOCK_TIME;
  }
  failures.set(ip, entry);
}

function clearFailures(ip) {
  failures.delete(ip);
}

/* ---------- http helpers ---------- */
function baseHeaders(extra) {
  return Object.assign({
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin'
  }, extra || {});
}

function send(res, status, body, type, extra) {
  res.writeHead(status, baseHeaders(Object.assign({
    'Content-Type': type || 'text/plain; charset=utf-8'
  }, extra || {})));
  res.end(body);
}

function sendJson(res, status, obj, extra) {
  send(res, status, JSON.stringify(obj), 'application/json; charset=utf-8', extra);
}

function readJsonBody(req, callback) {
  let data = '';
  let size = 0;
  req.on('data', function (chunk) {
    size += chunk.length;
    if (size > 10000) {
      callback(new Error('payload too large'));
      req.destroy();
      return;
    }
    data += chunk;
  });
  req.on('end', function () {
    try { callback(null, JSON.parse(data || '{}')); }
    catch (e) { callback(new Error('invalid json')); }
  });
  req.on('error', function (err) { callback(err); });
}

function isSecureRequest(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return proto === 'https' || Boolean(req.socket.encrypted) || process.env.NODE_ENV === 'production';
}

function serveGate(res) {
  fs.readFile(GATE_FILE, 'utf8', function (err, html) {
    if (err) return send(res, 500, 'Gate page missing');
    const ch = createChallenge();
    const payload = Buffer.from(JSON.stringify(ch)).toString('base64');
    const out = html.replace(/__CHALLENGE_PAYLOAD__/g, payload);
    send(res, 200, out, 'text/html; charset=utf-8');
  });
}

function servePrivate(res, filename) {
  // Only plain file names inside private/ are ever read (no path traversal).
  const safe = path.basename(String(filename || ''));
  if (!/^[a-zA-Z0-9_-]+\.html$/.test(safe)) return send(res, 404, 'Page not found');
  const full = path.join(PRIVATE_DIR, safe);
  fs.readFile(full, 'utf8', function (err, html) {
    if (err) return send(res, 404, 'Page not found');
    send(res, 200, html, 'text/html; charset=utf-8');
  });
}

/* ---------- verification ---------- */
function handleVerify(req, res) {
  const ip = clientIp(req);
  const wait = checkRateLimit(ip);
  if (wait) {
    return sendJson(res, 429, {
      success: false, code: 'rate_limited',
      error: 'Too many attempts. Please wait ' + Math.ceil(wait / 60) + ' minute(s) and try again.'
    });
  }

  readJsonBody(req, function (err, payload) {
    if (err) return sendJson(res, 400, { success: false, code: 'invalid', error: 'Invalid request.' });

    // Honeypot: real users never see or fill this field.
    if (payload && typeof payload.website === 'string' && payload.website.trim() !== '') {
      recordFailure(ip);
      return sendJson(res, 403, { success: false, code: 'wrong', error: 'Verification failed. Please try again.' });
    }

    const id = payload && typeof payload.id === 'string' ? payload.id : '';
    const answer = payload && payload.answer !== undefined && payload.answer !== null
      ? String(payload.answer).trim() : '';

    if (!id || !answer) {
      return sendJson(res, 400, { success: false, code: 'invalid', error: 'Please enter an answer.' });
    }

    const challenge = challenges.get(id);
    if (!challenge || challenge.expiresAt <= Date.now()) {
      if (challenge) challenges.delete(id);
      return sendJson(res, 410, { success: false, code: 'expired', error: 'This question expired. Loading a new one…' });
    }

    if (Date.now() - challenge.createdAt < MIN_SOLVE_MS) {
      challenges.delete(id);
      recordFailure(ip);
      return sendJson(res, 403, { success: false, code: 'expired', error: 'That was too fast. Please try the new question.' });
    }

    if (answer !== challenge.answer) {
      challenge.attempts++;
      recordFailure(ip);
      if (challenge.attempts >= MAX_ATTEMPTS_PER_CHALLENGE) {
        challenges.delete(id);
        return sendJson(res, 403, { success: false, code: 'expired', error: 'Too many wrong answers. Loading a new question…' });
      }
      return sendJson(res, 403, { success: false, code: 'wrong', error: 'Incorrect answer. Please try again.' });
    }

    challenges.delete(id);
    clearFailures(ip);

    const signed = sign('true');
    const cookie = [
      COOKIE_NAME + '=' + encodeURIComponent(signed),
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=' + COOKIE_MAX_AGE
    ];
    if (isSecureRequest(req)) cookie.push('Secure');
    return sendJson(res, 200, { success: true }, { 'Set-Cookie': cookie.join('; ') });
  });
}

/* ---------- server ---------- */
const server = http.createServer(function (req, res) {
  let parsed;
  try { parsed = new URL(req.url, 'http://localhost'); }
  catch (e) { return send(res, 400, 'Bad request'); }
  const pathname = parsed.pathname;

  if (req.method === 'GET' && pathname === '/') {
    if (isVerified(req)) return servePrivate(res, 'page.html');
    return serveGate(res);
  }

  // Any private/<name>.html is reachable at /p/<name> behind the same check.
  if (req.method === 'GET' && pathname.startsWith('/p/')) {
    const name = pathname.slice(3);
    if (!/^[a-zA-Z0-9_-]+$/.test(name)) return send(res, 404, 'Page not found');
    if (!isVerified(req)) return serveGate(res);
    return servePrivate(res, name + '.html');
  }

  if (req.method === 'POST' && pathname === '/verify') {
    return handleVerify(req, res);
  }

  if (req.method === 'GET' && pathname === '/healthz') {
    return sendJson(res, 200, { ok: true });
  }

  return send(res, 404, 'Not found');
});

// Keep memory tidy: drop expired challenges and old rate-limit records.
setInterval(function () {
  pruneChallenges();
  const now = Date.now();
  for (const [ip, entry] of failures) {
    if (entry.resetAt <= now && (!entry.blockedUntil || entry.blockedUntil <= now)) failures.delete(ip);
  }
}, 60 * 1000).unref();

if (require.main === module) {
  server.listen(PORT, HOST, function () {
    console.log('human-check running at http://' + HOST + ':' + PORT);
  });
}

module.exports = { server, sign, unsign };
