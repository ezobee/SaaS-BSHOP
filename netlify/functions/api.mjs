const PLATFORM_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0'
]);

const MAX_PRODUCTS_PER_STORE = 60;
const MAX_FAILED_PIN_ATTEMPTS = 5;
const PIN_LOCKOUT_SECONDS = 15 * 60;
const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

let schemaInitialized = false;

/**
 * Reads an environment variable from Netlify runtime or process.env.
 */
function cleanEnvValue(raw) {
  return String(raw || '').trim().replace(/^(['"])(.*)\1$/, '$2').trim();
}

function getEnv(name, fallback = '') {
  if (typeof Netlify !== 'undefined' && Netlify.env && typeof Netlify.env.get === 'function') {
    const val = Netlify.env.get(name);
    if (val !== undefined && val !== null && val !== '') return cleanEnvValue(val);
  }
  if (typeof process !== 'undefined' && process.env && process.env[name]) {
    return cleanEnvValue(process.env[name]);
  }
  return cleanEnvValue(fallback);
}

/**
 * Normalizes a hostname by lowercasing, removing protocol, port, path, and leading www.
 */
function normalizeHostname(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') return '';
  let cleaned = rawHost.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split('/')[0];
  cleaned = cleaned.split(':')[0];
  cleaned = cleaned.replace(/\.$/, '');
  if (cleaned.startsWith('www.')) {
    cleaned = cleaned.slice(4);
  }
  return cleaned;
}

/**
 * Checks whether a normalized hostname belongs to the shared platform domain
 * rather than a vendor's custom domain.
 */
function isPlatformHostname(hostname) {
  if (!hostname) return true;
  if (PLATFORM_HOSTS.has(hostname)) return true;
  if (
    hostname.endsWith('.netlify.app') ||
    hostname.endsWith('.pages.dev') ||
    hostname.endsWith('.workers.dev')
  ) {
    return true;
  }
  const configuredPlatform = normalizeHostname(getEnv('PLATFORM_DOMAIN', ''));
  if (configuredPlatform && hostname === configuredPlatform) return true;
  return false;
}

/**
 * Sanitizes a store slug into URL-safe lowercase characters and hyphens.
 */
function sanitizeSlug(rawSlug) {
  if (!rawSlug || typeof rawSlug !== 'string') return '';
  return rawSlug
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

/**
 * Validates a hex accent color against /^#[0-9a-fA-F]{6}$/ with a safe fallback.
 */
function sanitizeAccentColor(rawColor, fallback = '#059669') {
  const candidate = String(rawColor || '').trim();
  return HEX_COLOR_PATTERN.test(candidate) ? candidate : fallback;
}

/**
 * Normalizes Nigerian mobile numbers (080, 081, 090, 091, 070, +234, 234)
 * into clean international digits (234XXXXXXXXXX) required by wa.me links.
 */
function normalizeNigerianPhone(rawPhone) {
  if (!rawPhone || typeof rawPhone !== 'string') {
    return { valid: false, normalized: '', error: 'WhatsApp phone number is required.' };
  }
  let digits = rawPhone.replace(/\D/g, '');

  if (digits.startsWith('2340') && digits.length === 14) {
    digits = '234' + digits.slice(4);
  }
  if (digits.length === 11 && digits.startsWith('0')) {
    digits = '234' + digits.slice(1);
  }
  if (digits.length === 10 && /^[789][01]\d{8}$/.test(digits)) {
    digits = '234' + digits;
  }

  if (/^234[789][01]\d{8}$/.test(digits)) {
    return { valid: true, normalized: digits, error: null };
  }
  if (/^[1-9]\d{10,14}$/.test(digits)) {
    return { valid: true, normalized: digits, error: null };
  }

  return {
    valid: false,
    normalized: digits,
    error: 'Enter a valid Nigerian WhatsApp number (e.g., 0803 123 4567 or 2348031234567).'
  };
}

/**
 * Hashes a merchant PIN with Web Crypto SHA-256 and returns lowercase hex.
 */
async function hashPin(pin) {
  const bytes = new TextEncoder().encode(String(pin || ''));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Constant-time string comparison for fixed-length hex digests.
 */
function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verifies the first 12 bytes of an uploaded buffer match the WebP container signature:
 * bytes 0..3 = "RIFF" and bytes 8..11 = "WEBP".
 */
function hasValidWebpMagicBytes(arrayBuffer) {
  if (!arrayBuffer || arrayBuffer.byteLength < 12) return false;
  const header = new Uint8Array(arrayBuffer, 0, 12);
  const isRiff =
    header[0] === 0x52 &&
    header[1] === 0x49 &&
    header[2] === 0x46 &&
    header[3] === 0x46;
  const isWebp =
    header[8] === 0x57 &&
    header[9] === 0x45 &&
    header[10] === 0x42 &&
    header[11] === 0x50;
  return isRiff && isWebp;
}

/**
 * Helper to return JSON responses with consistent headers.
 */
function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, x-admin-pin, x-master-secret, x-custom-domain',
      ...extraHeaders
    }
  });
}

// ============================================================================
// Turso (libSQL) Stateless HTTP v2 Pipeline Client
// ============================================================================

function toTursoArg(value) {
  if (value === null || value === undefined) {
    return { type: 'null' };
  }
  if (typeof value === 'number') {
    if (Number.isInteger(value)) {
      return { type: 'integer', value: String(value) };
    }
    return { type: 'float', value };
  }
  if (typeof value === 'boolean') {
    return { type: 'integer', value: value ? '1' : '0' };
  }
  return { type: 'text', value: String(value) };
}

function parseTursoResult(resultObj) {
  const cols = (resultObj && resultObj.cols) || [];
  const rows = (resultObj && resultObj.rows) || [];
  return rows.map((row) => {
    const record = {};
    for (let i = 0; i < cols.length; i += 1) {
      const colName = cols[i].name;
      const cell = row[i];
      if (!cell || cell.type === 'null') {
        record[colName] = null;
      } else if (cell.type === 'integer') {
        record[colName] = Number(cell.value);
      } else if (cell.type === 'float') {
        record[colName] = Number(cell.value);
      } else {
        record[colName] = cell.value;
      }
    }
    return record;
  });
}

function createTursoClient() {
  const rawUrl = getEnv('TURSO_DATABASE_URL', '').trim();
  const authToken = getEnv('TURSO_AUTH_TOKEN', '').trim();
  if (!rawUrl) {
    throw new Error('TURSO_DATABASE_URL is not configured in Netlify environment variables.');
  }
  const httpBase = rawUrl
    .replace(/^libsql:\/\//i, 'https://')
    .replace(/^wss:\/\//i, 'https://')
    .replace(/\/+$/, '');
  const pipelineUrl = `${httpBase}/v2/pipeline`;

  async function runPipeline(requests) {
    let res;
    try {
      res = await fetch(pipelineUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(authToken ? { Authorization: `Bearer ${authToken}` } : {})
        },
        body: JSON.stringify({
          requests: [...requests, { type: 'close' }]
        })
      });
    } catch (err) {
      const cause = err && err.cause ? err.cause : null;
      const detail = cause
        ? [cause.code, cause.message].filter(Boolean).join(' ')
        : (err && err.message) || 'Unknown network error';
      throw new Error(`Turso request to ${httpBase} failed: ${detail}`);
    }

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Turso HTTP ${res.status}: ${errText.slice(0, 240)}`);
    }

    const data = await res.json();
    const results = data && Array.isArray(data.results) ? data.results : [];
    for (const item of results) {
      if (item.type === 'error') {
        throw new Error(`Turso SQL error: ${(item.error && item.error.message) || 'Unknown error'}`);
      }
    }
    return results;
  }

  return {
    async all(sql, args = []) {
      const results = await runPipeline([
        {
          type: 'execute',
          stmt: { sql, args: args.map(toTursoArg) }
        }
      ]);
      const execResult = results[0] && results[0].response && results[0].response.result;
      return parseTursoResult(execResult);
    },

    async first(sql, args = []) {
      const rows = await this.all(sql, args);
      return rows.length > 0 ? rows[0] : null;
    },

    async run(sql, args = []) {
      await runPipeline([
        {
          type: 'execute',
          stmt: { sql, args: args.map(toTursoArg) }
        }
      ]);
      return { ok: true };
    },

    async batch(statements) {
      const reqs = statements.map((stmt) => ({
        type: 'execute',
        stmt: { sql: stmt.sql, args: (stmt.args || []).map(toTursoArg) }
      }));
      await runPipeline(reqs);
      return { ok: true };
    }
  };
}

// ============================================================================
// Cloudflare R2 S3-Compatible AWS Signature V4 Client (Web Crypto API)
// ============================================================================

async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256Raw(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return new Uint8Array(sig);
}

function encodeR2KeyPath(objectKey) {
  return objectKey
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

function resolveR2Host(rawAccountId, rawEndpoint) {
  const raw = cleanEnvValue(rawEndpoint || rawAccountId);
  if (!raw) return '';

  let cleaned = raw;
  if (cleaned.includes('://') || cleaned.includes('.r2.cloudflarestorage.com') || cleaned.includes('/')) {
    cleaned = cleaned.replace(/^https?:\/\//i, '');
    cleaned = cleaned.split('/')[0];
    cleaned = cleaned.split(':')[0].toLowerCase();
    if (!cleaned) return '';
    return cleaned.includes('.') ? cleaned : `${cleaned}.r2.cloudflarestorage.com`;
  }

  cleaned = cleaned.split(':')[0].toLowerCase();
  return cleaned ? `${cleaned}.r2.cloudflarestorage.com` : '';
}

function createR2Client() {
  const accountId = getEnv('R2_ACCOUNT_ID', '');
  const explicitEndpoint = getEnv('R2_ENDPOINT', '');
  const accessKeyId = getEnv('R2_ACCESS_KEY_ID', '');
  const secretAccessKey = getEnv('R2_SECRET_ACCESS_KEY', '');
  const bucketName = getEnv('R2_BUCKET_NAME', '').replace(/^\/+|\/+$/g, '');
  const publicBaseUrl = getEnv('R2_PUBLIC_BASE_URL', '').replace(/\/+$/, '');

  const host = resolveR2Host(accountId, explicitEndpoint);
  const isConfigured = Boolean(host && accessKeyId && secretAccessKey && bucketName);

  async function signedRequest(method, objectKey, bodyBuffer = null, contentType = '') {
    if (!isConfigured) {
      throw new Error('Cloudflare R2 credentials (R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME) are not configured.');
    }

    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const region = 'auto';
    const service = 's3';

    const canonicalUri = `/${encodeURIComponent(bucketName)}/${encodeR2KeyPath(objectKey)}`;
    const payloadHash = bodyBuffer ? await sha256Hex(bodyBuffer) : await sha256Hex('');

    const headersToSign = {
      host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate
    };
    if (contentType) {
      headersToSign['content-type'] = contentType;
    }

    const sortedKeys = Object.keys(headersToSign).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${headersToSign[k]}\n`).join('');
    const signedHeaders = sortedKeys.join(';');

    const canonicalRequest = [
      method,
      canonicalUri,
      '',
      canonicalHeaders,
      signedHeaders,
      payloadHash
    ].join('\n');

    const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      await sha256Hex(canonicalRequest)
    ].join('\n');

    const kDate = await hmacSha256Raw(new TextEncoder().encode(`AWS4${secretAccessKey}`), dateStamp);
    const kRegion = await hmacSha256Raw(kDate, region);
    const kService = await hmacSha256Raw(kRegion, service);
    const kSigning = await hmacSha256Raw(kService, 'aws4_request');
    const signatureBytes = await hmacSha256Raw(kSigning, stringToSign);
    const signatureHex = Array.from(signatureBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signatureHex}`;

    const fetchHeaders = {
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization
    };
    if (contentType) {
      fetchHeaders['Content-Type'] = contentType;
    }
    if (method === 'PUT' && bodyBuffer) {
      fetchHeaders['Content-Length'] = String(bodyBuffer.byteLength);
    }

    try {
      return await fetch(`https://${host}${canonicalUri}`, {
        method,
        headers: fetchHeaders,
        body: bodyBuffer ? new Uint8Array(bodyBuffer) : undefined
      });
    } catch (err) {
      const cause = err && err.cause ? err.cause : null;
      const detail = cause
        ? [cause.code, cause.message].filter(Boolean).join(' ')
        : (err && err.message) || 'Unknown network error';
      throw new Error(`Cloudflare R2 request to ${host} failed: ${detail}`);
    }
  }

  return {
    isConfigured,
    publicBaseUrl,
    async putObject(objectKey, arrayBuffer, contentType = 'image/webp') {
      const res = await signedRequest('PUT', objectKey, arrayBuffer, contentType);
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Cloudflare R2 upload failed (${res.status}): ${text.slice(0, 200)}`);
      }
      return true;
    },
    async getObject(objectKey) {
      return await signedRequest('GET', objectKey, null, '');
    },
    async deleteObject(objectKey) {
      const res = await signedRequest('DELETE', objectKey, null, '');
      return res.ok || res.status === 404;
    }
  };
}

// ============================================================================
// Pricing, Lockout, Expiry, and Paystack Helpers
// ============================================================================

/**
 * Computes authoritative checkout totals in Naira and kobo on the server:
 * Model A: NGN 45,000 one-time
 * Model B: NGN 10,000 setup + NGN 5,000/month or NGN 15,000/quarter
 * Model C: Custom .com.ng domain (+NGN 28,000/yr incl. free custom email),
 *          Done-For-You 25-item upload (+NGN 10,000),
 *          Brand Flyer (+NGN 5,000) or Flyer + QR Counter Stand (+NGN 10,000).
 */
function calculateCheckoutPricing(body) {
  const rawPlan = String(body.plan_type || 'model_a').trim().toLowerCase();
  const planType = rawPlan === 'model_b' ? 'model_b' : 'model_a';

  let billingInterval = String(body.billing_interval || '').trim().toLowerCase();
  const lineItems = [];
  let totalNaira = 0;

  if (planType === 'model_a') {
    billingInterval = 'lifetime';
    totalNaira += 45000;
    lineItems.push({ label: 'Model A One-Time Setup + Lifetime Free Store Link', amount_naira: 45000 });
  } else {
    if (billingInterval === 'quarterly') {
      totalNaira += 10000 + 15000;
      lineItems.push({ label: 'Model B Setup Fee', amount_naira: 10000 });
      lineItems.push({ label: 'Quarterly Subscription (90 Days)', amount_naira: 15000 });
    } else {
      billingInterval = 'monthly';
      totalNaira += 10000 + 5000;
      lineItems.push({ label: 'Model B Setup Fee', amount_naira: 10000 });
      lineItems.push({ label: 'Monthly Subscription (30 Days)', amount_naira: 5000 });
    }
  }

  const addonNotes = [];
  const addonDomain = Boolean(body.addon_domain);
  if (addonDomain) {
    totalNaira += 28000;
    const emailPref = String(body.email_option || 'gmail_routing').trim() === 'zoho_mx'
      ? 'Zoho Mail / Dedicated MX+SPF+DKIM DNS setup'
      : 'Free Cloudflare Email Routing + Gmail Send mail as';
    lineItems.push({ label: 'Custom .com.ng Domain + Free Custom Email (1 Year)', amount_naira: 28000 });
    addonNotes.push(`Custom .com.ng domain (+28,000/yr, ${emailPref})`);
  }

  if (Boolean(body.addon_catalog_upload)) {
    totalNaira += 10000;
    lineItems.push({ label: 'Done-For-You 25-Item Catalog Upload', amount_naira: 10000 });
    addonNotes.push('Done-For-You 25-Item Catalog Upload (+10,000)');
  }

  const flyerTier = String(body.addon_flyer_tier || 'none').trim().toLowerCase();
  if (flyerTier === 'basic_5k') {
    totalNaira += 5000;
    lineItems.push({ label: 'Brand Promo Flyer Design', amount_naira: 5000 });
    addonNotes.push('Brand Promo Flyer (+5,000)');
  } else if (flyerTier === 'stand_10k') {
    totalNaira += 10000;
    lineItems.push({ label: 'Brand Flyer + Print-Ready QR Counter Stand', amount_naira: 10000 });
    addonNotes.push('Brand Flyer + QR Counter Stand (+10,000)');
  }

  return {
    planType,
    billingInterval,
    addonDomain: addonDomain ? 1 : 0,
    addonNotes: addonNotes.join('; '),
    lineItems,
    totalNaira,
    amountKobo: totalNaira * 100
  };
}

/**
 * Verifies a merchant PIN against its SHA-256 hash in Turso and enforces a 15-minute
 * lockout after 5 consecutive failed attempts.
 */
async function verifyStorePinWithLockout(db, store, providedPin) {
  const nowSec = Math.floor(Date.now() / 1000);
  const lockedUntil = Number(store.locked_until || 0);

  if (lockedUntil > nowSec) {
    const minutesLeft = Math.max(1, Math.ceil((lockedUntil - nowSec) / 60));
    return {
      ok: false,
      status: 429,
      error: `Too many failed PIN attempts. Login is locked for ${minutesLeft} more minute(s).`
    };
  }

  const trimmedPin = String(providedPin || '').trim();
  if (!trimmedPin) {
    return { ok: false, status: 401, error: 'Admin PIN is required.' };
  }

  const storedHash = String(store.admin_pin || '');
  const candidateHash = await hashPin(trimmedPin);

  let matched = false;
  let needsHashUpgrade = false;
  if (/^[0-9a-f]{64}$/i.test(storedHash)) {
    matched = timingSafeEqualHex(candidateHash, storedHash.toLowerCase());
  } else if (trimmedPin === storedHash) {
    matched = true;
    needsHashUpgrade = true;
  }

  if (matched) {
    if (needsHashUpgrade || Number(store.failed_attempts || 0) > 0 || lockedUntil > 0) {
      await db.run(
        'UPDATE stores SET admin_pin = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?',
        [needsHashUpgrade ? candidateHash : storedHash, store.id]
      );
    }
    return { ok: true, status: 200, error: null };
  }

  const nextFailures = Number(store.failed_attempts || 0) + 1;
  if (nextFailures >= MAX_FAILED_PIN_ATTEMPTS) {
    const nextLockUntil = nowSec + PIN_LOCKOUT_SECONDS;
    await db.run(
      'UPDATE stores SET failed_attempts = ?, locked_until = ? WHERE id = ?',
      [nextFailures, nextLockUntil, store.id]
    );
    return {
      ok: false,
      status: 429,
      error: 'Account locked for 15 minutes after 5 failed PIN attempts.'
    };
  }

  await db.run(
    'UPDATE stores SET failed_attempts = ?, locked_until = 0 WHERE id = ?',
    [nextFailures, store.id]
  );

  const remaining = MAX_FAILED_PIN_ATTEMPTS - nextFailures;
  return {
    ok: false,
    status: 401,
    error: `Incorrect Admin PIN. ${remaining} attempt(s) remaining before a 15-minute lockout.`
  };
}

/**
 * Enforces active, non-expired store status on merchant admin endpoints.
 */
async function assertStoreActive(db, store) {
  const nowSec = Math.floor(Date.now() / 1000);
  const rawStatus = String(store.status || 'active').toLowerCase();
  const expiresAt = store.expires_at ? Number(store.expires_at) : null;
  const isExpired = rawStatus === 'expired' || (expiresAt !== null && expiresAt > 0 && expiresAt < nowSec);

  if (isExpired) {
    if (rawStatus !== 'expired' && store.id) {
      await db.run("UPDATE stores SET status = 'expired' WHERE id = ?", [store.id]);
    }
    return {
      ok: false,
      status: 402,
      renewal_required: true,
      renew_url: `/start?slug=${encodeURIComponent(store.slug || '')}&renew=1`,
      error: 'This storefront subscription has expired. Renew your plan to continue managing products.'
    };
  }

  if (rawStatus === 'pending') {
    return {
      ok: false,
      status: 402,
      renewal_required: true,
      renew_url: `/start?slug=${encodeURIComponent(store.slug || '')}`,
      error: 'Storefront activation is still pending. Send your transfer receipt on WhatsApp to unlock your desk.'
    };
  }

  return { ok: true, status: 200, error: null };
}

/**
 * Ensures Turso tables exist on cold start.
 */
async function ensureDatabaseReady(db) {
  if (schemaInitialized) return;
  const check = await db.first(
    "SELECT name FROM sqlite_master WHERE type='table' AND name='stores'"
  );
  if (check && check.name === 'stores') {
    schemaInitialized = true;
    return;
  }

  await db.batch([
    {
      sql: `
        CREATE TABLE IF NOT EXISTS stores (
          id TEXT PRIMARY KEY,
          slug TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          tagline TEXT NOT NULL DEFAULT '',
          whatsapp TEXT NOT NULL,
          admin_pin TEXT NOT NULL,
          failed_attempts INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0,
          custom_domain TEXT UNIQUE,
          theme_color TEXT NOT NULL DEFAULT '#059669',
          plan_type TEXT NOT NULL DEFAULT 'model_a',
          billing_interval TEXT NOT NULL DEFAULT 'lifetime',
          status TEXT NOT NULL DEFAULT 'active',
          expires_at INTEGER,
          addon_domain INTEGER NOT NULL DEFAULT 0,
          addon_notes TEXT NOT NULL DEFAULT '',
          paystack_reference TEXT UNIQUE,
          created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
        )
      `
    },
    { sql: 'CREATE INDEX IF NOT EXISTS idx_stores_slug ON stores(slug)' },
    { sql: 'CREATE INDEX IF NOT EXISTS idx_stores_custom_domain ON stores(custom_domain)' },
    { sql: 'CREATE INDEX IF NOT EXISTS idx_stores_paystack_ref ON stores(paystack_reference)' },
    { sql: 'CREATE INDEX IF NOT EXISTS idx_stores_status_expiry ON stores(status, expires_at)' },
    {
      sql: `
        CREATE TABLE IF NOT EXISTS products (
          id TEXT PRIMARY KEY,
          store_id TEXT NOT NULL,
          name TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          price_naira INTEGER NOT NULL CHECK (price_naira >= 0),
          category TEXT NOT NULL DEFAULT 'General',
          image_key TEXT NOT NULL,
          in_stock INTEGER NOT NULL DEFAULT 1 CHECK (in_stock IN (0, 1)),
          created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER)),
          FOREIGN KEY (store_id) REFERENCES stores(id) ON DELETE CASCADE
        )
      `
    },
    { sql: 'CREATE INDEX IF NOT EXISTS idx_products_store_stock ON products(store_id, in_stock, created_at DESC)' }
  ]);
  schemaInitialized = true;
}

/**
 * Generates crisp editorial SVG placeholder artwork for built-in demo keys.
 */
function renderDemoProductSvg(demoName) {
  const safeTitle = String(demoName || 'CATALOG ITEM').toUpperCase().replace(/[^A-Z0-9 -]/g, '');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 800" width="800" height="800">
    <rect width="800" height="800" fill="#F4EFE6"/>
    <rect x="36" y="36" width="728" height="728" fill="none" stroke="#141413" stroke-opacity="0.14" stroke-width="2"/>
    <circle cx="400" cy="340" r="140" fill="#059669" fill-opacity="0.1" stroke="#141413" stroke-width="1.5" stroke-opacity="0.22"/>
    <text x="400" y="595" text-anchor="middle" font-family="Georgia, serif" font-size="30" font-weight="700" fill="#141413">${safeTitle}</text>
    <text x="400" y="640" text-anchor="middle" font-family="sans-serif" font-size="16" font-weight="600" fill="#57544E" letter-spacing="3">SHOPLINK CATALOG</text>
  </svg>`;
}

/**
 * Resolves a store row from DB by slug or custom domain.
 */
async function resolveStore(db, { slug, domain }) {
  if (slug) {
    const cleanSlug = sanitizeSlug(slug);
    if (!cleanSlug) return null;
    return await db.first('SELECT * FROM stores WHERE slug = ? LIMIT 1', [cleanSlug]);
  }
  if (domain) {
    const cleanDomain = normalizeHostname(domain);
    if (!cleanDomain) return null;
    return await db.first('SELECT * FROM stores WHERE custom_domain = ? LIMIT 1', [cleanDomain]);
  }
  return null;
}

// ============================================================================
// Route Handlers
// ============================================================================

async function handleMediaRequest(pathname, r2) {
  const rawKey = decodeURIComponent(pathname.replace(/^\/media\//, '')).replace(/^\/+/, '');
  if (!rawKey) {
    return jsonResponse({ error: 'Missing media object key.' }, 400);
  }

  if (rawKey.startsWith('demo/')) {
    const demoName = rawKey.slice('demo/'.length).replace(/\.webp$/i, '');
    return new Response(renderDemoProductSvg(demoName), {
      status: 200,
      headers: {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'"
      }
    });
  }

  const r2Res = await r2.getObject(rawKey);
  if (r2Res.status === 404) {
    return jsonResponse({ error: 'Product image not found.' }, 404);
  }
  if (!r2Res.ok) {
    return jsonResponse({ error: 'Could not load image from Cloudflare R2.' }, 502);
  }

  return new Response(r2Res.body, {
    status: 200,
    headers: {
      'Content-Type': 'image/webp',
      'Cache-Control': 'public, max-age=31536000, immutable',
      'Netlify-CDN-Cache-Control': 'public, max-age=31536000, durable',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'"
    }
  });
}

async function handleGetStoreData(request, url, db, r2, activeCustomDomain, isCustomDomain) {
  const requestedSlug = sanitizeSlug(url.searchParams.get('slug') || '');
  const requestedDomain = normalizeHostname(
    url.searchParams.get('domain') ||
    request.headers.get('x-custom-domain') ||
    (isCustomDomain ? activeCustomDomain : '')
  );
  const bypassCache = url.searchParams.get('fresh') === '1';

  const store = await resolveStore(db, {
    slug: requestedSlug,
    domain: requestedSlug ? '' : requestedDomain
  });

  if (!store) {
    return jsonResponse({ error: 'Storefront not found.' }, 404);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = store.expires_at ? Number(store.expires_at) : null;
  let effectiveStatus = String(store.status || 'active').toLowerCase();
  const isExpired = effectiveStatus === 'expired' || (expiresAt !== null && expiresAt > 0 && expiresAt < nowSec);

  if (isExpired && effectiveStatus !== 'expired') {
    effectiveStatus = 'expired';
    await db.run("UPDATE stores SET status = 'expired' WHERE id = ?", [store.id]);
  }

  const isPending = effectiveStatus === 'pending';
  let products = [];

  if ((!isExpired && !isPending) || bypassCache) {
    const rows = await db.all(
      'SELECT id, store_id, name, description, price_naira, category, image_key, in_stock, created_at FROM products WHERE store_id = ? ORDER BY created_at DESC, id DESC',
      [store.id]
    );
    products = rows.map((p) => {
      const imageUrl =
        r2.publicBaseUrl && p.image_key && !String(p.image_key).startsWith('demo/')
          ? `${r2.publicBaseUrl}/${p.image_key}`
          : `/media/${p.image_key}`;
      return {
        ...p,
        price_naira: Number(p.price_naira || 0),
        in_stock: Number(p.in_stock) === 1 ? 1 : 0,
        image_url: imageUrl
      };
    });
  }

  const safeAccent = sanitizeAccentColor(store.theme_color, '#059669');
  const shouldCache = !bypassCache && !isExpired && !isPending;

  return jsonResponse(
    {
      store: {
        id: store.id,
        slug: store.slug,
        name: store.name,
        tagline: store.tagline || '',
        whatsapp: store.whatsapp,
        custom_domain: store.custom_domain || null,
        theme_color: safeAccent,
        accent_color: safeAccent,
        plan_type: store.plan_type || 'model_a',
        billing_interval: store.billing_interval || 'lifetime',
        status: effectiveStatus,
        expires_at: expiresAt,
        addon_domain: Number(store.addon_domain || 0),
        created_at: store.created_at
      },
      products,
      subscription_expired: isExpired,
      subscription_pending: isPending,
      cached_at: new Date().toISOString()
    },
    200,
    shouldCache
      ? {
          'Cache-Control': 'public, max-age=60, s-maxage=300, stale-while-revalidate=60',
          'Netlify-CDN-Cache-Control': 'public, max-age=300, durable'
        }
      : { 'Cache-Control': 'no-store, no-cache, must-revalidate' }
  );
}

async function handleListStores(db) {
  const stores = await db.all(`
    SELECT
      s.id, s.slug, s.name, s.tagline, s.whatsapp, s.custom_domain, s.theme_color,
      s.plan_type, s.billing_interval, s.status, s.expires_at, s.created_at,
      COUNT(p.id) AS product_count,
      SUM(CASE WHEN p.in_stock = 1 THEN 1 ELSE 0 END) AS active_count
    FROM stores s
    LEFT JOIN products p ON p.store_id = s.id
    GROUP BY s.id
    ORDER BY s.created_at DESC
  `);
  return jsonResponse({ stores });
}

async function handleCreateStore(request, db) {
  let body;
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const providedSecret = (request.headers.get('x-master-secret') || body.master_secret || '').trim();
  const expectedSecret = getEnv('MASTER_SECRET', '').trim();

  if (!expectedSecret) {
    return jsonResponse({ error: 'MASTER_SECRET is not configured in Netlify environment variables.' }, 500);
  }
  if (!providedSecret || providedSecret !== expectedSecret) {
    return jsonResponse({ error: 'Invalid MASTER_SECRET. Access restricted to platform operators.' }, 401);
  }

  const name = String(body.name || '').trim();
  const slug = sanitizeSlug(body.slug || name);
  const tagline = String(body.tagline || '').trim();
  const adminPin = String(body.admin_pin || '').trim();
  const themeColor = sanitizeAccentColor(body.accent_color || body.theme_color, '#059669');
  const customDomain = normalizeHostname(body.custom_domain || '') || null;

  if (!name) return jsonResponse({ error: 'Store name is required.' }, 400);
  if (!slug || slug.length < 2) return jsonResponse({ error: 'A valid URL slug (at least 2 characters) is required.' }, 400);
  if (['create', 'start', 'admin', 'api', 'media', 'privacy', 'terms-of-service', 'terms-of-use', 'terms-and-conditions'].includes(slug)) {
    return jsonResponse({ error: `The slug "${slug}" is reserved by the platform.` }, 400);
  }
  if (!adminPin || adminPin.length < 4 || adminPin.length > 12) {
    return jsonResponse({ error: 'Admin PIN must be between 4 and 12 characters.' }, 400);
  }

  const phoneCheck = normalizeNigerianPhone(String(body.whatsapp || ''));
  if (!phoneCheck.valid) return jsonResponse({ error: phoneCheck.error }, 400);

  const existingSlug = await db.first('SELECT id FROM stores WHERE slug = ? LIMIT 1', [slug]);
  if (existingSlug) return jsonResponse({ error: `Store slug "${slug}" is already taken.` }, 409);

  if (customDomain) {
    const existingDomain = await db.first('SELECT id, slug FROM stores WHERE custom_domain = ? LIMIT 1', [customDomain]);
    if (existingDomain) {
      return jsonResponse({ error: `Custom domain "${customDomain}" is already assigned to /s/${existingDomain.slug}.` }, 409);
    }
  }

  const storeId = `store_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const adminPinHash = await hashPin(adminPin);

  await db.run(
    `INSERT INTO stores (id, slug, name, tagline, whatsapp, admin_pin, failed_attempts, locked_until, custom_domain, theme_color, plan_type, billing_interval, status)
     VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, 'model_a', 'lifetime', 'active')`,
    [storeId, slug, name, tagline, phoneCheck.normalized, adminPinHash, customDomain, themeColor]
  );

  return jsonResponse(
    {
      ok: true,
      store: {
        id: storeId,
        slug,
        name,
        tagline,
        whatsapp: phoneCheck.normalized,
        custom_domain: customDomain,
        theme_color: themeColor,
        accent_color: themeColor,
        storefront_path: `/s/${slug}`,
        admin_path: `/s/${slug}/admin`
      }
    },
    201
  );
}

async function handleVerifyStorePin(request, db, activeCustomDomain, isCustomDomain) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON body.' }, 400);
  }

  const slug = sanitizeSlug(body.slug || '');
  const domain = normalizeHostname(
    body.domain || request.headers.get('x-custom-domain') || (isCustomDomain ? activeCustomDomain : '')
  );
  const pin = String(body.pin || request.headers.get('x-admin-pin') || '').trim();

  const store = await resolveStore(db, { slug, domain: slug ? '' : domain });
  if (!store) return jsonResponse({ error: 'Store not found.' }, 404);

  const authCheck = await verifyStorePinWithLockout(db, store, pin);
  if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, authCheck.status);

  const activeCheck = await assertStoreActive(db, store);
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  const safeAccent = sanitizeAccentColor(store.theme_color, '#059669');
  return jsonResponse({
    ok: true,
    store: {
      id: store.id,
      slug: store.slug,
      name: store.name,
      tagline: store.tagline,
      whatsapp: store.whatsapp,
      custom_domain: store.custom_domain,
      theme_color: safeAccent,
      accent_color: safeAccent
    }
  });
}

async function handleUpdateStore(request, slugParam, db, activeCustomDomain, isCustomDomain) {
  const pin = String(request.headers.get('x-admin-pin') || '').trim();
  const store = await resolveStore(db, {
    slug: slugParam,
    domain: slugParam ? '' : (isCustomDomain ? activeCustomDomain : '')
  });
  if (!store) return jsonResponse({ error: 'Store not found.' }, 404);

  const authCheck = await verifyStorePinWithLockout(db, store, pin);
  if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, authCheck.status);

  const activeCheck = await assertStoreActive(db, store);
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON payload.' }, 400);
  }

  const nextName = body.name !== undefined ? String(body.name).trim() || store.name : store.name;
  const nextTagline = body.tagline !== undefined ? String(body.tagline).trim() : store.tagline;
  const reqColor = body.accent_color !== undefined ? body.accent_color : body.theme_color;
  const nextTheme = reqColor !== undefined
    ? sanitizeAccentColor(reqColor, sanitizeAccentColor(store.theme_color, '#059669'))
    : sanitizeAccentColor(store.theme_color, '#059669');

  let nextWhatsapp = store.whatsapp;
  if (body.whatsapp !== undefined) {
    const phoneCheck = normalizeNigerianPhone(String(body.whatsapp));
    if (!phoneCheck.valid) return jsonResponse({ error: phoneCheck.error }, 400);
    nextWhatsapp = phoneCheck.normalized;
  }

  let nextCustomDomain = store.custom_domain;
  if (body.custom_domain !== undefined) {
    nextCustomDomain = normalizeHostname(String(body.custom_domain || '')) || null;
  }

  await db.run(
    'UPDATE stores SET name = ?, tagline = ?, whatsapp = ?, theme_color = ?, custom_domain = ? WHERE id = ?',
    [nextName, nextTagline, nextWhatsapp, nextTheme, nextCustomDomain, store.id]
  );

  return jsonResponse({
    ok: true,
    store: {
      id: store.id,
      slug: store.slug,
      name: nextName,
      tagline: nextTagline,
      whatsapp: nextWhatsapp,
      theme_color: nextTheme,
      accent_color: nextTheme,
      custom_domain: nextCustomDomain
    }
  });
}

async function handleCreateProduct(request, db, r2, activeCustomDomain, isCustomDomain) {
  const headerPin = String(request.headers.get('x-admin-pin') || '').trim();
  let formData;
  try {
    formData = await request.formData();
  } catch (_) {
    return jsonResponse({ error: 'Expected multipart/form-data upload.' }, 400);
  }

  const formSlug = sanitizeSlug(String(formData.get('store_slug') || ''));
  const formDomain = normalizeHostname(
    String(formData.get('domain') || request.headers.get('x-custom-domain') || (isCustomDomain ? activeCustomDomain : ''))
  );
  const pin = headerPin || String(formData.get('pin') || '').trim();

  const store = await resolveStore(db, { slug: formSlug, domain: formSlug ? '' : formDomain });
  if (!store) return jsonResponse({ error: 'Target store could not be resolved.' }, 404);

  const authCheck = await verifyStorePinWithLockout(db, store, pin);
  if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, authCheck.status);

  const activeCheck = await assertStoreActive(db, store);
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  const countRow = await db.first('SELECT COUNT(*) AS total FROM products WHERE store_id = ?', [store.id]);
  if (Number(countRow && countRow.total ? countRow.total : 0) >= MAX_PRODUCTS_PER_STORE) {
    return jsonResponse(
      { error: `Store catalog limit reached (maximum ${MAX_PRODUCTS_PER_STORE} products per store).` },
      403
    );
  }

  const name = String(formData.get('name') || '').trim();
  const description = String(formData.get('description') || '').trim();
  const category = String(formData.get('category') || 'General').trim() || 'General';
  const rawPrice = String(formData.get('price_naira') || '').replace(/[^\d]/g, '');
  const priceNaira = parseInt(rawPrice, 10);
  const inStock = String(formData.get('in_stock') ?? '1') === '0' ? 0 : 1;
  const imageFile = formData.get('image');

  if (!name) return jsonResponse({ error: 'Product title is required.' }, 400);
  if (Number.isNaN(priceNaira) || priceNaira < 0) return jsonResponse({ error: 'Enter a valid whole-Naira price.' }, 400);
  if (!imageFile || typeof imageFile.arrayBuffer !== 'function' || imageFile.size === 0) {
    return jsonResponse({ error: 'A compressed WebP product photo is required.' }, 400);
  }
  if (imageFile.size > 1536 * 1024) {
    return jsonResponse({ error: 'Image file exceeds the 1.5MB safety ceiling.' }, 413);
  }

  const imageBytes = await imageFile.arrayBuffer();
  if (!hasValidWebpMagicBytes(imageBytes)) {
    return jsonResponse({ error: 'Invalid image format. Only genuine WebP files (RIFF/WEBP header) are accepted.' }, 415);
  }

  const productId = `prod_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const imageKey = `stores/${store.id}/${productId}.webp`;

  await r2.putObject(imageKey, imageBytes, 'image/webp');

  await db.run(
    'INSERT INTO products (id, store_id, name, description, price_naira, category, image_key, in_stock) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [productId, store.id, name, description, priceNaira, category, imageKey, inStock]
  );

  const imageUrl = r2.publicBaseUrl ? `${r2.publicBaseUrl}/${imageKey}` : `/media/${imageKey}`;
  return jsonResponse(
    {
      ok: true,
      product: {
        id: productId,
        store_id: store.id,
        name,
        description,
        price_naira: priceNaira,
        category,
        image_key: imageKey,
        image_url: imageUrl,
        in_stock: inStock
      }
    },
    201
  );
}

async function handleUpdateProduct(request, productId, db) {
  const pin = String(request.headers.get('x-admin-pin') || '').trim();
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const record = await db.first(
    `SELECT
      p.id, p.store_id, p.name, p.description, p.price_naira, p.category, p.image_key, p.in_stock,
      s.slug AS store_slug, s.admin_pin AS store_pin, s.failed_attempts AS store_failed_attempts,
      s.locked_until AS store_locked_until, s.status AS store_status, s.expires_at AS store_expires_at
     FROM products p
     JOIN stores s ON s.id = p.store_id
     WHERE p.id = ? LIMIT 1`,
    [productId]
  );
  if (!record) return jsonResponse({ error: 'Product not found.' }, 404);

  const authCheck = await verifyStorePinWithLockout(
    db,
    {
      id: record.store_id,
      admin_pin: record.store_pin,
      failed_attempts: record.store_failed_attempts,
      locked_until: record.store_locked_until
    },
    pin || String(body.pin || '').trim()
  );
  if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, authCheck.status);

  const activeCheck = await assertStoreActive(db, {
    id: record.store_id,
    slug: record.store_slug,
    status: record.store_status,
    expires_at: record.store_expires_at
  });
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  const nextInStock = body.in_stock !== undefined
    ? (Number(body.in_stock) === 1 || body.in_stock === true ? 1 : 0)
    : Number(record.in_stock);
  const nextName = body.name !== undefined ? String(body.name).trim() || record.name : record.name;
  const nextDesc = body.description !== undefined ? String(body.description).trim() : record.description;
  const nextCategory = body.category !== undefined ? String(body.category).trim() || 'General' : record.category;
  const nextPrice = body.price_naira !== undefined
    ? Math.max(0, parseInt(String(body.price_naira).replace(/[^\d]/g, ''), 10) || 0)
    : Number(record.price_naira);

  await db.run(
    'UPDATE products SET name = ?, description = ?, price_naira = ?, category = ?, in_stock = ? WHERE id = ?',
    [nextName, nextDesc, nextPrice, nextCategory, nextInStock, productId]
  );

  return jsonResponse({
    ok: true,
    product: {
      id: record.id,
      store_id: record.store_id,
      name: nextName,
      description: nextDesc,
      price_naira: nextPrice,
      category: nextCategory,
      image_key: record.image_key,
      image_url: `/media/${record.image_key}`,
      in_stock: nextInStock
    }
  });
}

async function handleDeleteProduct(request, productId, db, r2) {
  const pin = String(request.headers.get('x-admin-pin') || '').trim();
  const record = await db.first(
    `SELECT
      p.id, p.store_id, p.image_key,
      s.slug AS store_slug, s.admin_pin AS store_pin, s.failed_attempts AS store_failed_attempts,
      s.locked_until AS store_locked_until, s.status AS store_status, s.expires_at AS store_expires_at
     FROM products p
     JOIN stores s ON s.id = p.store_id
     WHERE p.id = ? LIMIT 1`,
    [productId]
  );
  if (!record) return jsonResponse({ error: 'Product not found.' }, 404);

  const authCheck = await verifyStorePinWithLockout(
    db,
    {
      id: record.store_id,
      admin_pin: record.store_pin,
      failed_attempts: record.store_failed_attempts,
      locked_until: record.store_locked_until
    },
    pin
  );
  if (!authCheck.ok) return jsonResponse({ error: authCheck.error }, authCheck.status);

  const activeCheck = await assertStoreActive(db, {
    id: record.store_id,
    slug: record.store_slug,
    status: record.store_status,
    expires_at: record.store_expires_at
  });
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  if (record.image_key && !String(record.image_key).startsWith('demo/') && r2.isConfigured) {
    try {
      await r2.deleteObject(record.image_key);
    } catch (err) {
      console.error('Failed to delete Cloudflare R2 object:', record.image_key, err);
    }
  }

  await db.run('DELETE FROM products WHERE id = ?', [productId]);

  return jsonResponse({
    ok: true,
    deleted_id: productId,
    removed_image_key: record.image_key
  });
}

async function handleCheckoutInit(request, db) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const name = String(body.name || '').trim();
  const slug = sanitizeSlug(body.slug || name);
  const tagline = String(body.tagline || '').trim();
  const email = String(body.email || '').trim().toLowerCase();
  const adminPin = String(body.admin_pin || '').trim();
  const themeColor = sanitizeAccentColor(body.accent_color || body.theme_color, '#059669');
  const customDomain = normalizeHostname(body.custom_domain || '') || null;

  if (!name) return jsonResponse({ error: 'Business name is required.' }, 400);
  if (!slug || slug.length < 2) return jsonResponse({ error: 'Choose a valid store link name (at least 2 characters).' }, 400);
  if (['create', 'start', 'admin', 'api', 'media', 'privacy', 'terms-of-service', 'terms-of-use', 'terms-and-conditions'].includes(slug)) {
    return jsonResponse({ error: `The store link "${slug}" is reserved. Please pick another.` }, 400);
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse({ error: 'A valid email address is required for your receipt.' }, 400);
  }
  if (!adminPin || adminPin.length < 4 || adminPin.length > 12) {
    return jsonResponse({ error: 'Choose a 4 to 12 character Admin PIN.' }, 400);
  }

  const phoneCheck = normalizeNigerianPhone(String(body.whatsapp || ''));
  if (!phoneCheck.valid) return jsonResponse({ error: phoneCheck.error }, 400);

  const pricing = calculateCheckoutPricing(body);
  const existingStore = await db.first('SELECT id, slug, status FROM stores WHERE slug = ? LIMIT 1', [slug]);
  if (existingStore && existingStore.status === 'active') {
    return jsonResponse({ error: `The store link "/s/${slug}" is already active.` }, 409);
  }

  if (customDomain) {
    const existingDomain = await db.first(
      'SELECT id, slug FROM stores WHERE custom_domain = ? AND slug != ? LIMIT 1',
      [customDomain, slug]
    );
    if (existingDomain) {
      return jsonResponse({ error: `The domain "${customDomain}" is already registered.` }, 409);
    }
  }

  const reference = `shoplink_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const adminPinHash = await hashPin(adminPin);
  let storeId;

  if (existingStore) {
    storeId = existingStore.id;
    await db.run(
      `UPDATE stores
       SET name = ?, tagline = ?, whatsapp = ?, admin_pin = ?, custom_domain = ?,
           theme_color = ?, plan_type = ?, billing_interval = ?, status = 'pending',
           addon_domain = ?, addon_notes = ?, paystack_reference = ?
       WHERE id = ?`,
      [
        name, tagline, phoneCheck.normalized, adminPinHash, customDomain,
        themeColor, pricing.planType, pricing.billingInterval,
        pricing.addonDomain, pricing.addonNotes, reference, storeId
      ]
    );
  } else {
    storeId = `store_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    await db.run(
      `INSERT INTO stores (
        id, slug, name, tagline, whatsapp, admin_pin, failed_attempts, locked_until,
        custom_domain, theme_color, plan_type, billing_interval, status, expires_at,
        addon_domain, addon_notes, paystack_reference
      ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, 'pending', NULL, ?, ?, ?)`,
      [
        storeId, slug, name, tagline, phoneCheck.normalized, adminPinHash,
        customDomain, themeColor, pricing.planType, pricing.billingInterval,
        pricing.addonDomain, pricing.addonNotes, reference
      ]
    );
  }

  // Manual Zenith Bank transfer mode (Paystack code preserved in comments below for future use)
  return jsonResponse({
    ok: true,
    payment_mode: 'bank_transfer',
    bank_details: {
      bank_name: 'Zenith Bank',
      account_number: '4217250634',
      account_name: 'Ovedhe Benjamin'
    },
    whatsapp_number: '2349139239161',
    reference,
    amount_naira: pricing.totalNaira,
    amount_kobo: pricing.amountKobo,
    line_items: pricing.lineItems,
    store: {
      id: storeId,
      slug,
      status: 'pending',
      plan_type: pricing.planType,
      billing_interval: pricing.billingInterval
    }
  });

  /*
  // Paystack transaction initialization (uncomment when PAYSTACK_SECRET_KEY is configured)
  const paystackSecret = getEnv('PAYSTACK_SECRET_KEY', '').trim();
  const origin = new URL(request.url).origin;
  const psRes = await fetch('https://api.paystack.co/transaction/initialize', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${paystackSecret}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      email,
      amount: pricing.amountKobo,
      currency: 'NGN',
      reference,
      callback_url: `${origin}/s/${encodeURIComponent(slug)}?payment=verifying`,
      metadata: { store_id: storeId, slug, plan_type: pricing.planType, billing_interval: pricing.billingInterval }
    })
  });
  const psData = await psRes.json();
  return jsonResponse({ ok: true, authorization_url: psData.data.authorization_url, reference });
  */
}

/*
// Paystack HMAC-SHA512 webhook handler (uncomment when Paystack is enabled)
async function handlePaystackWebhook(request, db) {
  const secretKey = getEnv('PAYSTACK_WEBHOOK_SECRET', '') || getEnv('PAYSTACK_SECRET_KEY', '');
  const signature = request.headers.get('x-paystack-signature') || '';
  const rawBody = await request.text();
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', encoder.encode(secretKey), { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
  const sigBuf = await crypto.subtle.sign('HMAC', key, encoder.encode(rawBody));
  const computedHex = Array.from(new Uint8Array(sigBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  if (!timingSafeEqualHex(computedHex, signature.trim().toLowerCase())) {
    return jsonResponse({ error: 'Invalid Paystack webhook signature.' }, 401);
  }
  const eventPayload = JSON.parse(rawBody);
  if (eventPayload.event !== 'charge.success') return jsonResponse({ ok: true });
  const tx = eventPayload.data || {};
  const meta = tx.metadata || {};
  const store = await db.first('SELECT * FROM stores WHERE id = ? OR paystack_reference = ? LIMIT 1', [meta.store_id || '', tx.reference || '']);
  if (!store) return jsonResponse({ error: 'Store not found.' }, 404);
  const nowSec = Math.floor(Date.now() / 1000);
  const planType = String(meta.plan_type || store.plan_type || 'model_a').toLowerCase();
  const interval = String(meta.billing_interval || store.billing_interval || 'lifetime').toLowerCase();
  let nextExpiresAt = null;
  if (planType === 'model_b') {
    const days = interval === 'quarterly' ? 90 : 30;
    const base = store.expires_at && Number(store.expires_at) > nowSec ? Number(store.expires_at) : nowSec;
    nextExpiresAt = base + days * 86400;
  }
  await db.run("UPDATE stores SET status = 'active', plan_type = ?, billing_interval = ?, expires_at = ? WHERE id = ?", [planType, interval, nextExpiresAt, store.id]);
  return jsonResponse({ ok: true, activated_store_id: store.id, expires_at: nextExpiresAt });
}
*/

// ============================================================================
// Main Netlify Function Entrypoint
// ============================================================================

export default async function handler(request) {
  const url = new URL(request.url);
  // Strip Netlify function mount prefix and collapse any duplicated /api or /media prefix
  let pathname = url.pathname.replace(/^\/\.netlify\/functions\/api(?=\/|$)/, '') || '/';
  pathname = pathname.replace(/^\/api\/api(?=\/|$)/, '/api');
  pathname = pathname.replace(/^\/media\/media(?=\/|$)/, '/media');
  pathname = pathname.replace(/\/+$/, '') || '/';
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return jsonResponse({ ok: true }, 204);
  }

  const r2 = createR2Client();

  try {
    // 1. Cloudflare R2 Media Streaming (/media/*)
    if (pathname.startsWith('/media/') && method === 'GET') {
      return await handleMediaRequest(pathname, r2);
    }

    const db = createTursoClient();
    await ensureDatabaseReady(db);

    const rawHost = request.headers.get('x-custom-domain') || request.headers.get('host') || url.hostname;
    const hostDomain = normalizeHostname(rawHost);
    const simulatedDomain = normalizeHostname(url.searchParams.get('domain') || '');
    const activeCustomDomain = simulatedDomain || (!isPlatformHostname(hostDomain) ? hostDomain : '');
    const isCustomDomain = Boolean(activeCustomDomain);

    // 2. API Routes
    if (pathname === '/api/checkout/init' && method === 'POST') {
      return await handleCheckoutInit(request, db);
    }

    // Paystack webhook paused until account documents are verified
    // if (pathname === '/api/webhooks/paystack' && method === 'POST') {
    //   return await handlePaystackWebhook(request, db);
    // }

    if (pathname === '/api/store-data' && method === 'GET') {
      return await handleGetStoreData(request, url, db, r2, activeCustomDomain || hostDomain, isCustomDomain);
    }

    if (pathname === '/api/stores' && method === 'GET') {
      return await handleListStores(db);
    }

    if (pathname === '/api/stores' && method === 'POST') {
      return await handleCreateStore(request, db);
    }

    if (pathname === '/api/store-auth' && method === 'POST') {
      return await handleVerifyStorePin(request, db, activeCustomDomain || hostDomain, isCustomDomain);
    }

    const verifySlugMatch = pathname.match(/^\/api\/store\/([a-zA-Z0-9_-]+)\/verify-pin$/);
    if (verifySlugMatch && method === 'POST') {
      return await handleVerifyStorePin(request, db, activeCustomDomain || hostDomain, isCustomDomain);
    }

    const updateStoreMatch = pathname.match(/^\/api\/stores\/([a-zA-Z0-9_-]+)$/);
    if (updateStoreMatch && method === 'PATCH') {
      return await handleUpdateStore(request, updateStoreMatch[1], db, activeCustomDomain || hostDomain, isCustomDomain);
    }

    if (pathname === '/api/products' && method === 'POST') {
      return await handleCreateProduct(request, db, r2, activeCustomDomain || hostDomain, isCustomDomain);
    }

    const productMatch = pathname.match(/^\/api\/products\/([a-zA-Z0-9_-]+)$/);
    if (productMatch && method === 'PATCH') {
      return await handleUpdateProduct(request, productMatch[1], db);
    }
    if (productMatch && method === 'DELETE') {
      return await handleDeleteProduct(request, productMatch[1], db, r2);
    }

    return jsonResponse({ error: `API route ${method} ${pathname} not found.` }, 404);
  } catch (err) {
    console.error('Netlify Function error:', err);
    return jsonResponse({ error: err.message || 'Internal server error.' }, 500);
  }
}
