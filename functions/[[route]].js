// Cloudflare Pages Catch-All Function: Multi-Tenant WhatsApp Storefront & Catalog SaaS
// Handles custom domain routing, /s/:slug routing, /media/* R2 streaming,
// caches.default edge caching with write invalidation, PIN auth, and D1 CRUD.

const PLATFORM_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0'
]);

const RESERVED_SLUGS = new Set([
  'create',
  'start',
  'admin',
  'api',
  'media',
  'stores',
  'products',
  'store-auth',
  'webhooks'
]);

const MAX_PRODUCTS_PER_STORE = 60;
const MAX_FAILED_PIN_ATTEMPTS = 5;
const PIN_LOCKOUT_SECONDS = 15 * 60;
const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;
const DEMO_PIN_SHA256 = '03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4';

let schemaInitialized = false;

/**
 * Validates a hex accent color against /^#[0-9a-fA-F]{6}$/ with a safe fallback.
 */
function sanitizeAccentColor(rawColor, fallback = '#0f766e') {
  const candidate = String(rawColor || '').trim();
  return HEX_COLOR_PATTERN.test(candidate) ? candidate : fallback;
}

/**
 * Hashes a merchant PIN using the Web Crypto API (SHA-256) and returns lowercase hex.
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
 * Computes authoritative checkout pricing in Naira and kobo on the server
 * for Model A, Model B, and optional Model C upsells.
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
    totalNaira += 25000;
    const emailPref = String(body.email_option || 'gmail_routing').trim() === 'zoho_mx'
      ? 'Zoho Mail / Dedicated MX+SPF+DKIM DNS setup'
      : 'Free Cloudflare Email Routing + Gmail Send mail as';
    lineItems.push({ label: 'Custom .com.ng Domain + Email Setup (1 Year)', amount_naira: 25000 });
    addonNotes.push(`Custom .com.ng domain (+25,000/yr, ${emailPref})`);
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
 * Verifies the Paystack x-paystack-signature header using HMAC-SHA512 via Web Crypto API.
 */
async function verifyPaystackSignature(rawBody, signatureHeader, secretKey) {
  if (!rawBody || !signatureHeader || !secretKey) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secretKey),
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign']
  );
  const signatureBuffer = await crypto.subtle.sign('HMAC', key, encoder.encode(rawBody));
  const computedHex = Array.from(new Uint8Array(signatureBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return timingSafeEqualHex(computedHex, String(signatureHeader).trim().toLowerCase());
}

/**
 * Enforces active, non-expired store status on merchant admin endpoints.
 * Persists expired status in D1 if expires_at has passed and returns a 402 renewal payload.
 */
async function assertStoreActive(db, store) {
  const nowSec = Math.floor(Date.now() / 1000);
  const rawStatus = String(store.status || 'active').toLowerCase();
  const expiresAt = store.expires_at ? Number(store.expires_at) : null;
  const isExpired = rawStatus === 'expired' || (expiresAt !== null && expiresAt > 0 && expiresAt < nowSec);

  if (isExpired) {
    if (rawStatus !== 'expired' && store.id) {
      await db.prepare("UPDATE stores SET status = 'expired' WHERE id = ?1").bind(store.id).run();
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
      error: 'Storefront payment is still pending. Complete checkout to unlock your merchant desk.'
    };
  }

  return { ok: true, status: 200, error: null };
}

/**
 * Verifies a merchant PIN against its SHA-256 hash in D1 and enforces a 15-minute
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
    return {
      ok: false,
      status: 401,
      error: 'Admin PIN is required.'
    };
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
      await db
        .prepare('UPDATE stores SET admin_pin = ?1, failed_attempts = 0, locked_until = 0 WHERE id = ?2')
        .bind(needsHashUpgrade ? candidateHash : storedHash, store.id)
        .run();
    }
    return { ok: true, status: 200, error: null };
  }

  const nextFailures = Number(store.failed_attempts || 0) + 1;
  if (nextFailures >= MAX_FAILED_PIN_ATTEMPTS) {
    const nextLockUntil = nowSec + PIN_LOCKOUT_SECONDS;
    await db
      .prepare('UPDATE stores SET failed_attempts = ?1, locked_until = ?2 WHERE id = ?3')
      .bind(nextFailures, nextLockUntil, store.id)
      .run();
    return {
      ok: false,
      status: 429,
      error: 'Account locked for 15 minutes after 5 failed PIN attempts.'
    };
  }

  await db
    .prepare('UPDATE stores SET failed_attempts = ?1, locked_until = 0 WHERE id = ?2')
    .bind(nextFailures, store.id)
    .run();

  const remaining = MAX_FAILED_PIN_ATTEMPTS - nextFailures;
  return {
    ok: false,
    status: 401,
    error: `Incorrect Admin PIN. ${remaining} attempt(s) remaining before a 15-minute lockout.`
  };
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
function isPlatformHostname(hostname, env) {
  if (!hostname) return true;
  if (PLATFORM_HOSTS.has(hostname)) return true;
  if (hostname.endsWith('.pages.dev') || hostname.endsWith('.workers.dev')) return true;
  const configuredPlatform = normalizeHostname(env.PLATFORM_DOMAIN || '');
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
 * Builds the canonical synthetic cache Request used with caches.default for a store's data.
 */
function getStoreCacheRequest(slug) {
  return new Request(`https://edge-cache.local/api/store-data/${encodeURIComponent(slug)}`, {
    method: 'GET'
  });
}

/**
 * Builds the canonical synthetic cache Request for an R2 media object.
 */
function getMediaCacheRequest(imageKey) {
  return new Request(`https://edge-cache.local/media/${encodeURIComponent(imageKey)}`, {
    method: 'GET'
  });
}

/**
 * Purges a store's cached JSON payload from Cloudflare's edge cache.
 */
async function invalidateStoreCache(slug) {
  if (!slug || typeof caches === 'undefined' || !caches.default) return;
  try {
    await caches.default.delete(getStoreCacheRequest(slug));
  } catch (_) {
    // Ignore cache delete errors in restricted local runtimes
  }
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

/**
 * Ensures tables and demo stores exist if the local D1 database starts uninitialized.
 */
async function ensureDatabaseReady(db) {
  if (schemaInitialized || !db) return;
  try {
    const check = await db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='stores'")
      .first();
    if (check && check.name === 'stores') {
      schemaInitialized = true;
      return;
    }

    await db.batch([
      db.prepare(`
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
          theme_color TEXT NOT NULL DEFAULT '#0f766e',
          plan_type TEXT NOT NULL DEFAULT 'model_a',
          billing_interval TEXT NOT NULL DEFAULT 'lifetime',
          status TEXT NOT NULL DEFAULT 'active',
          expires_at INTEGER,
          addon_domain INTEGER NOT NULL DEFAULT 0,
          addon_notes TEXT NOT NULL DEFAULT '',
          paystack_reference TEXT UNIQUE,
          created_at INTEGER NOT NULL DEFAULT (unixepoch())
        )
      `),
      db.prepare(`CREATE INDEX IF NOT EXISTS idx_stores_slug ON stores(slug)`),
      db.prepare(`CREATE INDEX IF NOT EXISTS idx_stores_custom_domain ON stores(custom_domain)`),
      db.prepare(`CREATE INDEX IF NOT EXISTS idx_stores_paystack_ref ON stores(paystack_reference)`),
      db.prepare(`
        CREATE TABLE IF NOT EXISTS products (
          id TEXT PRIMARY KEY,
          store_id TEXT NOT NULL,
          name TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          price_naira INTEGER NOT NULL CHECK (price_naira >= 0),
          category TEXT NOT NULL DEFAULT 'General',
          image_key TEXT NOT NULL,
          in_stock INTEGER NOT NULL DEFAULT 1 CHECK (in_stock IN (0, 1)),
          created_at INTEGER NOT NULL DEFAULT (unixepoch()),
          FOREIGN KEY (store_id) REFERENCES stores(id) ON DELETE CASCADE
        )
      `),
      db.prepare(`CREATE INDEX IF NOT EXISTS idx_products_store_stock ON products(store_id, in_stock, created_at DESC)`),
      db.prepare(`
        INSERT OR IGNORE INTO stores (id, slug, name, tagline, whatsapp, admin_pin, failed_attempts, locked_until, custom_domain, theme_color)
        VALUES
          ('store_ozoro_01', 'ozoro-bites', 'Ozoro Grill & Small Chops', 'Fresh shawarma, grilled catfish, and party platters near DSUST Campus Road, Ozoro', '2348031234501', '${DEMO_PIN_SHA256}', 0, 0, 'ozorobites.com.ng', '#0f766e'),
          ('store_ughelli_01', 'ughelli-glow', 'Ughelli Glow & Fabrics', 'Authentic lace, Ankara bundles, and skincare sets along Otovwodo Junction, Ughelli', '2348161234502', '${DEMO_PIN_SHA256}', 0, 0, 'ughelliglow.com.ng', '#047857'),
          ('store_warri_01', 'warri-tech', 'Effurun & Warri Gadget Hub', 'UK-used phones, fast power banks, and original accessories at Jakpa Road, Warri', '2349021234503', '${DEMO_PIN_SHA256}', 0, 0, 'warrigadgets.com.ng', '#0369a1')
      `),
      db.prepare(`
        INSERT OR IGNORE INTO products (id, store_id, name, description, price_naira, category, image_key, in_stock)
        VALUES
          ('prod_oz_1', 'store_ozoro_01', 'Double Sausage Beef Shawarma', 'Creamy garlic wrap with double sausage, spiced shredded beef, and crunchy cabbage', 3500, 'Shawarma', 'demo/shawarma', 1),
          ('prod_oz_2', 'store_ozoro_01', 'Small Chops Party Platter (30 pcs)', 'Samosa, spring rolls, gizdodo, puffed mosa, and peppered chicken bits', 14500, 'Platters', 'demo/platter', 1),
          ('prod_oz_3', 'store_ozoro_01', 'Charcoal Grilled Jumbo Catfish', 'Whole fresh point-and-kill catfish with roasted plantain (bole) and pepper sauce', 9500, 'Grills', 'demo/catfish', 0),
          ('prod_ug_1', 'store_ughelli_01', '6 Yards Super Wax Ankara Bundle', '100% cotton vibrant Dutch wax print for owambe and office styles', 22000, 'Fabrics', 'demo/ankara', 1),
          ('prod_ug_2', 'store_ughelli_01', 'Bridal Cord Lace Set (5 Yards)', 'Heavy embroidery cord lace in champagne gold and emerald green', 48000, 'Lace', 'demo/lace', 1),
          ('prod_wr_1', 'store_warri_01', '20,000mAh Fast Charge Power Bank', 'Dual USB-C PD 22.5W output, carries phone through 4 full charges', 18500, 'Power Banks', 'demo/powerbank', 1),
          ('prod_wr_2', 'store_warri_01', 'ANC Wireless Earbuds Pro', 'Deep bass, clear mic for WhatsApp calls, 28-hour battery case', 12000, 'Audio', 'demo/earbuds', 1)
      `)
    ]);
    schemaInitialized = true;
  } catch (err) {
    console.error('Database initialization check error:', err);
  }
}

/**
 * Generates crisp editorial SVG placeholder artwork for built-in demo items
 * so seeded stores in Ozoro, Ughelli, and Warri display rich product cards immediately.
 */
function renderDemoProductSvg(demoName) {
  const catalog = {
    shawarma: { title: 'DOUBLE BEEF SHAWARMA', sub: 'OZORO GRILL & SMALL CHOPS', bg: '#F4EFE6', accent: '#9A3412', ring: '#EA580C' },
    platter: { title: 'SMALL CHOPS PLATTER', sub: '30 PCS PARTY TRAY, OZORO', bg: '#F3EFEA', accent: '#78350F', ring: '#D97706' },
    catfish: { title: 'GRILLED JUMBO CATFISH', sub: 'CHARCOAL BOLE & PEPPER SAUCE', bg: '#EFECE6', accent: '#1E293B', ring: '#64748B' },
    ankara: { title: '6 YARDS SUPER WAX ANKARA', sub: 'OTOVWODO JUNCTION, UGHELLI', bg: '#ECFDF5', accent: '#065F46', ring: '#059669' },
    lace: { title: 'BRIDAL CORD LACE SET', sub: '5 YARDS CHAMPAGNE & EMERALD', bg: '#F5F3FF', accent: '#3730A3', ring: '#0F766E' },
    powerbank: { title: '20,000mAh PD POWER BANK', sub: '22.5W FAST CHARGE, WARRI', bg: '#F0F9FF', accent: '#075985', ring: '#0284C7' },
    earbuds: { title: 'ANC WIRELESS EARBUDS PRO', sub: 'JAKPA ROAD GADGET HUB, WARRI', bg: '#F8FAFC', accent: '#0F172A', ring: '#334155' }
  };
  const item = catalog[demoName] || {
    title: demoName.toUpperCase(),
    sub: 'DELTA CATALOG ARCHIVE',
    bg: '#F5F2EB',
    accent: '#141413',
    ring: '#0F766E'
  };

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 800" width="800" height="800">
    <rect width="800" height="800" fill="${item.bg}"/>
    <rect x="36" y="36" width="728" height="728" fill="none" stroke="${item.accent}" stroke-opacity="0.16" stroke-width="2"/>
    <circle cx="400" cy="340" r="150" fill="${item.ring}" fill-opacity="0.12" stroke="${item.accent}" stroke-width="2" stroke-opacity="0.25"/>
    <circle cx="400" cy="340" r="88" fill="${item.accent}" fill-opacity="0.08"/>
    <line x1="220" y1="340" x2="580" y2="340" stroke="${item.accent}" stroke-opacity="0.2" stroke-width="1.5"/>
    <line x1="400" y1="160" x2="400" y2="520" stroke="${item.accent}" stroke-opacity="0.2" stroke-width="1.5"/>
    <text x="400" y="595" text-anchor="middle" font-family="Georgia, serif" font-size="30" font-weight="700" fill="${item.accent}" letter-spacing="1.5">${item.title}</text>
    <text x="400" y="640" text-anchor="middle" font-family="sans-serif" font-size="17" font-weight="600" fill="${item.accent}" fill-opacity="0.65" letter-spacing="3">${item.sub}</text>
  </svg>`;
}

/**
 * Resolves a store row from D1 by slug or by custom domain.
 */
async function resolveStore(db, { slug, domain }) {
  if (slug) {
    const cleanSlug = sanitizeSlug(slug);
    if (!cleanSlug) return null;
    return await db
      .prepare('SELECT * FROM stores WHERE slug = ?1 LIMIT 1')
      .bind(cleanSlug)
      .first();
  }
  if (domain) {
    const cleanDomain = normalizeHostname(domain);
    if (!cleanDomain) return null;
    return await db
      .prepare('SELECT * FROM stores WHERE custom_domain = ?1 LIMIT 1')
      .bind(cleanDomain)
      .first();
  }
  return null;
}

/**
 * Serves an internal static HTML file from /public via Cloudflare Pages ASSETS binding.
 */
async function serveStaticHtml(context, assetPath) {
  const url = new URL(context.request.url);
  url.pathname = assetPath;
  if (context.env && context.env.ASSETS) {
    return await context.env.ASSETS.fetch(new Request(url.toString(), context.request));
  }
  return new Response(`Static asset ${assetPath} requires Cloudflare Pages ASSETS binding.`, {
    status: 500
  });
}

/**
 * Streams product images from R2 (or built-in demo SVGs) with edge caching via caches.default.
 */
async function handleMediaRequest(context, pathname) {
  const { env } = context;
  const rawKey = decodeURIComponent(pathname.replace(/^\/media\//, '')).replace(/^\/+/, '');
  if (!rawKey) {
    return jsonResponse({ error: 'Missing media object key.' }, 400);
  }

  if (rawKey.startsWith('demo/')) {
    const demoName = rawKey.slice('demo/'.length).replace(/\.webp$/i, '');
    const svg = renderDemoProductSvg(demoName);
    return new Response(svg, {
      status: 200,
      headers: {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'"
      }
    });
  }

  const cache = typeof caches !== 'undefined' && caches.default ? caches.default : null;
  const cacheReq = getMediaCacheRequest(rawKey);

  if (cache) {
    const cachedRes = await cache.match(cacheReq);
    if (cachedRes) {
      const headers = new Headers(cachedRes.headers);
      headers.set('X-Edge-Cache', 'HIT');
      headers.set('X-Content-Type-Options', 'nosniff');
      headers.set('Content-Security-Policy', "default-src 'none'");
      return new Response(cachedRes.body, { status: cachedRes.status, headers });
    }
  }

  if (!env.BUCKET) {
    return jsonResponse({ error: 'R2 BUCKET binding is not configured.' }, 500);
  }

  const object = await env.BUCKET.get(rawKey);
  if (!object) {
    return jsonResponse({ error: 'Product image not found in R2.' }, 404);
  }

  const headers = new Headers();
  headers.set('Content-Type', (object.httpMetadata && object.httpMetadata.contentType) || 'image/webp');
  headers.set('Cache-Control', 'public, max-age=31536000, immutable');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Content-Security-Policy', "default-src 'none'");
  if (object.httpEtag) {
    headers.set('ETag', object.httpEtag);
  }
  headers.set('X-Edge-Cache', 'MISS');

  const response = new Response(object.body, { status: 200, headers });

  if (cache) {
    const cacheCopy = response.clone();
    if (context.waitUntil) {
      context.waitUntil(cache.put(cacheReq, cacheCopy));
    } else {
      await cache.put(cacheReq, cacheCopy);
    }
  }

  return response;
}

/**
 * Handles GET /api/store-data with caches.default edge caching and ?fresh=1 cache bypass for vendor admin.
 */
async function handleGetStoreData(context, url, hostDomain, isCustomDomain) {
  const { env } = context;
  const requestedSlug = sanitizeSlug(url.searchParams.get('slug') || '');
  const requestedDomain = normalizeHostname(
    url.searchParams.get('domain') ||
    context.request.headers.get('x-custom-domain') ||
    (isCustomDomain ? hostDomain : '')
  );
  const bypassCache = url.searchParams.get('fresh') === '1';
  const cache = typeof caches !== 'undefined' && caches.default ? caches.default : null;

  if (requestedSlug && !bypassCache && cache) {
    const cached = await cache.match(getStoreCacheRequest(requestedSlug));
    if (cached) {
      const headers = new Headers(cached.headers);
      headers.set('X-Edge-Cache', 'HIT');
      return new Response(cached.body, { status: cached.status, headers });
    }
  }

  const store = await resolveStore(env.DB, {
    slug: requestedSlug,
    domain: requestedSlug ? '' : requestedDomain
  });

  if (!store) {
    return jsonResponse(
      {
        error: 'Storefront not found.',
        slug: requestedSlug || null,
        domain: requestedDomain || null
      },
      404
    );
  }

  if (!requestedSlug && !bypassCache && cache) {
    const cached = await cache.match(getStoreCacheRequest(store.slug));
    if (cached) {
      const headers = new Headers(cached.headers);
      headers.set('X-Edge-Cache', 'HIT');
      return new Response(cached.body, { status: cached.status, headers });
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = store.expires_at ? Number(store.expires_at) : null;
  let effectiveStatus = String(store.status || 'active').toLowerCase();
  const isExpired = effectiveStatus === 'expired' || (expiresAt !== null && expiresAt > 0 && expiresAt < nowSec);

  if (isExpired && effectiveStatus !== 'expired') {
    effectiveStatus = 'expired';
    await env.DB
      .prepare("UPDATE stores SET status = 'expired' WHERE id = ?1")
      .bind(store.id)
      .run();
  }

  const isPending = effectiveStatus === 'pending';
  let products = [];

  if ((!isExpired && !isPending) || bypassCache) {
    const productRows = await env.DB
      .prepare(
        'SELECT id, store_id, name, description, price_naira, category, image_key, in_stock, created_at FROM products WHERE store_id = ?1 ORDER BY created_at DESC, id DESC'
      )
      .bind(store.id)
      .all();

    products = (productRows && productRows.results ? productRows.results : []).map((p) => ({
      ...p,
      price_naira: Number(p.price_naira || 0),
      in_stock: Number(p.in_stock) === 1 ? 1 : 0,
      image_url: `/media/${p.image_key}`
    }));
  }

  const safeAccent = sanitizeAccentColor(store.theme_color, '#0f766e');
  const publicStore = {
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
  };

  const payload = {
    store: publicStore,
    products,
    subscription_expired: isExpired,
    subscription_pending: isPending,
    cached_at: new Date().toISOString()
  };

  const shouldCache = !bypassCache && !isPending && !isExpired;
  const response = jsonResponse(payload, 200, {
    'Cache-Control': shouldCache
      ? 'public, s-maxage=300, stale-while-revalidate=60'
      : 'no-store, no-cache, must-revalidate',
    'X-Edge-Cache': shouldCache ? 'MISS' : 'BYPASS'
  });

  if (shouldCache && cache) {
    const cacheCopy = response.clone();
    if (context.waitUntil) {
      context.waitUntil(cache.put(getStoreCacheRequest(store.slug), cacheCopy));
    } else {
      await cache.put(getStoreCacheRequest(store.slug), cacheCopy);
    }
  }

  return response;
}

/**
 * Lists non-sensitive public store directory entries (GET /api/stores).
 */
async function handleListStores(env) {
  const rows = await env.DB
    .prepare(`
      SELECT
        s.id,
        s.slug,
        s.name,
        s.tagline,
        s.theme_color,
        s.created_at,
        COUNT(p.id) AS product_count,
        SUM(CASE WHEN p.in_stock = 1 THEN 1 ELSE 0 END) AS active_count
      FROM stores s
      LEFT JOIN products p ON p.store_id = s.id
      WHERE s.status = 'active'
      GROUP BY s.id
      ORDER BY s.created_at DESC
    `)
    .all();

  return jsonResponse({
    stores: (rows && rows.results) || []
  });
}

/**
 * Provisions a new vendor storefront (POST /api/stores), protected by MASTER_SECRET.
 */
async function handleCreateStore(context) {
  const { request, env } = context;
  const expectedSecret = String(env.MASTER_SECRET || '').trim();
  if (!expectedSecret) {
    return jsonResponse({ error: 'Server MASTER_SECRET is not configured.' }, 500);
  }

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const providedSecret = (
    request.headers.get('x-master-secret') ||
    body.master_secret ||
    ''
  ).trim();

  if (!providedSecret || !timingSafeEqualHex(
    await hashPin(providedSecret),
    await hashPin(expectedSecret)
  )) {
    return jsonResponse(
      { error: 'Invalid MASTER_SECRET. Access restricted to platform operators.' },
      401
    );
  }

  const name = String(body.name || '').trim();
  const slug = sanitizeSlug(body.slug || name);
  const tagline = String(body.tagline || '').trim();
  const adminPin = String(body.admin_pin || '').trim();
  const themeColor = sanitizeAccentColor(body.accent_color || body.theme_color, '#0f766e');
  const rawDomain = normalizeHostname(body.custom_domain || '');
  const customDomain = rawDomain || null;

  if (!name) {
    return jsonResponse({ error: 'Store name is required.' }, 400);
  }
  if (!slug || slug.length < 2) {
    return jsonResponse({ error: 'A valid URL slug (at least 2 characters) is required.' }, 400);
  }
  if (RESERVED_SLUGS.has(slug)) {
    return jsonResponse({ error: `The slug "${slug}" is reserved by the platform.` }, 400);
  }
  if (!adminPin || adminPin.length < 4 || adminPin.length > 12) {
    return jsonResponse({ error: 'Admin PIN must be between 4 and 12 characters.' }, 400);
  }

  const phoneCheck = normalizeNigerianPhone(String(body.whatsapp || ''));
  if (!phoneCheck.valid) {
    return jsonResponse({ error: phoneCheck.error }, 400);
  }

  const existingSlug = await env.DB
    .prepare('SELECT id FROM stores WHERE slug = ?1 LIMIT 1')
    .bind(slug)
    .first();
  if (existingSlug) {
    return jsonResponse({ error: `Store slug "${slug}" is already taken.` }, 409);
  }

  if (customDomain) {
    const existingDomain = await env.DB
      .prepare('SELECT id, slug FROM stores WHERE custom_domain = ?1 LIMIT 1')
      .bind(customDomain)
      .first();
    if (existingDomain) {
      return jsonResponse(
        { error: `Custom domain "${customDomain}" is already assigned to /s/${existingDomain.slug}.` },
        409
      );
    }
  }

  const storeId = `store_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const adminPinHash = await hashPin(adminPin);
  await env.DB
    .prepare(`
      INSERT INTO stores (id, slug, name, tagline, whatsapp, admin_pin, failed_attempts, locked_until, custom_domain, theme_color)
      VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8)
    `)
    .bind(storeId, slug, name, tagline, phoneCheck.normalized, adminPinHash, customDomain, themeColor)
    .run();

  await invalidateStoreCache(slug);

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

/**
 * Verifies a merchant's Admin PIN with SHA-256 and 15-minute lockout after 5 failures (POST /api/store-auth).
 */
async function handleVerifyStorePin(context, hostDomain, isCustomDomain) {
  const { request, env } = context;
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON body.' }, 400);
  }

  const slug = sanitizeSlug(body.slug || '');
  const domain = normalizeHostname(
    body.domain ||
    request.headers.get('x-custom-domain') ||
    (isCustomDomain ? hostDomain : '')
  );
  const pin = String(body.pin || request.headers.get('x-admin-pin') || '').trim();

  const store = await resolveStore(env.DB, { slug, domain: slug ? '' : domain });
  if (!store) {
    return jsonResponse({ error: 'Store not found.' }, 404);
  }

  const authCheck = await verifyStorePinWithLockout(env.DB, store, pin);
  if (!authCheck.ok) {
    return jsonResponse({ error: authCheck.error }, authCheck.status);
  }

  const activeCheck = await assertStoreActive(env.DB, store);
  if (!activeCheck.ok) {
    return jsonResponse(
      {
        error: activeCheck.error,
        renewal_required: true,
        renew_url: activeCheck.renew_url
      },
      activeCheck.status
    );
  }

  const safeAccent = sanitizeAccentColor(store.theme_color, '#0f766e');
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

/**
 * Updates store settings such as tagline, WhatsApp number, or theme color (PATCH /api/stores/:slug).
 */
async function handleUpdateStore(context, slugParam, hostDomain, isCustomDomain) {
  const { request, env } = context;
  const pin = String(request.headers.get('x-admin-pin') || '').trim();
  const store = await resolveStore(env.DB, {
    slug: slugParam,
    domain: slugParam ? '' : (isCustomDomain ? hostDomain : '')
  });

  if (!store) {
    return jsonResponse({ error: 'Store not found.' }, 404);
  }

  const authCheck = await verifyStorePinWithLockout(env.DB, store, pin);
  if (!authCheck.ok) {
    return jsonResponse({ error: authCheck.error }, authCheck.status);
  }

  const activeCheck = await assertStoreActive(env.DB, store);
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

  const nextName = body.name !== undefined ? String(body.name).trim() : store.name;
  const nextTagline = body.tagline !== undefined ? String(body.tagline).trim() : store.tagline;
  const requestedColor = body.accent_color !== undefined ? body.accent_color : body.theme_color;
  const nextTheme = requestedColor !== undefined
    ? sanitizeAccentColor(requestedColor, sanitizeAccentColor(store.theme_color, '#0f766e'))
    : sanitizeAccentColor(store.theme_color, '#0f766e');

  let nextWhatsapp = store.whatsapp;
  if (body.whatsapp !== undefined) {
    const phoneCheck = normalizeNigerianPhone(String(body.whatsapp));
    if (!phoneCheck.valid) {
      return jsonResponse({ error: phoneCheck.error }, 400);
    }
    nextWhatsapp = phoneCheck.normalized;
  }

  let nextCustomDomain = store.custom_domain;
  if (body.custom_domain !== undefined) {
    const cleaned = normalizeHostname(String(body.custom_domain || ''));
    nextCustomDomain = cleaned || null;
  }

  await env.DB
    .prepare(`
      UPDATE stores
      SET name = ?1, tagline = ?2, whatsapp = ?3, theme_color = ?4, custom_domain = ?5
      WHERE id = ?6
    `)
    .bind(nextName, nextTagline, nextWhatsapp, nextTheme, nextCustomDomain, store.id)
    .run();

  await invalidateStoreCache(store.slug);

  return jsonResponse({
    ok: true,
    store: {
      id: store.id,
      slug: store.slug,
      name: nextName,
      tagline: nextTagline,
      whatsapp: nextWhatsapp,
      theme_color: nextTheme,
      custom_domain: nextCustomDomain
    }
  });
}

/**
 * Creates a new product with client-compressed WebP image upload to R2 (POST /api/products).
 */
async function handleCreateProduct(context, hostDomain, isCustomDomain) {
  const { request, env } = context;
  const headerPin = String(request.headers.get('x-admin-pin') || '').trim();

  let formData;
  try {
    formData = await request.formData();
  } catch (_) {
    return jsonResponse({ error: 'Expected multipart/form-data upload.' }, 400);
  }

  const formSlug = sanitizeSlug(String(formData.get('store_slug') || ''));
  const formDomain = normalizeHostname(
    String(formData.get('domain') || request.headers.get('x-custom-domain') || (isCustomDomain ? hostDomain : ''))
  );
  const pin = headerPin || String(formData.get('pin') || '').trim();

  const store = await resolveStore(env.DB, {
    slug: formSlug,
    domain: formSlug ? '' : formDomain
  });

  if (!store) {
    return jsonResponse({ error: 'Target store could not be resolved.' }, 404);
  }

  const authCheck = await verifyStorePinWithLockout(env.DB, store, pin);
  if (!authCheck.ok) {
    return jsonResponse({ error: authCheck.error }, authCheck.status);
  }

  const activeCheck = await assertStoreActive(env.DB, store);
  if (!activeCheck.ok) {
    return jsonResponse(
      { error: activeCheck.error, renewal_required: true, renew_url: activeCheck.renew_url },
      activeCheck.status
    );
  }

  const countRow = await env.DB
    .prepare('SELECT COUNT(*) AS total FROM products WHERE store_id = ?1')
    .bind(store.id)
    .first();
  if (Number(countRow && countRow.total ? countRow.total : 0) >= MAX_PRODUCTS_PER_STORE) {
    return jsonResponse(
      {
        error: `Store catalog limit reached (maximum ${MAX_PRODUCTS_PER_STORE} products per store). Delete an older item before adding another.`
      },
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

  if (!name) {
    return jsonResponse({ error: 'Product title is required.' }, 400);
  }
  if (Number.isNaN(priceNaira) || priceNaira < 0) {
    return jsonResponse({ error: 'Enter a valid whole-Naira price.' }, 400);
  }
  if (!imageFile || typeof imageFile.arrayBuffer !== 'function' || imageFile.size === 0) {
    return jsonResponse({ error: 'A compressed WebP product photo is required.' }, 400);
  }
  if (imageFile.size > 1536 * 1024) {
    return jsonResponse(
      { error: 'Image file exceeds the 1.5MB safety ceiling. Please allow browser WebP compression.' },
      413
    );
  }

  const imageBytes = await imageFile.arrayBuffer();
  if (!hasValidWebpMagicBytes(imageBytes)) {
    return jsonResponse(
      { error: 'Invalid image format. Only genuine WebP files (RIFF/WEBP header) are accepted.' },
      415
    );
  }

  const productId = `prod_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const imageKey = `stores/${store.id}/${productId}.webp`;

  if (!env.BUCKET) {
    return jsonResponse({ error: 'R2 BUCKET binding is not available.' }, 500);
  }

  await env.BUCKET.put(imageKey, imageBytes, {
    httpMetadata: {
      contentType: 'image/webp',
      cacheControl: 'public, max-age=31536000, immutable'
    }
  });

  await env.DB
    .prepare(`
      INSERT INTO products (id, store_id, name, description, price_naira, category, image_key, in_stock)
      VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
    `)
    .bind(productId, store.id, name, description, priceNaira, category, imageKey, inStock)
    .run();

  await invalidateStoreCache(store.slug);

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
        image_url: `/media/${imageKey}`,
        in_stock: inStock
      }
    },
    201
  );
}

/**
 * Updates product stock status or details (PATCH /api/products/:id) and purges store cache.
 */
async function handleUpdateProduct(context, productId) {
  const { request, env } = context;
  const pin = String(request.headers.get('x-admin-pin') || '').trim();

  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const record = await env.DB
    .prepare(`
      SELECT
        p.id, p.store_id, p.name, p.description, p.price_naira, p.category, p.image_key, p.in_stock,
        s.slug AS store_slug, s.admin_pin AS store_pin, s.failed_attempts AS store_failed_attempts,
        s.locked_until AS store_locked_until, s.status AS store_status, s.expires_at AS store_expires_at
      FROM products p
      JOIN stores s ON s.id = p.store_id
      WHERE p.id = ?1
      LIMIT 1
    `)
    .bind(productId)
    .first();

  if (!record) {
    return jsonResponse({ error: 'Product not found.' }, 404);
  }

  const effectivePin = pin || String(body.pin || '').trim();
  const authCheck = await verifyStorePinWithLockout(
    env.DB,
    {
      id: record.store_id,
      admin_pin: record.store_pin,
      failed_attempts: record.store_failed_attempts,
      locked_until: record.store_locked_until
    },
    effectivePin
  );
  if (!authCheck.ok) {
    return jsonResponse({ error: authCheck.error }, authCheck.status);
  }

  const activeCheck = await assertStoreActive(env.DB, {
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

  const nextInStock =
    body.in_stock !== undefined
      ? (Number(body.in_stock) === 1 || body.in_stock === true ? 1 : 0)
      : Number(record.in_stock);
  const nextName = body.name !== undefined ? String(body.name).trim() || record.name : record.name;
  const nextDesc =
    body.description !== undefined ? String(body.description).trim() : record.description;
  const nextCategory =
    body.category !== undefined ? String(body.category).trim() || 'General' : record.category;
  const nextPrice =
    body.price_naira !== undefined
      ? Math.max(0, parseInt(String(body.price_naira).replace(/[^\d]/g, ''), 10) || 0)
      : Number(record.price_naira);

  await env.DB
    .prepare(`
      UPDATE products
      SET name = ?1, description = ?2, price_naira = ?3, category = ?4, in_stock = ?5
      WHERE id = ?6
    `)
    .bind(nextName, nextDesc, nextPrice, nextCategory, nextInStock, productId)
    .run();

  await invalidateStoreCache(record.store_slug);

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

/**
 * Deletes a product from D1, removes its WebP object from R2, and purges both caches (DELETE /api/products/:id).
 */
async function handleDeleteProduct(context, productId) {
  const { request, env } = context;
  const pin = String(request.headers.get('x-admin-pin') || '').trim();

  const record = await env.DB
    .prepare(`
      SELECT
        p.id, p.store_id, p.image_key,
        s.slug AS store_slug, s.admin_pin AS store_pin, s.failed_attempts AS store_failed_attempts,
        s.locked_until AS store_locked_until, s.status AS store_status, s.expires_at AS store_expires_at
      FROM products p
      JOIN stores s ON s.id = p.store_id
      WHERE p.id = ?1
      LIMIT 1
    `)
    .bind(productId)
    .first();

  if (!record) {
    return jsonResponse({ error: 'Product not found.' }, 404);
  }

  const authCheck = await verifyStorePinWithLockout(
    env.DB,
    {
      id: record.store_id,
      admin_pin: record.store_pin,
      failed_attempts: record.store_failed_attempts,
      locked_until: record.store_locked_until
    },
    pin
  );
  if (!authCheck.ok) {
    return jsonResponse({ error: authCheck.error }, authCheck.status);
  }

  const activeCheck = await assertStoreActive(env.DB, {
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

  if (record.image_key && !record.image_key.startsWith('demo/') && env.BUCKET) {
    try {
      await env.BUCKET.delete(record.image_key);
    } catch (err) {
      console.error('Failed to delete R2 object:', record.image_key, err);
    }
  }

  if (record.image_key && typeof caches !== 'undefined' && caches.default) {
    try {
      await caches.default.delete(getMediaCacheRequest(record.image_key));
    } catch (_) {
      // Ignore cache delete errors in local environment
    }
  }

  await env.DB.prepare('DELETE FROM products WHERE id = ?1').bind(productId).run();
  await invalidateStoreCache(record.store_slug);

  return jsonResponse({
    ok: true,
    deleted_id: productId,
    removed_image_key: record.image_key
  });
}

/**
 * Initializes self-service storefront checkout (POST /api/checkout/init):
 * computes the total in kobo on the server, creates or renews a store in D1,
 * and initializes a Paystack transaction with PAYSTACK_SECRET_KEY.
 */
async function handleCheckoutInit(context) {
  const { request, env } = context;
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
  const rawCustomDomain = normalizeHostname(body.custom_domain || '');
  const customDomain = rawCustomDomain || null;

  if (!name) {
    return jsonResponse({ error: 'Business name is required.' }, 400);
  }
  if (!slug || slug.length < 2) {
    return jsonResponse({ error: 'Choose a valid store link name (at least 2 characters).' }, 400);
  }
  if (RESERVED_SLUGS.has(slug)) {
    return jsonResponse({ error: `The store link "${slug}" is reserved. Please pick another.` }, 400);
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse({ error: 'A valid email address is required for your payment receipt.' }, 400);
  }
  if (!adminPin || adminPin.length < 4 || adminPin.length > 12) {
    return jsonResponse({ error: 'Choose a 4 to 12 character Admin PIN for your phone dashboard.' }, 400);
  }

  const phoneCheck = normalizeNigerianPhone(String(body.whatsapp || ''));
  if (!phoneCheck.valid) {
    return jsonResponse({ error: phoneCheck.error }, 400);
  }

  const pricing = calculateCheckoutPricing(body);

  const existingStore = await env.DB
    .prepare('SELECT * FROM stores WHERE slug = ?1 LIMIT 1')
    .bind(slug)
    .first();

  if (existingStore && existingStore.status === 'active') {
    const nowSec = Math.floor(Date.now() / 1000);
    const notExpired = !existingStore.expires_at || Number(existingStore.expires_at) > nowSec;
    if (notExpired) {
      return jsonResponse(
        { error: `The store link "/s/${slug}" is already active. Choose another link name.` },
        409
      );
    }
  }

  if (customDomain) {
    const existingDomain = await env.DB
      .prepare('SELECT id, slug FROM stores WHERE custom_domain = ?1 AND slug != ?2 LIMIT 1')
      .bind(customDomain, slug)
      .first();
    if (existingDomain) {
      return jsonResponse(
        { error: `The domain "${customDomain}" is already registered to another store.` },
        409
      );
    }
  }

  const reference = `shoplink_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const adminPinHash = await hashPin(adminPin);
  let storeId;

  if (existingStore) {
    const pinCheck = await verifyStorePinWithLockout(env.DB, existingStore, adminPin);
    if (!pinCheck.ok) {
      return jsonResponse({ error: pinCheck.error }, pinCheck.status);
    }

    storeId = existingStore.id;
    await env.DB
      .prepare(`
        UPDATE stores
        SET name = ?1, tagline = ?2, whatsapp = ?3, admin_pin = ?4, custom_domain = ?5,
            theme_color = ?6, plan_type = ?7, billing_interval = ?8, status = 'pending',
            addon_domain = ?9, addon_notes = ?10, paystack_reference = ?11
        WHERE id = ?12
      `)
      .bind(
        name,
        tagline,
        phoneCheck.normalized,
        adminPinHash,
        customDomain,
        themeColor,
        pricing.planType,
        pricing.billingInterval,
        pricing.addonDomain,
        pricing.addonNotes,
        reference,
        storeId
      )
      .run();
  } else {
    storeId = `store_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    await env.DB
      .prepare(`
        INSERT INTO stores (
          id, slug, name, tagline, whatsapp, admin_pin, failed_attempts, locked_until,
          custom_domain, theme_color, plan_type, billing_interval, status, expires_at,
          addon_domain, addon_notes, paystack_reference
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?9, ?10, 'pending', NULL, ?11, ?12, ?13)
      `)
      .bind(
        storeId,
        slug,
        name,
        tagline,
        phoneCheck.normalized,
        adminPinHash,
        customDomain,
        themeColor,
        pricing.planType,
        pricing.billingInterval,
        pricing.addonDomain,
        pricing.addonNotes,
        reference
      )
      .run();
  }

  await invalidateStoreCache(slug);

  // Manual Bank Transfer Mode (Paystack integration commented out until documents are ready)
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
  // Paystack checkout initialization (uncomment once Paystack account is verified)
  const paystackSecret = String(env.PAYSTACK_SECRET_KEY || '').trim();
  if (!paystackSecret || paystackSecret.includes('replace_with_your')) {
    return jsonResponse(
      {
        error: 'Paystack secret key is not configured on the server yet. Please set PAYSTACK_SECRET_KEY.',
        pending_store_id: storeId,
        reference,
        amount_naira: pricing.totalNaira,
        amount_kobo: pricing.amountKobo
      },
      503
    );
  }

  const origin = new URL(request.url).origin;
  const paystackPayload = {
    email,
    amount: pricing.amountKobo,
    currency: 'NGN',
    reference,
    callback_url: `${origin}/s/${encodeURIComponent(slug)}?payment=verifying`,
    metadata: {
      store_id: storeId,
      slug,
      plan_type: pricing.planType,
      billing_interval: pricing.billingInterval,
      addon_domain: pricing.addonDomain,
      addon_notes: pricing.addonNotes
    }
  };

  let paystackRes;
  let paystackData;
  try {
    paystackRes = await fetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${paystackSecret}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(paystackPayload)
    });
    paystackData = await paystackRes.json();
  } catch (err) {
    return jsonResponse({ error: 'Could not connect to Paystack right now. Please try again.' }, 502);
  }

  if (!paystackRes.ok || !paystackData || !paystackData.status || !paystackData.data) {
    return jsonResponse(
      { error: (paystackData && paystackData.message) || 'Paystack could not initialize checkout.' },
      502
    );
  }

  return jsonResponse({
    ok: true,
    authorization_url: paystackData.data.authorization_url,
    access_code: paystackData.data.access_code,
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
  */
}

/**
 * Handles Paystack webhook events (POST /api/webhooks/paystack):
 * verifies x-paystack-signature using HMAC-SHA512 via Web Crypto, activates
 * the store on charge.success, sets expires_at for Model B plans, and purges cache.
 */
async function handlePaystackWebhook(context) {
  const { request, env } = context;
  const secretKey = String(env.PAYSTACK_WEBHOOK_SECRET || env.PAYSTACK_SECRET_KEY || '').trim();
  const signature = request.headers.get('x-paystack-signature') || '';
  const rawBody = await request.text();

  const isValid = await verifyPaystackSignature(rawBody, signature, secretKey);
  if (!isValid) {
    return jsonResponse({ error: 'Invalid Paystack webhook signature.' }, 401);
  }

  let eventPayload;
  try {
    eventPayload = JSON.parse(rawBody);
  } catch (_) {
    return jsonResponse({ error: 'Malformed webhook JSON payload.' }, 400);
  }

  if (eventPayload.event !== 'charge.success') {
    return jsonResponse({ ok: true, ignored_event: eventPayload.event || 'unknown' }, 200);
  }

  const txData = eventPayload.data || {};
  const reference = String(txData.reference || '').trim();
  const meta = txData.metadata || {};
  const metaStoreId = String(meta.store_id || '').trim();

  let store = null;
  if (metaStoreId) {
    store = await env.DB
      .prepare('SELECT * FROM stores WHERE id = ?1 LIMIT 1')
      .bind(metaStoreId)
      .first();
  }
  if (!store && reference) {
    store = await env.DB
      .prepare('SELECT * FROM stores WHERE paystack_reference = ?1 LIMIT 1')
      .bind(reference)
      .first();
  }

  if (!store) {
    return jsonResponse({ error: 'No matching store found for Paystack transaction.' }, 404);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const planType = String(meta.plan_type || store.plan_type || 'model_a').toLowerCase();
  const interval = String(meta.billing_interval || store.billing_interval || 'lifetime').toLowerCase();

  let nextExpiresAt = null;
  if (planType === 'model_b') {
    const durationDays = interval === 'quarterly' ? 90 : 30;
    const baseTime = store.expires_at && Number(store.expires_at) > nowSec
      ? Number(store.expires_at)
      : nowSec;
    nextExpiresAt = baseTime + durationDays * 86400;
  }

  await env.DB
    .prepare(`
      UPDATE stores
      SET status = 'active', plan_type = ?1, billing_interval = ?2, expires_at = ?3
      WHERE id = ?4
    `)
    .bind(planType, interval, nextExpiresAt, store.id)
    .run();

  await invalidateStoreCache(store.slug);

  return jsonResponse({
    ok: true,
    activated_store_id: store.id,
    slug: store.slug,
    status: 'active',
    expires_at: nextExpiresAt
  });
}

/**
 * Main Cloudflare Pages Function Entrypoint
 */
export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return jsonResponse({ ok: true }, 204);
  }

  await ensureDatabaseReady(env.DB);

  const rawHost = request.headers.get('x-custom-domain') || request.headers.get('Host') || url.hostname;
  const hostDomain = normalizeHostname(rawHost);
  const simulatedDomain = normalizeHostname(url.searchParams.get('domain') || '');
  const activeCustomDomain = simulatedDomain || (!isPlatformHostname(hostDomain, env) ? hostDomain : '');
  const isCustomDomain = Boolean(activeCustomDomain);

  // 1. Edge Media Streaming (/media/*)
  if (pathname.startsWith('/media/') && method === 'GET') {
    return await handleMediaRequest(context, pathname);
  }

  // 2. API Endpoints (/api/*)
  if (pathname === '/api/checkout/init' && method === 'POST') {
    return await handleCheckoutInit(context);
  }

  // Paystack webhook paused until Paystack account documents are verified
  // if (pathname === '/api/webhooks/paystack' && method === 'POST') {
  //   return await handlePaystackWebhook(context);
  // }

  if (pathname === '/api/store-data' && method === 'GET') {
    return await handleGetStoreData(context, url, activeCustomDomain || hostDomain, isCustomDomain);
  }

  if (pathname === '/api/stores' && method === 'GET') {
    return await handleListStores(env);
  }

  if (pathname === '/api/stores' && method === 'POST') {
    return await handleCreateStore(context);
  }

  if (pathname === '/api/store-auth' && method === 'POST') {
    return await handleVerifyStorePin(context, activeCustomDomain || hostDomain, isCustomDomain);
  }

  const verifySlugMatch = pathname.match(/^\/api\/store\/([a-zA-Z0-9_-]+)\/verify-pin$/);
  if (verifySlugMatch && method === 'POST') {
    return await handleVerifyStorePin(context, activeCustomDomain || hostDomain, isCustomDomain);
  }

  const updateStoreMatch = pathname.match(/^\/api\/stores\/([a-zA-Z0-9_-]+)$/);
  if (updateStoreMatch && method === 'PATCH') {
    return await handleUpdateStore(context, updateStoreMatch[1], activeCustomDomain || hostDomain, isCustomDomain);
  }

  if (pathname === '/api/products' && method === 'POST') {
    return await handleCreateProduct(context, activeCustomDomain || hostDomain, isCustomDomain);
  }

  const productMatch = pathname.match(/^\/api\/products\/([a-zA-Z0-9_-]+)$/);
  if (productMatch && method === 'PATCH') {
    return await handleUpdateProduct(context, productMatch[1]);
  }
  if (productMatch && method === 'DELETE') {
    return await handleDeleteProduct(context, productMatch[1]);
  }

  if (pathname.startsWith('/api/')) {
    return jsonResponse({ error: `API route ${method} ${pathname} not found.` }, 404);
  }

  // 3. Slug-Based Page Routing (/s/:slug and /s/:slug/admin)
  const slugAdminMatch = pathname.match(/^\/s\/([a-zA-Z0-9_-]+)\/admin$/);
  if (slugAdminMatch && method === 'GET') {
    return await serveStaticHtml(context, '/admin.html');
  }

  const slugStoreMatch = pathname.match(/^\/s\/([a-zA-Z0-9_-]+)$/);
  if (slugStoreMatch && method === 'GET') {
    return await serveStaticHtml(context, '/store.html');
  }

  // 4. Self-Service Checkout (/start) & Operator Provisioning (/create)
  if (pathname === '/start' && method === 'GET') {
    return await serveStaticHtml(context, '/start.html');
  }

  if (pathname === '/create' && method === 'GET') {
    return await serveStaticHtml(context, '/create.html');
  }

  // 5. Custom Domain Page Routing (/ -> store.html, /admin -> admin.html)
  if (isCustomDomain && method === 'GET') {
    if (pathname === '/') {
      return await serveStaticHtml(context, '/store.html');
    }
    if (pathname === '/admin') {
      return await serveStaticHtml(context, '/admin.html');
    }
  }

  // 6. Platform Root & Static Fallback
  if (pathname === '/' && method === 'GET') {
    return await serveStaticHtml(context, '/index.html');
  }

  if (pathname === '/admin' && method === 'GET') {
    return await serveStaticHtml(context, '/admin.html');
  }

  if (env.ASSETS) {
    return await env.ASSETS.fetch(request);
  }

  return new Response('Not Found', { status: 404 });
}