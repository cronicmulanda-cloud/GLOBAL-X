const crypto = require("node:crypto");
const { neon } = require("@neondatabase/serverless");

const PORTFOLIO_ASSETS = {
  BTC: "bitcoin",
  ETH: "ethereum",
  SOL: "solana",
  USDC: "usd-coin",
  BNB: "binancecoin",
  XRP: "ripple",
  TRX: "tron",
  ZEC: "zcash"
};
const otpAttempts = new Map();
let sqlClient;
let schemaPromise;
const memoryUsers = new Map();
const memorySessions = new Map();
const memoryAuthEvents = new Map();
const memoryPasswordHash = new Map();
const memoryDeposits = new Map();
const memoryWithdrawals = new Map();
const marketCache = {
  data: null,
  expiresAt: 0,
  promise: null
};

function databaseConfigured() {
  return Boolean(process.env.DATABASE_URL);
}

function localAuthEnabled() {
  return !databaseConfigured();
}

function passwordDigest(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("base64");
}

function setPassword(userId, password) {
  const salt = crypto.randomBytes(16).toString("base64");
  memoryPasswordHash.set(userId, `${salt}:${passwordDigest(password, salt)}`);
}

function passwordMatches(userId, password) {
  const stored = memoryPasswordHash.get(userId);
  if (!stored) return false;
  const separator = stored.indexOf(":");
  if (separator < 1) return false;
  const salt = stored.slice(0, separator);
  const digest = stored.slice(separator + 1);
  const candidate = passwordDigest(password, salt);
  return candidate.length === digest.length && crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(digest));
}

function findMemoryUser(identifier) {
  const normalized = String(identifier).trim().toLowerCase();
  return memoryUsers.get(normalized) || null;
}

function publicMemoryUser(user) {
  return publicUser(user);
}

function getSql() {
  if (!process.env.DATABASE_URL) {
    const error = new Error("Database is not configured");
    error.status = 503;
    throw error;
  }
  sqlClient ||= neon(process.env.DATABASE_URL);
  return sqlClient;
}

async function ensureSchema() {
  if (!databaseConfigured()) {
    if (!schemaPromise) schemaPromise = Promise.resolve();
    return schemaPromise;
  }
  if (!schemaPromise) {
    schemaPromise = (async () => {
      const sql = getSql();
      await sql`
        CREATE TABLE IF NOT EXISTS users (
          id UUID PRIMARY KEY,
          identifier TEXT NOT NULL UNIQUE,
          identifier_type TEXT NOT NULL,
          display_name TEXT,
          kyc_status TEXT NOT NULL DEFAULT 'pending',
          vault_account_id TEXT,
          created_at TIMESTAMPTZ NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL
        )
      `;
      await sql`ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub TEXT UNIQUE`;
      await sql`
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY,
          user_id UUID NOT NULL REFERENCES users(id),
          expires_at TIMESTAMPTZ NOT NULL
        )
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS withdrawal_requests (
          id UUID PRIMARY KEY,
          user_id UUID NOT NULL REFERENCES users(id),
          asset_id TEXT NOT NULL,
          amount TEXT NOT NULL,
          amount_usd_cents BIGINT,
          destination TEXT NOT NULL,
          status TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL
        )
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS deposit_events (
          id UUID PRIMARY KEY,
          user_id UUID NOT NULL REFERENCES users(id),
          asset_id TEXT NOT NULL,
          network TEXT NOT NULL,
          amount TEXT NOT NULL,
          deposit_address TEXT NOT NULL,
          transaction_hash TEXT NOT NULL,
          status TEXT NOT NULL,
          confirmations INTEGER NOT NULL,
          usd_value_cents BIGINT,
          created_at TIMESTAMPTZ NOT NULL,
          UNIQUE(network, transaction_hash)
        )
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS auth_events (
          id UUID PRIMARY KEY,
          user_id UUID NOT NULL REFERENCES users(id),
          event_type TEXT NOT NULL,
          ip_address TEXT,
          created_at TIMESTAMPTZ NOT NULL
        )
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS operator_reviews (
          id UUID PRIMARY KEY,
          resource_type TEXT NOT NULL,
          resource_id TEXT NOT NULL,
          decision TEXT NOT NULL,
          operator TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL
        )
      `;
    })().catch(error => {
      schemaPromise = null;
      throw error;
    });
  }
  return schemaPromise;
}

function sendJson(response, status, value) {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  });
  response.end(JSON.stringify(value));
}

async function readJson(request) {
  if (request.body && typeof request.body === "object") return request.body;
  let body = "";
  for await (const chunk of request) {
    body += chunk;
    if (Buffer.byteLength(body) > 16_384) {
      const error = new Error("Request body too large");
      error.status = 413;
      throw error;
    }
  }
  if (!body) return {};
  try {
    return JSON.parse(body);
  } catch {
    const error = new Error("Request body must be valid JSON");
    error.status = 400;
    throw error;
  }
}

function apiPath(request, url) {
  const rewritten = url.searchParams.get("path");
  if (!rewritten) return url.pathname;
  return `/api/${rewritten.replace(/^\/+/, "")}`;
}

function cookieMap(request) {
  return Object.fromEntries((request.headers.cookie || "")
    .split(";")
    .map(part => part.trim().split("="))
    .filter(pair => pair.length === 2));
}

async function getSessionUser(request) {
  const token = cookieMap(request).global_x_session || "";
  if (!token) return null;
  if (localAuthEnabled()) {
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const session = memorySessions.get(tokenHash);
    if (!session || session.expiresAt <= Date.now()) {
      if (session) memorySessions.delete(tokenHash);
      return null;
    }
    return memoryUsers.get(session.identifier) || null;
  }
  await ensureSchema();
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const [user] = await getSql()`
    SELECT users.* FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token = ${tokenHash} AND sessions.expires_at > NOW()
  `;
  return user || null;
}

const SESSION_MAX_AGE = 30 * 24 * 60 * 60;
const OAUTH_COOKIE = "global_x_oauth";
const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];

function sessionCookie(token, maxAge) {
  const secure = process.env.NODE_ENV === "production" ? " Secure;" : "";
  return `global_x_session=${token}; HttpOnly;${secure} SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

function secureCookie(response, token, maxAge) {
  response.setHeader("set-cookie", sessionCookie(token, maxAge));
}

// SameSite=Lax so the cookie survives the top-level redirect back from Google.
function oauthCookie(value, maxAge) {
  const secure = process.env.NODE_ENV === "production" ? " Secure;" : "";
  return `${OAUTH_COOKIE}=${value}; HttpOnly;${secure} SameSite=Lax; Path=/api; Max-Age=${maxAge}`;
}

async function createSession(user, eventType, request) {
  if (localAuthEnabled()) {
    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const identifier = user.identifier.toLowerCase();
    memorySessions.set(tokenHash, {
      identifier,
      expiresAt: Date.now() + SESSION_MAX_AGE * 1000
    });
    const events = memoryAuthEvents.get(identifier) || [];
    events.unshift({
      eventType,
      ipAddress: request.socket?.remoteAddress || "",
      createdAt: new Date()
    });
    memoryAuthEvents.set(identifier, events.slice(0, 20));
    return token;
  }
  const sql = getSql();
  await sql`
    INSERT INTO auth_events (id, user_id, event_type, ip_address, created_at)
    VALUES (${crypto.randomUUID()}, ${user.id}, ${eventType}, ${request.socket?.remoteAddress || ""}, ${new Date()})
  `;
  const token = crypto.randomBytes(32).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  await sql`
    INSERT INTO sessions (token, user_id, expires_at)
    VALUES (${tokenHash}, ${user.id}, ${new Date(Date.now() + SESSION_MAX_AGE * 1000)})
  `;
  return token;
}

function googleConfigured() {
  return Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
}

function googleRedirectUri(request) {
  if (process.env.GOOGLE_REDIRECT_URI) return process.env.GOOGLE_REDIRECT_URI;
  const host = request.headers["x-forwarded-host"] || request.headers.host || "localhost";
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  const proto = request.headers["x-forwarded-proto"] || (local ? "http" : "https");
  return `${proto}://${host}/api/auth/google/callback`;
}

function redirect(response, location, cookies = []) {
  response.writeHead(302, {
    location,
    "cache-control": "no-store",
    ...(cookies.length ? { "set-cookie": cookies } : {})
  });
  response.end();
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

async function findOrCreateGoogleUser(claims) {
  const sql = getSql();
  const email = claims.email.toLowerCase();
  const [bySub] = await sql`SELECT * FROM users WHERE google_sub=${claims.sub}`;
  if (bySub) return { user: bySub, created: false };

  const [byEmail] = await sql`SELECT * FROM users WHERE lower(identifier)=${email} AND identifier_type='email'`;
  if (byEmail) {
    if (byEmail.google_sub && byEmail.google_sub !== claims.sub) return { user: null, created: false };
    const [linked] = await sql`UPDATE users SET google_sub=${claims.sub}, updated_at=NOW() WHERE id=${byEmail.id} RETURNING *`;
    return { user: linked, created: false };
  }

  const now = new Date();
  const name = typeof claims.name === "string" && claims.name.trim() ? claims.name.trim().slice(0, 60) : email.split("@")[0];
  const [created] = await sql`
    INSERT INTO users (id, identifier, identifier_type, display_name, google_sub, created_at, updated_at)
    VALUES (${crypto.randomUUID()}, ${email}, 'email', ${name}, ${claims.sub}, ${now}, ${now})
    RETURNING *
  `;
  return { user: created, created: true };
}

async function findOrCreateFirebaseUser(claims) {
  const email = claims.email.toLowerCase();
  if (localAuthEnabled()) {
    let user = memoryUsers.get(email);
    if (user) {
      if (user.google_sub && user.google_sub !== claims.sub) return { user: null, created: false };
      user.google_sub = claims.sub;
      return { user, created: false };
    }
    const now = new Date();
    user = {
      id: crypto.randomUUID(),
      identifier: email,
      identifier_type: "email",
      display_name: typeof claims.name === "string" && claims.name.trim()
        ? claims.name.trim().slice(0, 60)
        : email.split("@")[0],
      google_sub: claims.sub,
      kyc_status: "pending",
      vault_account_id: null,
      created_at: now,
      updated_at: now
    };
    memoryUsers.set(email, user);
    return { user, created: true };
  }
  return findOrCreateGoogleUser(claims);
}

async function twilioVerify(pathSuffix, fields) {
  const { TWILIO_ACCOUNT_SID: sid, TWILIO_AUTH_TOKEN: token, TWILIO_VERIFY_SERVICE_SID: service } = process.env;
  if (!sid || !token || !service) {
    return { ok: false, status: 503, error: "OTP provider is not configured" };
  }
  const response = await fetch(`https://verify.twilio.com/v2/Services/${encodeURIComponent(service)}${pathSuffix}`, {
    method: "POST",
    headers: {
      authorization: `Basic ${Buffer.from(`${sid}:${token}`).toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams(fields),
    signal: AbortSignal.timeout(10_000)
  });
  const data = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, data };
}

async function fireblocksRequest(method, requestPath, body) {
  const apiKey = process.env.FIREBLOCKS_API_KEY;
  const privateKey = process.env.FIREBLOCKS_API_PRIVATE_KEY?.replace(/\\n/g, "\n");
  const baseUrl = process.env.FIREBLOCKS_API_BASE_URL || "https://api.fireblocks.io";
  if (!apiKey || !privateKey) throw new Error("Custody provider is not configured");
  if (!["https://api.fireblocks.io", "https://eu-api.fireblocks.io", "https://sandbox-api.fireblocks.io"].includes(baseUrl)) {
    throw new Error("Custody provider endpoint is not approved");
  }

  const bodyString = body ? JSON.stringify(body) : "";
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    uri: requestPath,
    nonce: crypto.randomUUID(),
    iat: now,
    exp: now + 55,
    sub: apiKey,
    bodyHash: crypto.createHash("sha256").update(bodyString).digest("hex")
  })).toString("base64url");
  const signingInput = `${header}.${payload}`;
  const signature = crypto.sign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url");
  const response = await fetch(`${baseUrl}${requestPath}`, {
    method,
    headers: {
      "X-API-Key": apiKey,
      authorization: `Bearer ${signingInput}.${signature}`,
      ...(body ? { "content-type": "application/json" } : {})
    },
    body: body ? bodyString : undefined,
    signal: AbortSignal.timeout(10_000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Custody provider returned ${response.status}`);
  return data;
}

async function ensureVault(user) {
  if (user.kyc_status !== "approved") {
    const error = new Error("Identity review must be approved before custody services are enabled");
    error.status = 403;
    throw error;
  }
  if (user.vault_account_id) return user.vault_account_id;
  const result = await fireblocksRequest("POST", "/v1/vault/accounts", {
    name: `customer-${user.id}`,
    hiddenOnUI: false,
    autoFuel: false
  });
  if (!result.id) throw new Error("Custody provider did not return a vault account ID");
  const vaultId = String(result.id);
  await getSql()`UPDATE users SET vault_account_id=${vaultId}, updated_at=NOW() WHERE id=${user.id}`;
  return vaultId;
}

async function getUsdPrice(assetId) {
  const coinId = PORTFOLIO_ASSETS[assetId];
  if (!coinId) {
    const error = new Error("USD valuation is unavailable for this asset");
    error.status = 400;
    throw error;
  }
  const query = new URLSearchParams({ ids: coinId, vs_currencies: "usd" });
  const response = await fetch(`https://api.coingecko.com/api/v3/simple/price?${query}`, {
    signal: AbortSignal.timeout(10_000)
  });
  if (!response.ok) {
    const error = new Error("Live asset valuation is unavailable");
    error.status = 503;
    throw error;
  }
  const price = (await response.json())?.[coinId]?.usd;
  if (typeof price !== "number" || !Number.isFinite(price) || price <= 0) {
    const error = new Error("Live asset valuation is unavailable");
    error.status = 503;
    throw error;
  }
  return price;
}

const DAILY_WITHDRAWAL_LIMIT_CENTS = 500000;

function publicUser(user) {
  return {
    id: user.id,
    identifier: user.identifier,
    identifierType: user.identifier_type,
    name: user.display_name,
    kycStatus: user.kyc_status,
    createdAt: user.created_at
  };
}

function maskIp(ip) {
  if (!ip) return "";
  const v4 = ip.replace(/^::ffff:/, "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) return v4.split(".").slice(0, 2).join(".") + ".x.x";
  return ip.split(":").slice(0, 3).join(":") + ":…";
}

function rateLimit(key, limit = 5) {
  const now = Date.now();
  const recent = (otpAttempts.get(key) || []).filter(timestamp => now - timestamp < 15 * 60 * 1000);
  if (recent.length >= limit) return false;
  recent.push(now);
  otpAttempts.set(key, recent);
  return true;
}

async function handleApi(request, response, pathname, searchParams) {
  if (request.method === "GET" && pathname === "/api/health") {
    return sendJson(response, 200, { status: "ok" });
  }

  if (localAuthEnabled() && request.method === "POST" && pathname === "/api/auth/local/register") {
    const { identifier, password, displayName } = await readJson(request);
    const email = typeof identifier === "string" ? identifier.trim().toLowerCase() : "";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendJson(response, 400, { error: "Provide a valid email address" });
    }
    if (typeof password !== "string" || password.length < 8 || password.length > 128) {
      return sendJson(response, 400, { error: "Password must be 8-128 characters" });
    }
    if (findMemoryUser(email)) return sendJson(response, 409, { error: "An account with this email already exists" });
    const now = new Date();
    const user = {
      id: crypto.randomUUID(),
      identifier: email,
      identifier_type: "email",
      display_name: typeof displayName === "string" && displayName.trim()
        ? displayName.trim().slice(0, 60)
        : email.split("@")[0],
      kyc_status: "pending",
      vault_account_id: null,
      created_at: now,
      updated_at: now
    };
    memoryUsers.set(email, user);
    setPassword(user.id, password);
    const token = await createSession(user, "signup", request);
    secureCookie(response, token, SESSION_MAX_AGE);
    return sendJson(response, 201, { user: publicMemoryUser(user) });
  }

  if (localAuthEnabled() && request.method === "POST" && pathname === "/api/auth/local/login") {
    const { identifier, password } = await readJson(request);
    const email = typeof identifier === "string" ? identifier.trim().toLowerCase() : "";
    const user = findMemoryUser(email);
    if (!user || typeof password !== "string" || !passwordMatches(user.id, password)) {
      return sendJson(response, 401, { error: "Email or password is incorrect" });
    }
    const token = await createSession(user, "login", request);
    secureCookie(response, token, SESSION_MAX_AGE);
    return sendJson(response, 200, { user: publicMemoryUser(user) });
  }

  if (request.method === "GET" && pathname === "/api/market/crypto") {
    const bypassCache = searchParams.get("refresh") === "1";
    if (!bypassCache && marketCache.data && Date.now() < marketCache.expiresAt) {
      return sendJson(response, 200, marketCache.data);
    }

    if (!bypassCache && marketCache.promise) return marketCache.promise.then(() => {
      if (marketCache.data) return sendJson(response, 200, marketCache.data);
      return sendJson(response, 502, { error: "Market reference service unavailable" });
    }).catch(() => sendJson(response, 502, { error: "Market reference service unavailable" }));

    const endpoint = "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,solana,usd-coin&vs_currencies=usd,eur,gbp,jpy,cny,ngn,zar,kes,ugx,ghs,inr,aud,cad&include_24hr_change=true&include_last_updated_at=true";
    marketCache.promise = (async () => {
      try {
        const upstream = await fetch(endpoint, {
          signal: AbortSignal.timeout(10_000),
          headers: { accept: "application/json" }
        });
        if (!upstream.ok) throw new Error(`CoinGecko returned ${upstream.status}`);
        const data = await upstream.json();
        if (!data?.bitcoin || !data?.ethereum || !data?.solana) {
          throw new Error("CoinGecko returned incomplete market data");
        }
        marketCache.data = data;
        marketCache.expiresAt = Date.now() + 60_000;
        return data;
      } catch (error) {
        console.error("Market reference request failed:", error.message);
        throw error;
      } finally {
        marketCache.promise = null;
      }
    })();

    try {
      return sendJson(response, 200, await marketCache.promise);
    } catch {
      return sendJson(response, 502, { error: "Market reference service unavailable" });
    }
  }

  if (request.method === "POST" && pathname === "/api/auth/otp/request") {
    const { identifier, channel = "sms" } = await readJson(request);
    const validIdentifier = typeof identifier === "string" && identifier.length <= 254 &&
      (channel === "email" ? /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier) : /^\+[1-9]\d{7,14}$/.test(identifier));
    if (!validIdentifier || !["sms", "email"].includes(channel)) {
      return sendJson(response, 400, { error: "Provide a valid email address or E.164 phone number" });
    }
    const key = `${request.socket?.remoteAddress || "unknown"}:${identifier.toLowerCase()}`;
    if (!rateLimit(key)) return sendJson(response, 429, { error: "Too many verification requests; try again later" });
    const result = await twilioVerify("/Verifications", { To: identifier, Channel: channel });
    if (!result.ok) return sendJson(response, result.status, { error: result.error || result.data?.message || "OTP request failed" });
    return sendJson(response, 200, { status: "pending", channel });
  }

  if (request.method === "POST" && pathname === "/api/auth/otp/verify") {
    const { identifier, channel = "sms", code } = await readJson(request);
    if (typeof identifier !== "string" || typeof code !== "string" || !/^\d{4,10}$/.test(code) ||
      !["sms", "email"].includes(channel)) {
      return sendJson(response, 400, { error: "Valid identifier, channel, and verification code required" });
    }
    const verifyKey = `${request.socket?.remoteAddress || "unknown"}:verify:${identifier.toLowerCase()}`;
    if (!rateLimit(verifyKey, 10)) return sendJson(response, 429, { error: "Too many verification attempts; try again later" });
    const verification = await twilioVerify("/VerificationCheck", { To: identifier, Code: code });
    if (!verification.ok || verification.data.status !== "approved") {
      return sendJson(response, 401, { error: "Invalid or expired verification code" });
    }
    await ensureSchema();
    const sql = getSql();
    const now = new Date();
    const userId = crypto.randomUUID();
    await sql`
      INSERT INTO users (id, identifier, identifier_type, display_name, created_at, updated_at)
      VALUES (${userId}, ${identifier}, ${channel}, ${channel === "email" ? identifier.split("@")[0] : identifier}, ${now}, ${now})
      ON CONFLICT (identifier) DO NOTHING
    `;
    const [user] = await sql`SELECT * FROM users WHERE identifier=${identifier}`;
    const token = await createSession(user, user.id === userId ? "signup" : "login", request);
    secureCookie(response, token, SESSION_MAX_AGE);
    return sendJson(response, 200, { user: publicUser(user) });
  }

  if (request.method === "GET" && pathname === "/api/auth/providers") {
    const { TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_VERIFY_SERVICE_SID } = process.env;
    return sendJson(response, 200, {
      google: googleConfigured(),
      otp: Boolean(TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN && TWILIO_VERIFY_SERVICE_SID),
      local: localAuthEnabled()
    });
  }

  if (request.method === "POST" && pathname === "/api/auth/firebase") {
    const { idToken } = await readJson(request);
    if (typeof idToken !== "string" || idToken.length > 8192) {
      return sendJson(response, 400, { error: "A valid Firebase ID token is required" });
    }
    if (!process.env.FIREBASE_API_KEY) {
      return sendJson(response, 503, { error: "Firebase authentication is not configured on the server" });
    }
    let lookupResponse;
    try {
      lookupResponse = await fetch(
        `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(process.env.FIREBASE_API_KEY)}`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ idToken }),
          signal: AbortSignal.timeout(10_000)
        }
      );
    } catch (error) {
      console.error("Firebase token verification failed:", error.message);
      return sendJson(response, 502, { error: "Firebase authentication is temporarily unavailable" });
    }
    const account = lookupResponse.ok ? (await lookupResponse.json().catch(() => ({}))).users?.[0] : null;
    const googleIdentity = account?.providerUserInfo?.find(provider => provider.providerId === "google.com");
    if (!account || !googleIdentity || account.emailVerified !== true ||
      typeof account.email !== "string" || account.email.length > 254 ||
      typeof googleIdentity.federatedId !== "string" || !googleIdentity.federatedId) {
      return sendJson(response, 401, { error: "Firebase Google sign-in could not be verified" });
    }
    await ensureSchema();
    const { user, created } = await findOrCreateFirebaseUser({
      sub: googleIdentity.federatedId,
      email: account.email,
      name: account.displayName
    });
    if (!user) return sendJson(response, 409, { error: "This email is already linked to a different Google account" });
    const token = await createSession(user, created ? "google_signup" : "google_login", request);
    secureCookie(response, token, SESSION_MAX_AGE);
    return sendJson(response, 200, { user: publicUser(user) });
  }

  if (request.method === "GET" && pathname === "/api/auth/google/start") {
    if (!googleConfigured()) return redirect(response, "/?auth_error=google_unavailable#account");
    const key = `${request.socket?.remoteAddress || "unknown"}:google`;
    if (!rateLimit(key, 20)) return redirect(response, "/?auth_error=rate_limited#account");
    const state = crypto.randomBytes(24).toString("base64url");
    const nonce = crypto.randomBytes(24).toString("base64url");
    const verifier = crypto.randomBytes(48).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const params = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      redirect_uri: googleRedirectUri(request),
      response_type: "code",
      scope: "openid email profile",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
      prompt: "select_account"
    });
    return redirect(response, `https://accounts.google.com/o/oauth2/v2/auth?${params}`, [
      oauthCookie(`${state}.${nonce}.${verifier}`, 600)
    ]);
  }

  if (request.method === "GET" && pathname === "/api/auth/google/callback") {
    const clearOauth = oauthCookie("", 0);
    const fail = reason => redirect(response, `/?auth_error=${reason}#account`, [clearOauth]);
    if (!googleConfigured()) return fail("google_unavailable");
    if (searchParams.get("error")) return fail("google_cancelled");

    const [state, nonce, verifier] = (cookieMap(request)[OAUTH_COOKIE] || "").split(".");
    const code = searchParams.get("code");
    if (!state || !nonce || !verifier || !code || !safeEqual(searchParams.get("state") || "", state)) {
      return fail("google_state");
    }

    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: googleRedirectUri(request),
        grant_type: "authorization_code",
        code_verifier: verifier
      }),
      signal: AbortSignal.timeout(10_000)
    }).catch(() => null);
    const tokens = tokenResponse?.ok ? await tokenResponse.json().catch(() => ({})) : {};
    if (typeof tokens.id_token !== "string") return fail("google_exchange");

    // The ID token comes straight from Google's token endpoint over TLS, so its claims can be
    // trusted without signature verification (OpenID Connect Core 3.1.3.7).
    let claims;
    try {
      claims = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url").toString("utf8"));
    } catch {
      return fail("google_exchange");
    }
    const validClaims = GOOGLE_ISSUERS.includes(claims.iss) &&
      claims.aud === process.env.GOOGLE_CLIENT_ID &&
      typeof claims.exp === "number" && claims.exp * 1000 > Date.now() &&
      typeof claims.sub === "string" && claims.sub.length > 0 &&
      typeof claims.nonce === "string" && safeEqual(claims.nonce, nonce);
    if (!validClaims) return fail("google_exchange");
    if (claims.email_verified !== true || typeof claims.email !== "string" || claims.email.length > 254) {
      return fail("google_unverified");
    }

    await ensureSchema();
    const { user, created } = await findOrCreateGoogleUser(claims);
    if (!user) return fail("google_conflict");
    const token = await createSession(user, created ? "google_signup" : "google_login", request);
    return redirect(response, "/?auth=google#account", [sessionCookie(token, SESSION_MAX_AGE), clearOauth]);
  }

  if (request.method === "POST" && pathname === "/api/auth/logout") {
    const token = cookieMap(request).global_x_session;
    if (token) {
      if (localAuthEnabled()) {
        const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
        memorySessions.delete(tokenHash);
      } else {
      await ensureSchema();
      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
      await getSql()`DELETE FROM sessions WHERE token=${tokenHash}`;
      }
    }
    secureCookie(response, "", 0);
    return sendJson(response, 200, { loggedOut: true });
  }

  if (request.method === "GET" && pathname === "/api/account/me") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Authentication required" });
    return sendJson(response, 200, publicUser(user));
  }

  if (request.method === "PATCH" && pathname === "/api/account/profile") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Authentication required" });
    const { displayName } = await readJson(request);
    const name = typeof displayName === "string" ? displayName.trim().replace(/\s+/g, " ") : "";
    if (name.length < 1 || name.length > 60 || /[\p{Cc}<>]/u.test(name)) {
      return sendJson(response, 400, { error: "Display name must be 1-60 characters without angle brackets" });
    }
    if (localAuthEnabled()) {
      user.display_name = name;
      user.updated_at = new Date();
      return sendJson(response, 200, publicUser(user));
    }
    const [updated] = await getSql()`
      UPDATE users SET display_name=${name}, updated_at=NOW() WHERE id=${user.id} RETURNING *
    `;
    return sendJson(response, 200, publicUser(updated));
  }

  if (request.method === "GET" && pathname === "/api/account/activity") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Authentication required" });
    if (localAuthEnabled()) {
      const identifier = user.identifier.toLowerCase();
      const events = memoryAuthEvents.get(identifier) || [];
      const activeSessions = [...memorySessions.values()].filter(session =>
        session.identifier === identifier && session.expiresAt > Date.now()
      ).length;
      return sendJson(response, 200, { activeSessions, events: events.map(event => ({
        eventType: event.eventType,
        ipAddress: maskIp(event.ipAddress),
        createdAt: event.createdAt
      })) });
    }
    const sql = getSql();
    const [events, [sessionCount]] = await Promise.all([
      sql`
        SELECT event_type AS "eventType", ip_address AS "ipAddress", created_at AS "createdAt"
        FROM auth_events WHERE user_id=${user.id} ORDER BY created_at DESC LIMIT 8
      `,
      sql`SELECT COUNT(*)::int AS count FROM sessions WHERE user_id=${user.id} AND expires_at > NOW()`
    ]);
    return sendJson(response, 200, {
      activeSessions: sessionCount.count,
      events: events.map(event => ({ ...event, ipAddress: maskIp(event.ipAddress) }))
    });
  }

  if (request.method === "POST" && pathname === "/api/account/sessions/revoke-others") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Authentication required" });
    const currentHash = crypto.createHash("sha256").update(cookieMap(request).global_x_session).digest("hex");
    if (localAuthEnabled()) {
      let revoked = 0;
      for (const [hash, session] of memorySessions) {
        if (session.identifier === user.identifier.toLowerCase() && hash !== currentHash) {
          memorySessions.delete(hash);
          revoked++;
        }
      }
      const events = memoryAuthEvents.get(user.identifier.toLowerCase()) || [];
      events.unshift({ eventType: "revoke_other_sessions", ipAddress: request.socket?.remoteAddress || "", createdAt: new Date() });
      memoryAuthEvents.set(user.identifier.toLowerCase(), events.slice(0, 20));
      return sendJson(response, 200, { revoked });
    }
    const sql = getSql();
    const revoked = await sql`
      DELETE FROM sessions WHERE user_id=${user.id} AND token != ${currentHash} RETURNING token
    `;
    await sql`
      INSERT INTO auth_events (id, user_id, event_type, ip_address, created_at)
      VALUES (${crypto.randomUUID()}, ${user.id}, 'revoke_other_sessions', ${request.socket?.remoteAddress || ""}, NOW())
    `;
    return sendJson(response, 200, { revoked: revoked.length });
  }

  if (request.method === "GET" && pathname === "/api/deposits") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in to view deposit activity" });
    if (localAuthEnabled()) {
      return sendJson(response, 200, { deposits: memoryDeposits.get(user.identifier.toLowerCase()) || [] });
    }
    const deposits = await getSql()`
      SELECT id, asset_id AS "assetId", network, amount, status, confirmations, created_at AS "createdAt"
      FROM deposit_events WHERE user_id=${user.id} ORDER BY created_at DESC
    `;
    return sendJson(response, 200, { deposits });
  }

  if (request.method === "GET" && pathname === "/api/withdrawals") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in to view withdrawal requests" });
    if (localAuthEnabled()) {
      return sendJson(response, 200, {
        requests: memoryWithdrawals.get(user.identifier.toLowerCase()) || [],
        dailyLimitCents: DAILY_WITHDRAWAL_LIMIT_CENTS,
        dailyUsedCents: (memoryWithdrawals.get(user.identifier.toLowerCase()) || [])
          .filter(request => request.status !== "rejected")
          .reduce((sum, request) => sum + (request.amountUsdCents || 0), 0)
      });
    }
    const sql = getSql();
    const now = new Date();
    const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const [requests, [usage]] = await Promise.all([
      sql`
        SELECT id, asset_id AS "assetId", amount, amount_usd_cents AS "amountUsdCents",
          status, created_at AS "createdAt"
        FROM withdrawal_requests WHERE user_id=${user.id} ORDER BY created_at DESC LIMIT 50
      `,
      sql`
        SELECT COALESCE(SUM(amount_usd_cents), 0)::bigint AS used
        FROM withdrawal_requests
        WHERE user_id=${user.id} AND created_at >= ${dayStart} AND status != 'rejected'
      `
    ]);
    return sendJson(response, 200, {
      requests,
      dailyLimitCents: DAILY_WITHDRAWAL_LIMIT_CENTS,
      dailyUsedCents: Number(usage.used)
    });
  }

  if (request.method === "POST" && pathname === "/api/withdrawals/otp") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in before requesting withdrawal verification" });
    const key = `${request.socket?.remoteAddress || "unknown"}:withdrawal:${user.id}`;
    if (!rateLimit(key)) return sendJson(response, 429, { error: "Too many verification requests; try again later" });
    const channel = user.identifier_type === "email" ? "email" : "sms";
    const result = await twilioVerify("/Verifications", { To: user.identifier, Channel: channel });
    if (!result.ok) return sendJson(response, result.status, { error: result.error || result.data?.message || "OTP request failed" });
    return sendJson(response, 200, { status: "pending", channel });
  }

  if (request.method === "POST" && pathname === "/api/withdrawals") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in to request a withdrawal" });
    if (user.kyc_status !== "approved") return sendJson(response, 403, { error: "Identity review must be approved before requesting a withdrawal" });
    const { assetId, amount, destination, code } = await readJson(request);
    if (typeof assetId !== "string" || !/^[A-Z0-9_]{2,30}$/.test(assetId) ||
      typeof amount !== "string" || !/^[0-9]+(?:\.[0-9]{1,18})?$/.test(amount) || Number(amount) <= 0 ||
      typeof destination !== "string" || destination.trim().length < 8 || destination.length > 200 ||
      /[\r\n]/.test(destination) || typeof code !== "string" || !/^\d{4,10}$/.test(code)) {
      return sendJson(response, 400, { error: "Valid asset, positive amount, destination, and verification code are required" });
    }
    const amountNumber = Number(amount);
    if (!Number.isFinite(amountNumber)) return sendJson(response, 400, { error: "Withdrawal amount is invalid" });
    const amountUsdCents = Math.round(amountNumber * await getUsdPrice(assetId) * 100);
    if (!Number.isSafeInteger(amountUsdCents) || amountUsdCents < 500) {
      return sendJson(response, 400, { error: "Minimum withdrawal is $5 USD equivalent or the amount is outside the supported range" });
    }
    const channel = user.identifier_type === "email" ? "email" : "sms";
    const verification = await twilioVerify("/VerificationCheck", { To: user.identifier, Code: code });
    if (!verification.ok || verification.data.status !== "approved") {
      return sendJson(response, 401, { error: "Invalid or expired withdrawal verification code" });
    }

    await ensureSchema();
    const sql = getSql();
    const requestId = crypto.randomUUID();
    const createdAt = new Date();
    const dayStart = new Date(Date.UTC(createdAt.getUTCFullYear(), createdAt.getUTCMonth(), createdAt.getUTCDate()));
    const [, [policy], inserted] = await sql.transaction([
      sql`SELECT id FROM users WHERE id=${user.id} FOR UPDATE`,
      sql`
        SELECT
          COUNT(*) FILTER (WHERE amount_usd_cents IS NULL AND status != 'rejected') AS legacy_count,
          COALESCE(SUM(amount_usd_cents) FILTER (WHERE status != 'rejected'), 0) AS total_cents
        FROM withdrawal_requests WHERE user_id=${user.id} AND created_at >= ${dayStart}
      `,
      sql`
        INSERT INTO withdrawal_requests
          (id, user_id, asset_id, amount, amount_usd_cents, destination, status, created_at)
        SELECT ${requestId}, ${user.id}, ${assetId}, ${amount}, ${amountUsdCents},
          ${destination.trim()}, 'pending', ${createdAt}
        WHERE NOT EXISTS (
          SELECT 1 FROM withdrawal_requests
          WHERE user_id=${user.id} AND created_at >= ${dayStart}
            AND amount_usd_cents IS NULL AND status != 'rejected'
        ) AND (
          SELECT COALESCE(SUM(amount_usd_cents), 0)
          FROM withdrawal_requests WHERE user_id=${user.id} AND created_at >= ${dayStart} AND status != 'rejected'
        ) + ${amountUsdCents} <= ${DAILY_WITHDRAWAL_LIMIT_CENTS}
        RETURNING id
      `
    ]);
    if (Number(policy.legacy_count) > 0) {
      return sendJson(response, 503, { error: "A same-day withdrawal request needs operator review before limits can be checked" });
    }
    if (Number(policy.total_cents) + amountUsdCents > DAILY_WITHDRAWAL_LIMIT_CENTS || inserted.length === 0) {
      return sendJson(response, 400, { error: "Daily withdrawal limit is $5,000 USD equivalent" });
    }
    return sendJson(response, 201, {
      id: requestId,
      status: "pending",
      amountUsdCents,
      message: "Request submitted for manual review. No transfer was executed."
    });
  }

  if (request.method === "GET" && pathname === "/api/wallet/deposit-address") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in to access your wallet" });
    const assetId = searchParams.get("assetId");
    if (!assetId || !/^[A-Z0-9_]{2,30}$/.test(assetId)) return sendJson(response, 400, { error: "Valid custody asset ID required" });
    await ensureSchema();
    const vaultAccountId = await ensureVault(user);
    const assetPath = `/v1/vault/accounts/${encodeURIComponent(vaultAccountId)}/${encodeURIComponent(assetId)}`;
    await fireblocksRequest("POST", assetPath);
    const addressPath = `${assetPath}/addresses`;
    let addresses = await fireblocksRequest("GET", addressPath);
    if (!Array.isArray(addresses) || addresses.length === 0) {
      const address = await fireblocksRequest("POST", addressPath, { description: `Customer ${user.id} deposit address` });
      addresses = [address];
    }
    return sendJson(response, 200, { assetId, addresses });
  }

  if (request.method === "GET" && pathname === "/api/wallet/balance") {
    const user = await getSessionUser(request);
    if (!user) return sendJson(response, 401, { error: "Sign in to access your wallet" });
    if (user.kyc_status !== "approved" || !user.vault_account_id) {
      return sendJson(response, 403, { error: "Identity review must be approved before custody services are enabled" });
    }
    const assetId = searchParams.get("assetId");
    if (!assetId || !/^[A-Z0-9_]{2,30}$/.test(assetId)) return sendJson(response, 400, { error: "Valid custody asset ID required" });
    const assetPath = `/v1/vault/accounts/${encodeURIComponent(user.vault_account_id)}/${encodeURIComponent(assetId)}`;
    await fireblocksRequest("POST", assetPath);
    return sendJson(response, 200, await fireblocksRequest("GET", assetPath));
  }

  return sendJson(response, 404, { error: "API route not found" });
}

async function handler(request, response) {
  const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  const pathname = apiPath(request, url);
  try {
    await handleApi(request, response, pathname, url.searchParams);
  } catch (error) {
    if (error.status) return sendJson(response, error.status, { error: error.message });
    console.error("API request failed:", error.message);
    return sendJson(response, 500, { error: "Internal server error" });
  }
}

module.exports = handler;
module.exports.ensureSchema = ensureSchema;
module.exports.getSql = getSql;
