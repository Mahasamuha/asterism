import express, { Express, NextFunction, Request, Response } from "express";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import cookieParser from "cookie-parser";
import { createLogger } from "./logger.js";
import { runWithRequestContext } from "./request-context.js";
import { errorBoundary } from "./error-boundary.js";
import { config } from "./config.js";
import { loadRegistry } from "./resource-registry.js";
import { jwksRouter } from "./crypto/jwks-router.js";
import { ensureActiveSigningKey } from "./crypto/signing-keys.js";
import { discoveryRouter } from "./oauth/discovery.js";
import { authorizeRouter } from "./oauth/authorize.js";
import { tokenRouter } from "./oauth/token.js";
import { deviceRouter } from "./oauth/device.js";
import { consentRouter, completeApprovedFlow, denyApprovedFlow } from "./oauth/consent.js";
import { createLinkRouter } from "./oauth/link.js";
import { grantsRouter } from "./oauth/grants.js";
import { adminRouter } from "./admin/router.js";
import { getOidcConfig } from "./identity/oidc.js";
import { oidcRouter } from "./identity/oidc-router.js";
import { localAccountsRouter } from "./identity/local-accounts-router.js";
import { warnIfSetupUnprotected } from "./identity/local-accounts.js";
import { opsRouter } from "./ops.js";
import { pruneExpiredRows } from "./cleanup.js";
import { startRegistryListener, stopRegistryListener } from "./resource-servers/registry-listener.js";
import { REFRESH_JOB_INTERVAL_MS, refreshDueResourceServers } from "./resource-servers/refresh-job.js";
import { CONTENT_SECURITY_POLICY } from "./security-headers.js";
import { distDir } from "@mahasamuha/theme/node";

const log = createLogger("server");

export const app: Express = express();
app.disable("x-powered-by");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// Request id and security headers come first so they are also set on responses
// produced by the body parsers' own errors (malformed JSON, oversized body).
app.use((req: Request, res: Response, next: NextFunction) => {
  // The id is always ours: an inbound X-Request-Id is attacker-controlled, so it is never
  // the reference shown to users or the key support greps for. Its sanitised form (printable
  // ASCII, clamped to 64) is logged once, as clientRequestId, for correlating with a caller's trace.
  const id = randomUUID();
  (req as Request & { id: string }).id = id;
  res.set("X-Request-Id", id);
  res.locals["requestReference"] = id;
  runWithRequestContext({ requestId: id }, () => {
    const raw = req.headers["x-request-id"];
    const clientRequestId = typeof raw === "string" ? raw.replace(/[^\x20-\x7E]/g, "").slice(0, 64) : "";
    if (clientRequestId) log.info({ clientRequestId }, "Request carried an X-Request-Id");
    next();
  });
});

// The policy lives in security-headers.ts, with the per-page widening of
// form-action: the consent page and the link interstitial name the client's
// redirect_uri (browser flows only; device flows add nothing), and the
// device-entry page names the identity provider's authorization endpoint when
// OIDC is on.
const sendHsts = new URL(config.issuerUrl).protocol === "https:";

app.use((_req: Request, res: Response, next: NextFunction) => {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("X-Frame-Options", "DENY");
  res.set("Referrer-Policy", "no-referrer");
  res.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
  if (sendHsts) res.set("Strict-Transport-Security", "max-age=31536000");
  // Login, consent, account and device pages carry CSRF tokens and flow handles. Routes
  // that want caching (JWKS) and the static handler below set their own value over this.
  res.set("Cache-Control", "no-store");
  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Required when running behind an ingress/reverse proxy: without it req.ip is the
// proxy's address, so every client shares one login-throttle bucket (T7).
if (config.trustProxy !== undefined) {
  app.set("trust proxy", config.trustProxy);
} else {
  // Without TRUST_PROXY, everything behind an ingress shares one req.ip (one rate-limit and
  // login-throttle bucket). A forwarded request is the sign of that setup; say so once.
  let warned = false;
  app.use((req: Request, _res: Response, next: NextFunction) => {
    if (!warned && req.headers["x-forwarded-for"] !== undefined) {
      warned = true;
      log.warn("Received a request with X-Forwarded-For but TRUST_PROXY is not set: all clients behind the proxy share one IP for rate limiting and the login throttle. Set TRUST_PROXY to the number of proxy hops or asterism's address.");
    }
    next();
  });
}

// COOKIE_SECRET (required, validated in config.ts) signs the session and CSRF
// cookies. There is deliberately no ephemeral fallback.
app.use(cookieParser(config.cookieSecret));

// Static assets, served with a 1-day Cache-Control. Static files only: no
// directory index, no trailing-slash redirect.
const assetOptions = {
  index: false,
  redirect: false,
  // Overrides the global no-store (serve-static leaves an already-set Cache-Control alone).
  setHeaders: (res: Response) => res.setHeader("Cache-Control", "public, max-age=86400"),
} as const;

// @mahasamuha/theme's dist (stylesheet, fonts, marks) under /assets/theme. It also
// holds JS, which no page needs, so only the page asset types are served. Mounted
// before /assets so the theme path is never looked up in src/public.
app.use("/assets/theme", (req, res, next) => {
  if (!/\.(css|woff2|svg|png)$/.test(req.path)) {
    res.status(404).end();
    return;
  }
  next();
});
app.use("/assets/theme", express.static(distDir, assetOptions));

// The admin UI's own stylesheet (src/public, copied into dist by the build).
app.use("/assets", express.static(path.join(__dirname, "public"), assetOptions));

app.get("/health", (_req: Request, res: Response) => {
  res.status(200).json({ status: "ok" });
});

app.use(opsRouter);
app.use(jwksRouter);
app.use(discoveryRouter);
app.use(authorizeRouter);
app.use(tokenRouter);
app.use(deviceRouter);
app.use(consentRouter);
app.use(createLinkRouter({ complete: completeApprovedFlow, deny: denyApprovedFlow }));
app.use(grantsRouter);
app.use(adminRouter);
// Mounted only when OIDC is actually enabled — otherwise /oauth/callback should
// 404 rather than confirm the feature exists, matching T7's local-account routes.
if (config.enableOidc) {
  app.use(oidcRouter);
}
// Same 404-not-403 reasoning as the OIDC router above (T7): when local accounts
// are disabled, /setup, /auth/login, etc. must not be reachable at all.
if (config.enableLocalAccounts) {
  app.use(localAccountsRouter);
}

// Unmatched routes. Express's built-in final handler would answer these itself
// and overwrite our Content-Security-Policy with its own, so answer here.
app.use((_req: Request, res: Response) => {
  res.status(404).type("text/plain").send("Not Found");
});

app.use(errorBoundary);

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createServer(app);

  // Fail fast on an unreachable or misconfigured OIDC provider rather than
  // booting and failing every login. getOidcConfig() throws on a first-call
  // discovery failure (the stale-config fallback only applies once a config is
  // cached), so a failure here is exactly what we want to catch.
  if (config.enableOidc) {
    try {
      await getOidcConfig();
    } catch (err) {
      log.error({ err, issuer: config.oidc?.issuer }, "OIDC discovery failed at startup; check OIDC_ISSUER and that the provider is reachable");
      process.exit(1);
    }
  }

  // Ensure a signing key exists before accepting any traffic. This runs before
  // server.listen() so it can't race with a concurrent request also finding no
  // active key — relying on that ordering is only safe because this is a
  // single-instance deployment (§2); a multi-instance cold start would need a
  // DB-level lock instead.
  const signingKey = await ensureActiveSigningKey();
  log.info({ kid: signingKey.kid }, "Active signing key ready");

  // The resource server registry is held in memory and built from the database,
  // so it must be loaded before the first request can ask for a resource.
  await loadRegistry();
  // Before listen(): the listener's own LISTEN + reload closes the gap between
  // the load above and the subscription, so no CLI change is missed, and a failed
  // first connection only logs and retries.
  await startRegistryListener();

  if (config.enableLocalAccounts) {
    await warnIfSetupUnprotected().catch((err) => log.warn({ err }, "Could not check whether /setup is exposed"));
  }

  server.listen(config.port, () => {
    log.info({ port: config.port }, "Asterism listening");
  });

  // Periodic cleanup of expired rows (§T20), matching Constellation's
  // established 5-minute cadence for the same kind of TTL-store pruning.
  pruneExpiredRows().catch((err) => log.warn({ err }, "pruneExpiredRows failed"));
  const cleanupInterval = setInterval(() => {
    pruneExpiredRows().catch((err) => log.warn({ err }, "pruneExpiredRows failed"));
  }, 5 * 60 * 1000);
  cleanupInterval.unref();

  // Keeps resource server metadata snapshots fresh (they are never fetched on
  // the request path).
  const metadataInterval = setInterval(() => {
    refreshDueResourceServers().catch((err) => log.warn({ err }, "refreshDueResourceServers failed"));
  }, REFRESH_JOB_INTERVAL_MS);
  metadataInterval.unref();

  async function shutdown(): Promise<void> {
    log.info("Shutting down");
    await stopRegistryListener();
    server.closeIdleConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    log.info("Shutdown complete");
  }

  process.once("SIGTERM", () => shutdown().catch((err) => { log.error({ err }, "Error during shutdown"); process.exit(1); }));
  process.once("SIGINT", () => shutdown().catch((err) => { log.error({ err }, "Error during shutdown"); process.exit(1); }));

  process.on("unhandledRejection", (err) => { log.error({ err }, "Unhandled rejection"); process.exit(1); });
  process.on("uncaughtException", (err) => { log.error({ err }, "Uncaught exception"); process.exit(1); });
}
