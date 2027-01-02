import { BUILD_REVISION_HEADER, resolveBuildRevision } from "./src/config/build-revision.mjs";
import { resolveTelemetryConfig } from "./src/config/telemetry-policy.mjs";
import { SITE_CHECK_PATH } from "./src/config/site-check.mjs";

/** @type {import('next').NextConfig} */
const isProd = process.env.NODE_ENV === 'production';
const buildRevision = resolveBuildRevision(process.env);

const sentinelOrigin = resolveTelemetryConfig(process.env).origin;

const scriptSrcDirectives = [
  "'self'",
  "'unsafe-inline'",
  ...(isProd ? [] : ["'unsafe-eval'"]),
  ...(sentinelOrigin ? [sentinelOrigin] : []),
];

const connectSrcDirectives = [
  "'self'",
  ...(sentinelOrigin ? [sentinelOrigin] : []),
  'ws:',
  'wss:',
];

const cspDirectives = [
  "default-src 'self'",
  `script-src ${scriptSrcDirectives.join(' ')}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data:",
  `connect-src ${connectSrcDirectives.join(' ')}`,
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
];
const contentSecurityPolicy = cspDirectives.join('; ');
const siteCheckPolicy = contentSecurityPolicy.replace(`connect-src ${connectSrcDirectives.join(' ')}`, "connect-src 'self' https:");
const loopbackHost = '(?:localhost|127\\.0\\.0\\.1|\\[::1\\])(?::[0-9]+)?';

const nextConfig = {
  reactStrictMode: true,
  // Only validated public metadata is embedded in the compiled application.
  env: { VEYDRIS_COMPILED_REVISION: buildRevision ?? "" },
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  experimental: {
    webpackMemoryOptimizations: true,
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          ...(buildRevision ? [{ key: BUILD_REVISION_HEADER, value: buildRevision }] : []),
          {
            key: 'Content-Security-Policy',
            value: isProd ? `${contentSecurityPolicy}; upgrade-insecure-requests` : contentSecurityPolicy,
          },
          {
            key: 'X-DNS-Prefetch-Control',
            value: 'on',
          },
          ...(isProd
            ? [
                {
                  key: 'Strict-Transport-Security',
                  value: 'max-age=31536000; includeSubDomains',
                },
              ]
            : []),
          {
            key: 'X-Frame-Options',
            value: 'DENY',
          },
          {
            key: 'X-Content-Type-Options',
            value: 'nosniff',
          },
          {
            key: 'Referrer-Policy',
            value: 'strict-origin-when-cross-origin',
          },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=()',
          },
        ],
      },
      // WebKit upgrades loopback subresources too, which breaks an HTTP-only local build.
      ...(isProd ? [{
        source: '/:path*',
        has: [{ type: 'header', key: 'host', value: loopbackHost }],
        headers: [{ key: 'Content-Security-Policy', value: contentSecurityPolicy }],
      }] : []),
      {
        source: SITE_CHECK_PATH,
        headers: [{ key: 'Content-Security-Policy', value: isProd ? `${siteCheckPolicy}; upgrade-insecure-requests` : siteCheckPolicy },
          { key: 'Referrer-Policy', value: 'no-referrer' }],
      },
      ...(isProd ? [{
        source: SITE_CHECK_PATH,
        has: [{ type: 'header', key: 'host', value: loopbackHost }],
        headers: [{ key: 'Content-Security-Policy', value: siteCheckPolicy }],
      }] : []),
    ];
  },
};

export default nextConfig;
