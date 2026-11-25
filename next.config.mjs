/** @type {import('next').NextConfig} */
const isProd = process.env.NODE_ENV === 'production';

const sentinelUrl = process.env.NEXT_PUBLIC_SENTINEL_URL || 'https://sentinel-e73v.onrender.com/sdk/sentinel.js';
let sentinelOrigin = '';
try {
  if (process.env.NEXT_PUBLIC_SENTINEL_ENABLED !== 'false' && sentinelUrl) {
    sentinelOrigin = new URL(sentinelUrl).origin;
  }
} catch {
  sentinelOrigin = '';
}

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
  ...(isProd ? ['upgrade-insecure-requests'] : []),
];

const isRenderBuild = process.env.RENDER === 'true';

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  eslint: {
    // GitHub Actions CI & local builds enforce ESLint; Render 512MB free tier skips duplicate in-build worker to prevent OOM
    ignoreDuringBuilds: isRenderBuild,
  },
  typescript: {
    // GitHub Actions CI & local builds enforce tsc --noEmit; Render 512MB free tier skips duplicate in-build worker to prevent OOM
    ignoreBuildErrors: isRenderBuild,
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: cspDirectives.join('; '),
          },
          {
            key: 'X-DNS-Prefetch-Control',
            value: 'on',
          },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=31536000; includeSubDomains',
          },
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
    ];
  },
};

export default nextConfig;
