/** @type {import('next').NextConfig} */
const isProd = process.env.NODE_ENV === 'production';
const nextBuildPrechecked = process.env.NEXT_BUILD_PRECHECKED === '1';

const sentinelUrl = process.env.NEXT_PUBLIC_SENTINEL_URL?.trim() || 'https://sentinel-e73v.onrender.com/sdk/sentinel.js';
const sentinelProjectId = process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID?.trim() || 'proj-1794784202511';
const sentinelKey = process.env.NEXT_PUBLIC_SENTINEL_KEY?.trim() || 'snt_production_4807349d568a41';
let sentinelOrigin = '';
try {
  if (process.env.NEXT_PUBLIC_SENTINEL_ENABLED !== 'false' && sentinelUrl && sentinelProjectId && sentinelKey) {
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

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  eslint: {
    ignoreDuringBuilds: nextBuildPrechecked,
  },
  typescript: {
    ignoreBuildErrors: nextBuildPrechecked,
  },
  experimental: {
    webpackMemoryOptimizations: true,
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
    ];
  },
};

export default nextConfig;
