/** @type {import('next').NextConfig} */
const { workerPath } = require('./scripts/pdf-worker.cjs');
const { execSync } = require('child_process');
const { withSentryConfig } = require('@sentry/nextjs/config');

const defaultSecurityHeaders = [
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'same-origin' },
  {
    key: 'Permissions-Policy',
    value: 'accelerometer=(), autoplay=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
  },
];

function getGitVersion() {
  try {
    const hash = execSync('git rev-parse --short HEAD').toString().trim();
    const date = execSync('git log -1 --format=%cd --date=short').toString().trim();
    return { hash, date };
  } catch {
    return { hash: 'dev', date: '' };
  }
}

const gitVersion = getGitVersion();

const handoffSourceMaps = process.env.SENTRY_MAP_HANDOFF === "true";

const nextConfig = {
  ...(process.env.NEXT_R2 === "true"
    ? {
        assetPrefix: "https://assets-dedrive.tsilva.eu/site-assets/next",
        deploymentId: process.env.VERCEL_DEPLOYMENT_ID,
      }
    : {}),
  // Prebuilt functions receive the release ID during the build.
  experimental: { runtimeServerDeploymentId: false },
  productionBrowserSourceMaps: handoffSourceMaps,
  env: {
    NEXT_PUBLIC_ASSET_SOURCE: process.env.NEXT_R2 === 'true' ? ' https://assets-dedrive.tsilva.eu/site-assets/next/_next/static/' : '',
    NEXT_PUBLIC_PDF_WORKER: workerPath,
    NEXT_PUBLIC_GIT_HASH: gitVersion.hash,
    NEXT_PUBLIC_GIT_DATE: gitVersion.date,
  },
  turbopack: {
    root: __dirname,
  },
  async headers() {
    return [
      {
        source: workerPath,
        headers: [
          { key: 'Cache-Control', value: 'public, max-age=31536000, immutable' },
        ],
      },
      {
        source: '/brand/:path*',
        headers: [
          { key: 'Cache-Control', value: 'public, max-age=31536000, immutable' },
        ],
      },
      {
        source: '/:path*',
        headers: [
          ...defaultSecurityHeaders,
        ],
      },
    ];
  },
};

const uploadSourceMaps = process.env.REQUIRE_SOURCE_MAPS === "true";
const release = process.env.VERCEL_GIT_COMMIT_SHA;
if (handoffSourceMaps && (!process.env.NEXT_PUBLIC_SENTRY_DSN || !release)) {
  throw new Error("Missing public Sentry DSN or release for encrypted source-map handoff");
}
if (uploadSourceMaps && (!process.env.SENTRY_AUTH_TOKEN || !process.env.NEXT_PUBLIC_SENTRY_DSN || !release)) {
  throw new Error("Missing Sentry build token, public DSN, or release commit");
}

module.exports = withSentryConfig(nextConfig, {
  org: "tsilva",
  project: "dedrive",
  authToken: uploadSourceMaps ? process.env.SENTRY_AUTH_TOKEN : undefined,
  release: { name: release, setCommits: false },
  sourcemaps: { disable: !uploadSourceMaps },
  webpack: { disableSentryConfig: !uploadSourceMaps },
  useRunAfterProductionCompileHook: uploadSourceMaps ? undefined : false,
  bundleSizeOptimizations: { excludeDebugStatements: true },
});
