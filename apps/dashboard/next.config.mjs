/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Self-contained server output so the desktop shell can spawn the dashboard
  // with plain `node` in the packaged install. Gated behind an env var so the
  // default / CI / Vercel marketing build is untouched (standalone tracing
  // creates symlinks, which needs Windows Developer Mode on the build machine).
  // Producing the packaged build: set JAK_SHIELD_STANDALONE=1 then `next build`.
  ...(process.env.JAK_SHIELD_STANDALONE === '1' ? { output: 'standalone' } : {}),
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${process.env.NEXT_PUBLIC_SHIELD_API ?? 'http://localhost:4100'}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
