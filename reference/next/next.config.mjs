/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // ioredis is Node-only: keep it out of the bundles (only Node route handlers load it).
  serverExternalPackages: ['ioredis'],
}

export default nextConfig
