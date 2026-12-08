/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  experimental: {
    serverComponentsExternalPackages: ["bcryptjs", "isomorphic-dompurify"],
  },
};

export default nextConfig;
