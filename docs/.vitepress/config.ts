import { defineConfig } from "vitepress";

const repo = "https://github.com/rpraharaj/edge-auth";

export default defineConfig({
  title: "edge-auth",
  description: "Self-hosted login for Cloudflare Workers and D1, built on Better Auth.",
  base: "/edge-auth/",
  cleanUrls: true,
  lastUpdated: true,
  // Files that are plain repo docs, not site pages
  srcExclude: ["**/README.md"],
  head: [
    ["meta", { name: "theme-color", content: "#f6821f" }],
    ["link", { rel: "icon", href: "/edge-auth/favicon.svg", type: "image/svg+xml" }],
  ],
  themeConfig: {
    logo: "/favicon.svg",
    nav: [
      { text: "Guide", link: "/guide/getting-started" },
      { text: "Tutorial", link: "/tutorial/notes-app" },
      { text: "Reference", link: "/reference/configuration" },
      { text: "Changelog", link: `${repo}/blob/main/CHANGELOG.md` },
    ],
    sidebar: [
      {
        text: "Start here",
        items: [
          { text: "What is edge-auth?", link: "/guide/what-is-edge-auth" },
          { text: "Getting started", link: "/guide/getting-started" },
          { text: "Local development", link: "/guide/local-development" },
        ],
      },
      {
        text: "Connect your app",
        items: [
          { text: "Cloudflare Worker", link: "/guide/connect-worker" },
          { text: "Single-page app", link: "/guide/connect-spa" },
          { text: "Backend outside Cloudflare", link: "/guide/connect-external-api" },
          { text: "AI agents and scripts", link: "/guide/ai-agents" },
        ],
      },
      {
        text: "Features",
        items: [
          { text: "Sign-in methods and 2FA", link: "/guide/sign-in-methods" },
          { text: "Login providers and SSO", link: "/providers" },
          { text: "Email", link: "/guide/email" },
          { text: "Admin dashboard", link: "/guide/admin-dashboard" },
        ],
      },
      {
        text: "Tutorial",
        items: [{ text: "Build a notes app", link: "/tutorial/notes-app" }],
      },
      {
        text: "Operate",
        items: [
          { text: "Self-host with workerd", link: "/self-hosting-workerd" },
          { text: "Configuration reference", link: "/reference/configuration" },
          { text: "Security model", link: `${repo}/blob/main/THREAT-MODEL.md` },
        ],
      },
    ],
    socialLinks: [{ icon: "github", link: repo }],
    editLink: {
      pattern: `${repo}/edit/main/docs/:path`,
      text: "Edit this page on GitHub",
    },
    search: { provider: "local" },
    footer: {
      message: "Released under the MIT License.",
      copyright: "edge-auth contributors",
    },
  },
});
