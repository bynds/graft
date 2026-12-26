// @ts-check
import { execSync } from "node:child_process";
import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import starlightDocSearch from "@astrojs/starlight-docsearch";
import sitemap from "@astrojs/sitemap";
import llmifyPlugin from "./src/plugins/llmify";
import { sidebar } from "./src/config/sidebar";

// find the current branch name
export function currentBranch() {
  const branch =
    process.env.GITHUB_HEAD_REF || // PR source branch in GitHub Actions
    process.env.GITHUB_REF_NAME || // push/tag ref in GitHub Actions
    process.env.CF_PAGES_BRANCH; // branch name in CloudFlare pages build

  if (branch) {
    return branch;
  }

  // fallback to checking git
  return execSync("git rev-parse --abbrev-ref HEAD", {
    encoding: "utf8",
  }).trim();
}

// the repository the "edit page" links point at; CI overrides it in forks
const editRepo = process.env.DOCS_EDIT_REPO || "orbitinghail/graft";

// https://astro.build/config
export default defineConfig({
  site: "https://graft.rs/",
  vite: {
    ssr: {
      // Starlight's components load this native module while the pages are
      // rendered. Bundled, it would look for its binary next to the bundle,
      // where pnpm does not put it. It is a dependency of this package for the
      // same reason; keep its version at the one Starlight asks for.
      external: ["satteri"],
    },
  },
  integrations: [
    starlight({
      plugins: [
        starlightDocSearch({
          clientOptionsModule: "./src/config/docsearch.ts",
        }),
      ],
      title: "Graft",
      pagination: false,
      logo: {
        light: "./src/assets/logo-light.svg",
        dark: "./src/assets/logo-dark.svg",
      },
      head: [
        {
          tag: "script",
          attrs: {
            src: "https://cdn.usefathom.com/script.js",
            "data-site": "MEZQWTLT",
            defer: true,
          },
        },
        {
          tag: "link",
          attrs: {
            rel: "sitemap",
            href: "/sitemap-index.xml",
          },
        },
        {
          tag: "link",
          attrs: {
            rel: "preconnect",
            href: "https://gs869rqcpn-dsn.algolia.net",
            crossorigin: true,
          },
        },
      ],
      expressiveCode: {
        themes: ["dracula", "solarized-light"],
      },
      lastUpdated: true,
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/orbitinghail/graft",
        },
        {
          icon: "discord",
          label: "Discord",
          href: "https://discord.gg/dhyjne5XK9",
        },
      ],
      customCss: ["./src/styles/global.css"],
      editLink: {
        baseUrl: `https://github.com/${editRepo}/blob/${currentBranch()}/docs/`,
      },
      sidebar,
    }),
    sitemap(),
    llmifyPlugin(),
  ],
});
