import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/minio.ts",
  timeout: 60_000,
  forbidOnly: Boolean(process.env.CI),
  workers: 2,
  reporter: [["list"]],
  projects: ["chromium", "firefox", "webkit"].map((name) => ({
    name,
    use: { browserName: name as "chromium" },
  })),
});
