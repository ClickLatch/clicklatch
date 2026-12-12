import { defineConfig } from "@playwright/test";
export default defineConfig({
testDir: "./tests/integration",
timeout: 30000,
fullyParallel: false,
retries: 0,
use: {
browserName: "chromium",
headless: true,
viewport: { width: 1280, height: 800 }
}
});
