import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    globalSetup: ["tests/runtime.ts"],
    testTimeout: 20_000,
    hookTimeout: 20_000,
    // The fake healers listen on loopback ports; files run one at a time so
    // timing-sensitive link tests don't compete for the event loop.
    fileParallelism: false,
  },
});
