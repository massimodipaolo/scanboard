import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // the command scripts' tests run several scans each (git for real, the script imported afresh): seconds apiece,
    // more with coverage and every file in parallel; 5 s by default cut them short mid-run
    testTimeout: 30_000,
    // `pnpm test:coverage` (vitest run --coverage): V8's own coverage, no instrumentation
    coverage: {
      provider: 'v8',
      // every source file, tested or not: a file no test imports shows at 0%, rather than missing
      include: ['src/**/*.mts'],
      reporter: ['text-summary', 'text', 'html', 'lcov'],
      reportsDirectory: 'coverage',
    },
  },
});
