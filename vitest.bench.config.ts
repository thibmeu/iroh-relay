import { defineConfig } from "vitest/config";

// Benchmarks run in plain Node (V8), not the Workers pool: the codec is pure
// TypeScript with no Cloudflare bindings, and Node avoids the pool's per-run
// isolation overhead skewing the numbers.
export default defineConfig({
	test: {
		include: ["bench/**/*.bench.ts"],
	},
});
