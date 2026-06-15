/// <reference types="@cloudflare/vitest-pool-workers/types" />

import type { Env } from "../src/types.js";

declare module "cloudflare:test" {
	interface ProvidedEnv extends Env {}
}
