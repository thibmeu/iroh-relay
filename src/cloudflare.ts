/**
 * iroh-relay: Cloudflare Workers entry point.
 *
 * Serves the `/ping` latency probe and routes `/relay` WebSocket upgrades into
 * a `RelayShard` Durable Object, spreading connections across shards. The shard
 * and directory classes are re-exported so wrangler can bind them.
 */

import { Hono } from "hono";
import type { Env } from "./types.js";

export { RelayDirectory } from "./relay-directory.js";
export { RelayShard } from "./relay-shard.js";

const app = new Hono<{ Bindings: Env }>();

// Latency probe used by iroh's net_report. See RELAY_PROBE_PATH.
app.get("/ping", () => {
	return new Response(null, {
		status: 200,
		headers: { "access-control-allow-origin": "*" },
	});
});

// The relay endpoint: upgrade to a WebSocket handled by a shard DO.
app.get("/relay", async (c) => {
	const req = c.req.raw;
	if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") {
		return c.text("expected websocket upgrade", 426);
	}

	const count = Number.parseInt(c.env.SHARD_COUNT, 10) || 1;
	const shardName = `shard-${Math.floor(Math.random() * count)}`;

	const headers = new Headers(req.headers);
	headers.set("x-relay-shard", shardName);

	const ns = c.env.RELAY_SHARD;
	const stub = ns.get(ns.idFromName(shardName));
	return stub.fetch(new Request(req, { headers }));
});

app.get("/robots.txt", (c) => c.text("User-agent: *\nDisallow: /\n"));

export default app;
