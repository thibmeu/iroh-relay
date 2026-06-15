/**
 * The relay directory: a single, strongly-consistent Durable Object mapping each
 * connected endpoint id to the shard currently holding its connection.
 *
 * A shard registers a client here after it authenticates and resolves it when
 * forwarding a datagram to a peer that isn't local. State lives in Durable
 * Object storage (not memory) because the directory has no long-lived socket to
 * keep it resident.
 */

import { DurableObject } from "cloudflare:workers";

export class RelayDirectory extends DurableObject {
	/** Records that `endpointHex` is connected on `shardName` (newest wins). */
	async register(endpointHex: string, shardName: string): Promise<void> {
		await this.ctx.storage.put(endpointHex, shardName);
	}

	/**
	 * Removes the mapping for `endpointHex`, but only if it still points at
	 * `shardName` — a reconnect on another shard must not be clobbered by the old
	 * shard's late cleanup.
	 */
	async unregister(endpointHex: string, shardName: string): Promise<void> {
		const current = await this.ctx.storage.get<string>(endpointHex);
		if (current === shardName) await this.ctx.storage.delete(endpointHex);
	}

	/** The shard currently holding `endpointHex`, or `null` if not connected. */
	async resolve(endpointHex: string): Promise<string | null> {
		return (await this.ctx.storage.get<string>(endpointHex)) ?? null;
	}
}
