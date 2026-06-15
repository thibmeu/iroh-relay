/**
 * Per-shard routing bookkeeping: which connection holds which endpoint id, and
 * the reverse "who sent to whom" map used for `EndpointGone` notifications.
 *
 * This is the transport-agnostic mirror of `iroh-relay/src/server/clients.rs`.
 * It holds no Cloudflare or WebSocket types so it can be unit-tested directly;
 * the Durable Object turns its return values into frames and RPC calls.
 *
 * Endpoint ids are passed as lowercase hex strings (map keys). A `Conn` is any
 * object identity representing one live connection on this shard.
 */

/** A recipient to notify that a sender has disconnected. `shard` is its home shard. */
export interface Recipient {
	dst: string;
	shard: string;
}

export class ShardRegistry<Conn> {
	/** endpoint id -> the connection currently serving it on this shard. */
	private readonly conns = new Map<string, Conn>();
	/** sender id -> (recipient id -> recipient's shard), for EndpointGone fan-out. */
	private readonly sentTo = new Map<string, Map<string, string>>();

	/**
	 * Registers `conn` as the live connection for `id`. If another connection
	 * already held `id`, it is returned so the caller can evict it (newest wins,
	 * mirroring the relay's duplicate-endpoint handling).
	 */
	register(id: string, conn: Conn): Conn | undefined {
		const prev = this.conns.get(id);
		this.conns.set(id, conn);
		return prev;
	}

	/** The live connection for `id` on this shard, if any. */
	get(id: string): Conn | undefined {
		return this.conns.get(id);
	}

	/**
	 * Removes `conn` as the connection for `id`, but only if it is still the
	 * active one (a connection displaced by a newer duplicate is a no-op here).
	 *
	 * Returns the recipients that should be told `id` is gone — i.e. everyone
	 * `id` had sent datagrams to.
	 */
	unregister(id: string, conn: Conn): Recipient[] {
		if (this.conns.get(id) !== conn) return [];
		this.conns.delete(id);
		const recipients = this.sentTo.get(id);
		this.sentTo.delete(id);
		if (!recipients) return [];
		return Array.from(recipients, ([dst, shard]) => ({ dst, shard }));
	}

	/** Records that `src` sent to `dst` (homed on `dstShard`) for later EndpointGone. */
	recordSent(src: string, dst: string, dstShard: string): void {
		let recipients = this.sentTo.get(src);
		if (!recipients) {
			recipients = new Map();
			this.sentTo.set(src, recipients);
		}
		recipients.set(dst, dstShard);
	}
}
