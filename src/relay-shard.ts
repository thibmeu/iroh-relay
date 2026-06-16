/**
 * A relay shard: a Durable Object that terminates client WebSockets, runs the
 * handshake, and forwards datagrams between endpoints.
 *
 * Routing state is kept in memory and the socket is accepted without
 * hibernation, so the object stays resident for the life of its connections.
 * Cross-shard delivery and EndpointGone fan-out go through `RelayDirectory` plus
 * direct DO-to-DO RPC.
 */

import { DurableObject } from "cloudflare:workers";
import { admit, bearerToken } from "./auth.js";
import { bytesToHex } from "./hex.js";
import {
	randomChallenge,
	verifyChallengeSignature,
} from "./protocol/crypto.js";
import {
	decodeClientToRelay,
	encodeRelayToClient,
	forwardDatagramFrame,
	Status,
} from "./protocol/framing.js";
import {
	decodeClientAuth,
	encodeServerChallenge,
	encodeServerConfirmsAuth,
	encodeServerDeniesAuth,
} from "./protocol/handshake.js";
import { ShardRegistry } from "./registry.js";
import type { Env } from "./types.js";

const PROTOCOL_V2 = "iroh-relay-v2";
/** How often the relay pings idle clients to keep the connection alive. */
const PING_INTERVAL_MS = 15_000;

interface ConnState {
	/** The challenge sent to this client; present until it authenticates. */
	challenge?: Uint8Array;
	/** The authenticated endpoint id (and its hex), set once authenticated. */
	endpointId?: Uint8Array;
	endpointHex?: string;
	/** Bearer token from the upgrade request, checked at authentication. */
	authToken?: string | undefined;
}

export class RelayShard extends DurableObject<Env> {
	private readonly registry = new ShardRegistry<WebSocket>();
	private readonly states = new Map<WebSocket, ConnState>();
	/** This shard's name, learned from the entry Worker on the first upgrade. */
	private shardName = "";
	private pingTimer: ReturnType<typeof setInterval> | undefined;

	async fetch(request: Request): Promise<Response> {
		const name = request.headers.get("x-relay-shard");
		if (name) this.shardName = name;

		const offered = (request.headers.get("sec-websocket-protocol") ?? "")
			.split(",")
			.map((s) => s.trim());
		if (!offered.includes(PROTOCOL_V2)) {
			return new Response("unsupported relay protocol version", {
				status: 400,
			});
		}

		const { 0: client, 1: server } = new WebSocketPair();
		server.accept();
		this.onAccept(server, bearerToken(request));
		return new Response(null, {
			status: 101,
			webSocket: client,
			headers: { "sec-websocket-protocol": PROTOCOL_V2 },
		});
	}

	private onAccept(ws: WebSocket, authToken?: string): void {
		const challenge = randomChallenge();
		this.states.set(ws, { challenge, authToken });
		ws.addEventListener("message", (e) => {
			void this.onMessage(ws, e.data);
		});
		ws.addEventListener("close", () => {
			void this.onClose(ws);
		});
		ws.addEventListener("error", () => {
			void this.onClose(ws);
		});
		ws.send(encodeServerChallenge(challenge));
		this.ensurePing();
	}

	private async onMessage(
		ws: WebSocket,
		data: ArrayBuffer | string,
	): Promise<void> {
		const state = this.states.get(ws);
		if (!state) return;
		if (typeof data === "string") {
			ws.close(1003, "expected binary frames");
			return;
		}
		const bytes = new Uint8Array(data);
		try {
			if (state.endpointHex === undefined) {
				await this.authenticate(ws, state, bytes);
			} else {
				this.handleFrame(ws, state, bytes);
			}
		} catch {
			ws.close(1002, "protocol error");
		}
	}

	private async authenticate(
		ws: WebSocket,
		state: ConnState,
		bytes: Uint8Array,
	): Promise<void> {
		const challenge = state.challenge;
		if (!challenge) return;
		const auth = decodeClientAuth(bytes);
		const ok = await verifyChallengeSignature(
			auth.publicKey,
			auth.signature,
			challenge,
		);
		if (!ok) {
			ws.send(encodeServerDeniesAuth("signature invalid"));
			ws.close(1008, "authentication failed");
			return;
		}

		const endpointId = auth.publicKey;
		const endpointHex = bytesToHex(endpointId);
		if (!admit(this.env, endpointHex, state.authToken)) {
			ws.send(encodeServerDeniesAuth("not authorized"));
			ws.close(1008, "authentication failed");
			return;
		}

		const displaced = this.registry.register(endpointHex, ws);
		if (displaced && displaced !== ws) {
			this.trySend(
				displaced,
				encodeRelayToClient({
					type: "status",
					status: Status.SameEndpointIdConnected,
				}),
			);
			displaced.close(1000, "replaced by newer connection");
		}

		state.endpointId = endpointId;
		state.endpointHex = endpointHex;
		delete state.challenge;
		await this.directory().register(endpointHex, this.shardName);
		ws.send(encodeServerConfirmsAuth());
	}

	private handleFrame(
		ws: WebSocket,
		state: ConnState,
		bytes: Uint8Array,
	): void {
		const src = state.endpointId;
		const srcHex = state.endpointHex;
		if (!src || !srcHex) return;
		const msg = decodeClientToRelay(bytes);
		switch (msg.type) {
			case "ping":
				ws.send(encodeRelayToClient({ type: "pong", data: msg.data }));
				return;
			case "pong":
				return;
			case "datagrams":
				void this.deliver(src, srcHex, msg.dstEndpointId, bytes);
				return;
		}
	}

	private async deliver(
		src: Uint8Array,
		srcHex: string,
		dst: Uint8Array,
		frameBytes: Uint8Array,
	): Promise<void> {
		// Read the destination id before forwarding rewrites it in place.
		const dstHex = bytesToHex(dst);
		const frame = forwardDatagramFrame(frameBytes, src);

		const local = this.registry.get(dstHex);
		if (local) {
			local.send(frame);
			this.registry.recordSent(srcHex, dstHex, this.shardName);
			return;
		}

		const shardName = await this.directory().resolve(dstHex);
		if (!shardName) return; // no connected destination; drop, like the relay does
		await this.shard(shardName).deliverFrame(dstHex, frame);
		this.registry.recordSent(srcHex, dstHex, shardName);
	}

	private async onClose(ws: WebSocket): Promise<void> {
		const state = this.states.get(ws);
		if (!state) return;
		this.states.delete(ws);
		const { endpointId, endpointHex } = state;
		if (!endpointId || !endpointHex) return;

		const recipients = this.registry.unregister(endpointHex, ws);
		await this.directory().unregister(endpointHex, this.shardName);
		for (const { dst, shard } of recipients) {
			if (shard === this.shardName) {
				this.trySend(
					this.registry.get(dst),
					encodeRelayToClient({ type: "endpointGone", endpointId }),
				);
			} else {
				try {
					await this.shard(shard).sendEndpointGone(dst, endpointId);
				} catch {
					// peer's shard is unreachable; the notification is best-effort
				}
			}
		}
	}

	// --- RPC, called by other shards -------------------------------------

	/** Delivers a pre-encoded relay->client frame to a destination on this shard. */
	deliverFrame(dstHex: string, frame: Uint8Array): void {
		this.trySend(this.registry.get(dstHex), frame);
	}

	/** Tells a local destination that `goneId` has disconnected. */
	sendEndpointGone(dstHex: string, goneId: Uint8Array): void {
		this.trySend(
			this.registry.get(dstHex),
			encodeRelayToClient({ type: "endpointGone", endpointId: goneId }),
		);
	}

	// --- helpers ---------------------------------------------------------

	private trySend(ws: WebSocket | undefined, frame: Uint8Array): void {
		try {
			ws?.send(frame);
		} catch {
			// the socket may have closed between lookup and send; drop
		}
	}

	private ensurePing(): void {
		if (this.pingTimer) return;
		this.pingTimer = setInterval(() => this.pingAll(), PING_INTERVAL_MS);
	}

	private pingAll(): void {
		if (this.states.size === 0) {
			if (this.pingTimer !== undefined) clearInterval(this.pingTimer);
			this.pingTimer = undefined;
			return;
		}
		const payload = crypto.getRandomValues(new Uint8Array(8));
		const frame = encodeRelayToClient({ type: "ping", data: payload });
		for (const [ws, state] of this.states) {
			if (state.endpointHex) this.trySend(ws, frame);
		}
	}

	private directory() {
		const ns = this.env.RELAY_DIRECTORY;
		return ns.get(ns.idFromName("directory"));
	}

	private shard(name: string) {
		const ns = this.env.RELAY_SHARD;
		return ns.get(ns.idFromName(name));
	}
}
