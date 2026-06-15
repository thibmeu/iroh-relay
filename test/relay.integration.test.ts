import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { deriveChallengeKey } from "../src/protocol/crypto.js";
import {
	decodeRelayToClient,
	encodeClientToRelay,
	FrameType,
} from "../src/protocol/framing.js";
import { encodeClientAuth } from "../src/protocol/handshake.js";

/** An async pull-reader over a WebSocket's binary messages. */
function reader(ws: WebSocket): () => Promise<Uint8Array> {
	const queue: Uint8Array[] = [];
	const waiters: Array<(b: Uint8Array) => void> = [];
	ws.addEventListener("message", (e) => {
		const data = e.data;
		const bytes =
			typeof data === "string"
				? new TextEncoder().encode(data)
				: new Uint8Array(data as ArrayBuffer);
		const waiter = waiters.shift();
		if (waiter) waiter(bytes);
		else queue.push(bytes);
	});
	return () => {
		const queued = queue.shift();
		if (queued) return Promise.resolve(queued);
		return new Promise((resolve) => waiters.push(resolve));
	};
}

interface Client {
	ws: WebSocket;
	next: () => Promise<Uint8Array>;
	endpointId: Uint8Array;
}

/** Connects a client and completes the challenge handshake against the relay. */
async function connect(): Promise<Client> {
	const keyPair = (await crypto.subtle.generateKey("Ed25519", true, [
		"sign",
		"verify",
	])) as CryptoKeyPair;
	const endpointId = new Uint8Array(
		(await crypto.subtle.exportKey("raw", keyPair.publicKey)) as ArrayBuffer,
	);

	const res = await SELF.fetch("https://relay.test/relay", {
		headers: {
			Upgrade: "websocket",
			"Sec-WebSocket-Protocol": "iroh-relay-v2",
		},
	});
	const ws = res.webSocket;
	if (!ws) throw new Error(`no websocket in response (status ${res.status})`);
	ws.accept();
	const next = reader(ws);

	const challengeFrame = await next();
	expect(challengeFrame[0]).toBe(FrameType.ServerChallenge);
	const challenge = challengeFrame.slice(1);

	const message = deriveChallengeKey(challenge);
	const signature = new Uint8Array(
		await crypto.subtle.sign("Ed25519", keyPair.privateKey, message),
	);
	ws.send(encodeClientAuth(endpointId, signature));

	const confirm = await next();
	expect(confirm[0]).toBe(FrameType.ServerConfirmsAuth);

	return { ws, next, endpointId };
}

describe("relay end-to-end", () => {
	it("serves the /ping probe", async () => {
		const res = await SELF.fetch("https://relay.test/ping");
		expect(res.status).toBe(200);
		expect(res.headers.get("access-control-allow-origin")).toBe("*");
	});

	it("rejects /relay without an upgrade", async () => {
		const res = await SELF.fetch("https://relay.test/relay");
		expect(res.status).toBe(426);
	});

	it("relays a datagram between two endpoints and signals EndpointGone", async () => {
		const a = await connect();
		const b = await connect();

		const payload = new TextEncoder().encode("hello over the relay");
		a.ws.send(
			encodeClientToRelay({
				type: "datagrams",
				dstEndpointId: b.endpointId,
				datagrams: { ecn: 0, contents: payload },
			}),
		);

		const received = decodeRelayToClient(await b.next());
		if (received.type !== "datagrams") throw new Error("expected datagrams");
		expect(received.remoteEndpointId).toEqual(a.endpointId);
		expect(received.datagrams.contents).toEqual(payload);

		// A disconnects; B (which A sent to) must be told A is gone.
		a.ws.close();
		const gone = decodeRelayToClient(await b.next());
		if (gone.type !== "endpointGone") throw new Error("expected endpointGone");
		expect(gone.endpointId).toEqual(a.endpointId);
	});

	it("answers a client ping with a pong", async () => {
		const a = await connect();
		const data = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
		a.ws.send(encodeClientToRelay({ type: "ping", data }));
		const pong = decodeRelayToClient(await a.next());
		if (pong.type !== "pong") throw new Error("expected pong");
		expect(pong.data).toEqual(data);
	});
});
