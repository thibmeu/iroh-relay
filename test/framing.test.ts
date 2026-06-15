import { describe, expect, it } from "vitest";
import {
	type ClientToRelayMsg,
	decodeClientToRelay,
	decodeRelayToClient,
	encodeClientToRelay,
	encodeRelayToClient,
	type RelayToClientMsg,
	Status,
} from "../src/protocol/framing.js";

/** Parses a hex string (whitespace ignored) into bytes. */
function hex(s: string): Uint8Array {
	const clean = s.replace(/\s+/g, "");
	const out = new Uint8Array(clean.length / 2);
	for (let i = 0; i < out.length; i++) {
		out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
	}
	return out;
}

function toHex(b: Uint8Array): string {
	return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

// EndpointId for `SecretKey::from_bytes(&[42u8; 32]).public()`, from the Rust
// snapshot tests in iroh-relay/src/protos/relay.rs.
const PUBKEY = hex(
	`19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e a7
	 89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d 61`,
);
const HELLO = hex("48 65 6c 6c 6f 20 57 6f 72 6c 64 21"); // "Hello World!"
const PING8 = hex("2a 2a 2a 2a 2a 2a 2a 2a");
const ECN_CE = 3;

// These vectors are byte-for-byte the expected encodings asserted in the Rust
// reference (`test_server_client_frames_snapshot` / `test_client_server_frames_snapshot`).
const relayToClient: Array<[RelayToClientMsg, string]> = [
	[{ type: "endpointGone", endpointId: PUBKEY }, `08 ${toHex(PUBKEY)}`],
	[{ type: "ping", data: PING8 }, "09 2a 2a 2a 2a 2a 2a 2a 2a"],
	[{ type: "pong", data: PING8 }, "0a 2a 2a 2a 2a 2a 2a 2a 2a"],
	[
		{
			type: "datagrams",
			remoteEndpointId: PUBKEY,
			datagrams: { ecn: ECN_CE, segmentSize: 6, contents: HELLO },
		},
		`07 ${toHex(PUBKEY)} 03 00 06 ${toHex(HELLO)}`,
	],
	[
		{
			type: "datagrams",
			remoteEndpointId: PUBKEY,
			datagrams: { ecn: ECN_CE, contents: HELLO },
		},
		`06 ${toHex(PUBKEY)} 03 ${toHex(HELLO)}`,
	],
	[
		{ type: "restarting", reconnectInMs: 10, tryForMs: 20 },
		"0c 00 00 00 0a 00 00 00 14",
	],
	[{ type: "status", status: Status.SameEndpointIdConnected }, "0d 01"],
];

const clientToRelay: Array<[ClientToRelayMsg, string]> = [
	[{ type: "ping", data: PING8 }, "09 2a 2a 2a 2a 2a 2a 2a 2a"],
	[{ type: "pong", data: PING8 }, "0a 2a 2a 2a 2a 2a 2a 2a 2a"],
	[
		{
			type: "datagrams",
			dstEndpointId: PUBKEY,
			datagrams: { ecn: ECN_CE, segmentSize: 6, contents: HELLO },
		},
		`05 ${toHex(PUBKEY)} 03 00 06 ${toHex(HELLO)}`,
	],
	[
		{
			type: "datagrams",
			dstEndpointId: PUBKEY,
			datagrams: { ecn: ECN_CE, contents: HELLO },
		},
		`04 ${toHex(PUBKEY)} 03 ${toHex(HELLO)}`,
	],
];

describe("relay -> client framing", () => {
	for (const [msg, expected] of relayToClient) {
		it(`encodes ${msg.type} to the reference bytes`, () => {
			expect(toHex(encodeRelayToClient(msg))).toBe(toHex(hex(expected)));
		});
		it(`round-trips ${msg.type}`, () => {
			const decoded = decodeRelayToClient(hex(expected));
			expect(toHex(encodeRelayToClient(decoded))).toBe(toHex(hex(expected)));
		});
	}
});

describe("client -> relay framing", () => {
	for (const [msg, expected] of clientToRelay) {
		it(`encodes ${msg.type} to the reference bytes`, () => {
			expect(toHex(encodeClientToRelay(msg))).toBe(toHex(hex(expected)));
		});
		it(`round-trips ${msg.type}`, () => {
			const decoded = decodeClientToRelay(hex(expected));
			expect(toHex(encodeClientToRelay(decoded))).toBe(toHex(hex(expected)));
		});
	}
});

describe("decoding", () => {
	it("reads a batch datagram's segments", () => {
		const decoded = decodeClientToRelay(
			hex(`05 ${toHex(PUBKEY)} 03 00 06 ${toHex(HELLO)}`),
		);
		if (decoded.type !== "datagrams") throw new Error("expected datagrams");
		expect(decoded.datagrams.segmentSize).toBe(6);
		expect(decoded.datagrams.ecn).toBe(ECN_CE);
		expect(decoded.datagrams.contents).toHaveLength(12);
		expect(decoded.dstEndpointId).toEqual(PUBKEY);
	});

	it("rejects unknown frame types", () => {
		expect(() => decodeClientToRelay(hex("63 00"))).toThrow();
	});

	it("rejects wrong-length ping", () => {
		expect(() => decodeClientToRelay(hex("09 2a 2a"))).toThrow();
	});
});
