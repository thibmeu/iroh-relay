import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
	type ClientToRelayMsg,
	type Datagrams,
	decodeClientToRelay,
	decodeRelayToClient,
	encodeClientToRelay,
	encodeRelayToClient,
	forwardDatagramFrame,
	type RelayToClientMsg,
} from "../src/protocol/framing.js";
import {
	decodeClientAuth,
	encodeClientAuth,
} from "../src/protocol/handshake.js";

// --- generators ------------------------------------------------------------

const bytes = (len: number) =>
	fc.uint8Array({ minLength: len, maxLength: len });
const ping8 = bytes(8);
const endpointId = bytes(32);

// Only the three valid ECN codepoints (plus 0 = none) survive a round trip;
// the encoder normalizes anything else to 0, so we don't generate it.
const ecn = fc.constantFrom(0, 1, 2, 3);

const datagrams: fc.Arbitrary<Datagrams> = fc
	.tuple(
		ecn,
		// undefined = single datagram; a non-zero u16 = batch segment size.
		fc.option(fc.integer({ min: 1, max: 65535 }), { nil: undefined }),
		fc.uint8Array({ maxLength: 512 }),
	)
	.map(([e, segmentSize, contents]) =>
		segmentSize === undefined
			? { ecn: e, contents }
			: { ecn: e, segmentSize, contents },
	);

const clientToRelay: fc.Arbitrary<ClientToRelayMsg> = fc.oneof(
	fc.tuple(endpointId, datagrams).map(([dstEndpointId, d]) => ({
		type: "datagrams" as const,
		dstEndpointId,
		datagrams: d,
	})),
	ping8.map((data) => ({ type: "ping" as const, data })),
	ping8.map((data) => ({ type: "pong" as const, data })),
);

const u32 = fc.integer({ min: 0, max: 0xffffffff });

const relayToClient: fc.Arbitrary<RelayToClientMsg> = fc.oneof(
	fc.tuple(endpointId, datagrams).map(([remoteEndpointId, d]) => ({
		type: "datagrams" as const,
		remoteEndpointId,
		datagrams: d,
	})),
	endpointId.map((id) => ({ type: "endpointGone" as const, endpointId: id })),
	ping8.map((data) => ({ type: "ping" as const, data })),
	ping8.map((data) => ({ type: "pong" as const, data })),
	fc.integer({ min: 0, max: 255 }).map((status) => ({
		type: "status" as const,
		status,
	})),
	fc.tuple(u32, u32).map(([reconnectInMs, tryForMs]) => ({
		type: "restarting" as const,
		reconnectInMs,
		tryForMs,
	})),
);

// --- roundtrip (HIGH priority) ---------------------------------------------

describe("framing roundtrip properties", () => {
	it("client->relay survives encode/decode", () => {
		fc.assert(
			fc.property(clientToRelay, (msg) => {
				expect(decodeClientToRelay(encodeClientToRelay(msg))).toEqual(msg);
			}),
		);
	});

	it("relay->client survives encode/decode", () => {
		fc.assert(
			fc.property(relayToClient, (msg) => {
				expect(decodeRelayToClient(encodeRelayToClient(msg))).toEqual(msg);
			}),
		);
	});

	it("ClientAuth survives encode/decode", () => {
		fc.assert(
			fc.property(endpointId, bytes(64), (publicKey, signature) => {
				const auth = decodeClientAuth(encodeClientAuth(publicKey, signature));
				expect(auth.publicKey).toEqual(publicKey);
				expect(auth.signature).toEqual(signature);
			}),
		);
	});

	// The in-place forward must produce exactly the bytes the reference
	// decode-then-re-encode path would (oracle property).
	it("forwardDatagramFrame equals decode + re-encode", () => {
		fc.assert(
			fc.property(endpointId, endpointId, datagrams, (dst, src, dg) => {
				const clientFrame = encodeClientToRelay({
					type: "datagrams",
					dstEndpointId: dst,
					datagrams: dg,
				});
				const forwarded = forwardDatagramFrame(clientFrame, src);
				const expected = encodeRelayToClient({
					type: "datagrams",
					remoteEndpointId: src,
					datagrams: dg,
				});
				expect(forwarded).toEqual(expected);
			}),
		);
	});
});

// --- robustness on untrusted input -----------------------------------------

// The relay decodes frames straight off the wire from unauthenticated peers, so
// every decoder must reject arbitrary bytes with a thrown Error rather than
// crash in some other way (or hang / over-allocate from a length field).
describe("decoders reject arbitrary input safely", () => {
	const decoders = [decodeClientToRelay, decodeRelayToClient, decodeClientAuth];

	it("never throws a non-Error on random bytes", () => {
		fc.assert(
			fc.property(fc.uint8Array({ maxLength: 4096 }), (input) => {
				for (const decode of decoders) {
					try {
						decode(input);
					} catch (err) {
						expect(err).toBeInstanceOf(Error);
					}
				}
			}),
		);
	});
});
