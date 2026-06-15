/**
 * Datagram codec throughput.
 *
 * The relay's only per-packet CPU cost is the wire codec: it decodes an
 * incoming `ClientToRelayDatagram` and re-encodes it as a
 * `RelayToClientDatagram` for each datagram it forwards. Everything else
 * (the handshake crypto, the WebSocket and Durable Object plumbing) is either
 * amortized over a long-lived connection or I/O-bound.
 *
 * The `forward` case is the actual steady-state relay operation; `encode` and
 * `decode` are split out so a regression can be attributed.
 *
 * Two sizes pick out the regimes:
 *  - 512B  : a typical QUIC datagram (framing overhead is relatively visible)
 *  - 64KB  : the maximum packet size (bulk copy dominates)
 *
 * Run: npm run bench
 */

import { bench, describe } from "vitest";
import {
	decodeClientToRelay,
	ENDPOINT_ID_LENGTH,
	encodeClientToRelay,
	encodeRelayToClient,
	FrameType,
	forwardDatagramFrame,
	MAX_PACKET_SIZE,
} from "../src/protocol/framing.js";

const PUBKEY = new Uint8Array(32).fill(7);

// Largest single-datagram payload that still fits a frame: the endpoint id and
// the ECN byte share the MAX_PACKET_SIZE budget with the contents.
const MAX_PAYLOAD = MAX_PACKET_SIZE - ENDPOINT_ID_LENGTH - 1;

const SIZES = [
	["512B", 512],
	["max (~64KB)", MAX_PAYLOAD],
] as const;

for (const [label, size] of SIZES) {
	const datagrams = {
		ecn: 0,
		contents: crypto.getRandomValues(new Uint8Array(size)),
	};
	const clientFrame = encodeClientToRelay({
		type: "datagrams",
		dstEndpointId: PUBKEY,
		datagrams,
	});

	describe(`datagram codec ${label}`, () => {
		bench("encode (client->relay)", () => {
			encodeClientToRelay({
				type: "datagrams",
				dstEndpointId: PUBKEY,
				datagrams,
			});
		});

		bench("decode (client->relay)", () => {
			decodeClientToRelay(clientFrame);
		});

		bench("forward (decode + re-encode)", () => {
			const msg = decodeClientToRelay(clientFrame);
			if (msg.type === "datagrams") {
				encodeRelayToClient({
					type: "datagrams",
					remoteEndpointId: msg.dstEndpointId,
					datagrams: msg.datagrams,
				});
			}
		});

		// The relay's actual forward path: rewrite the received frame in place.
		// Its own buffer (not clientFrame) since forwardDatagramFrame mutates it;
		// the tag reset stands in for receiving a fresh client frame each time.
		const forwardBuf = clientFrame.slice();
		bench("forward (in place)", () => {
			forwardBuf[0] = FrameType.ClientToRelayDatagram;
			forwardDatagramFrame(forwardBuf, PUBKEY);
		});
	});
}
