/**
 * The iroh relay send/recv wire format (protocol v2).
 *
 * After the handshake, every binary WebSocket message is a frame:
 *
 *     varint frame-type tag  ||  payload
 *
 * Data frames are hand-encoded (not postcard); integers are big-endian. See the
 * reference implementation in `iroh-relay/src/protos/relay.rs` and
 * `iroh-relay/src/protos/common.rs`.
 */

import { decode, encode, length as varintLen } from "quicvarint";

/** Frame type tags shared by the handshake and send/recv protocols. */
export const FrameType = {
	ServerChallenge: 0,
	ClientAuth: 1,
	ServerConfirmsAuth: 2,
	ServerDeniesAuth: 3,
	ClientToRelayDatagram: 4,
	ClientToRelayDatagramBatch: 5,
	RelayToClientDatagram: 6,
	RelayToClientDatagramBatch: 7,
	EndpointGone: 8,
	Ping: 9,
	Pong: 10,
	/** Removed in v2 (replaced by Status); never emitted, decode rejected. */
	Health: 11,
	Restarting: 12,
	Status: 13,
} as const;

/** Length of an `EndpointId` (an ed25519 public key), in bytes. */
export const ENDPOINT_ID_LENGTH = 32;

/** Maximum size of a relay packet payload (excluding framing). */
export const MAX_PACKET_SIZE = 64 * 1024;

/** Connection-health status codes (`Status` frame, v2). */
export const Status = {
	Healthy: 0,
	SameEndpointIdConnected: 1,
} as const;

/**
 * One or more datagrams carried in a single frame.
 *
 * `segmentSize` is set only for *batch* datagrams: `contents` then holds
 * multiple equal-sized datagrams concatenated (the last may be shorter).
 * `ecn` is the QUIC ECN codepoint (0 = none, or 1/2/3).
 */
export interface Datagrams {
	ecn: number;
	segmentSize?: number;
	contents: Uint8Array;
}

export type ClientToRelayMsg =
	| { type: "datagrams"; dstEndpointId: Uint8Array; datagrams: Datagrams }
	| { type: "ping"; data: Uint8Array }
	| { type: "pong"; data: Uint8Array };

export type RelayToClientMsg =
	| { type: "datagrams"; remoteEndpointId: Uint8Array; datagrams: Datagrams }
	| { type: "endpointGone"; endpointId: Uint8Array }
	| { type: "ping"; data: Uint8Array }
	| { type: "pong"; data: Uint8Array }
	| { type: "status"; status: number }
	| { type: "restarting"; reconnectInMs: number; tryForMs: number };

/** Error raised when a frame cannot be decoded. */
export class FrameError extends Error {}

// --- ECN -------------------------------------------------------------------

/** Only the three valid ECN codepoints survive a round trip; everything else is 0. */
function normalizeEcn(byte: number): number {
	return byte === 1 || byte === 2 || byte === 3 ? byte : 0;
}

// --- Datagrams -------------------------------------------------------------

function datagramsLen(d: Datagrams): number {
	return 1 + (d.segmentSize !== undefined ? 2 : 0) + d.contents.length;
}

function writeDatagrams(d: Datagrams, buf: Uint8Array, offset: number): number {
	buf[offset++] = normalizeEcn(d.ecn);
	if (d.segmentSize !== undefined) {
		new DataView(buf.buffer, buf.byteOffset).setUint16(offset, d.segmentSize);
		offset += 2;
	}
	buf.set(d.contents, offset);
	return offset + d.contents.length;
}

function readDatagrams(bytes: Uint8Array, isBatch: boolean): Datagrams {
	if (bytes.length < (isBatch ? 3 : 1)) {
		throw new FrameError("datagrams: payload too short");
	}
	const ecn = normalizeEcn(bytes[0] as number);
	let offset = 1;
	let segmentSize: number | undefined;
	if (isBatch) {
		const size = new DataView(bytes.buffer, bytes.byteOffset).getUint16(offset);
		offset += 2;
		// A zero segment size means "single datagram" (matches NonZeroU16::new).
		segmentSize = size === 0 ? undefined : size;
	}
	const datagrams: Datagrams = { ecn, contents: bytes.subarray(offset) };
	if (segmentSize !== undefined) datagrams.segmentSize = segmentSize;
	return datagrams;
}

// --- Shared helpers --------------------------------------------------------

function frame(
	tag: number,
	payloadLen: number,
): {
	buf: Uint8Array;
	offset: number;
} {
	const tagLen = varintLen(tag);
	const buf = new Uint8Array(tagLen + payloadLen);
	buf.set(encode(tag), 0);
	return { buf, offset: tagLen };
}

function expectLen(bytes: Uint8Array, len: number, what: string): void {
	if (bytes.length !== len)
		throw new FrameError(`${what}: expected ${len} bytes`);
}

function assertPacketSize(payloadLen: number): void {
	if (payloadLen > MAX_PACKET_SIZE) {
		throw new FrameError(`frame too large: ${payloadLen} bytes`);
	}
}

function datagramTag(d: Datagrams, single: number, batch: number): number {
	return d.segmentSize !== undefined ? batch : single;
}

// --- Client -> Relay -------------------------------------------------------

export function encodeClientToRelay(msg: ClientToRelayMsg): Uint8Array {
	switch (msg.type) {
		case "datagrams": {
			const tag = datagramTag(
				msg.datagrams,
				FrameType.ClientToRelayDatagram,
				FrameType.ClientToRelayDatagramBatch,
			);
			const { buf, offset } = frame(
				tag,
				ENDPOINT_ID_LENGTH + datagramsLen(msg.datagrams),
			);
			buf.set(msg.dstEndpointId, offset);
			writeDatagrams(msg.datagrams, buf, offset + ENDPOINT_ID_LENGTH);
			return buf;
		}
		case "ping":
		case "pong": {
			expectLen(msg.data, 8, msg.type);
			const tag = msg.type === "ping" ? FrameType.Ping : FrameType.Pong;
			const { buf, offset } = frame(tag, 8);
			buf.set(msg.data, offset);
			return buf;
		}
	}
}

/**
 * Turns a received `ClientToRelayDatagram` frame into the `RelayToClientDatagram`
 * frame to forward to the destination.
 *
 * The two frames have an identical layout, so the common case only needs to flip
 * the frame type and overwrite the destination id with the sender's id. That is
 * done in place, reusing `frame`'s buffer and leaving the (potentially large)
 * payload untouched. Anything other than a canonical single-byte datagram tag
 * falls back to a normal decode and re-encode.
 *
 * `srcEndpointId` is the 32-byte id of the sender. Returns the frame to send,
 * which may be `frame` itself (mutated).
 */
export function forwardDatagramFrame(
	frame: Uint8Array,
	srcEndpointId: Uint8Array,
): Uint8Array {
	const tag = frame[0];
	if (
		(tag === FrameType.ClientToRelayDatagram ||
			tag === FrameType.ClientToRelayDatagramBatch) &&
		frame.length >= 1 + ENDPOINT_ID_LENGTH
	) {
		// Tags 4/5 (client->relay) map to 6/7 (relay->client); the id field, ECN,
		// segment size and payload all keep their positions.
		frame[0] = tag + 2;
		frame.set(srcEndpointId, 1);
		return frame;
	}

	// Non-canonical tag encoding, or too short: decode and re-encode.
	const msg = decodeClientToRelay(frame);
	if (msg.type !== "datagrams") {
		throw new FrameError("not a datagram frame");
	}
	return encodeRelayToClient({
		type: "datagrams",
		remoteEndpointId: srcEndpointId,
		datagrams: msg.datagrams,
	});
}

export function decodeClientToRelay(bytes: Uint8Array): ClientToRelayMsg {
	const { value: tag, usize: length } = decode(bytes);
	const content = bytes.subarray(length);
	assertPacketSize(content.length);
	switch (tag) {
		case FrameType.ClientToRelayDatagram:
		case FrameType.ClientToRelayDatagramBatch: {
			if (content.length < ENDPOINT_ID_LENGTH) {
				throw new FrameError("datagram: missing endpoint id");
			}
			return {
				type: "datagrams",
				dstEndpointId: content.subarray(0, ENDPOINT_ID_LENGTH),
				datagrams: readDatagrams(
					content.subarray(ENDPOINT_ID_LENGTH),
					tag === FrameType.ClientToRelayDatagramBatch,
				),
			};
		}
		case FrameType.Ping:
			expectLen(content, 8, "ping");
			return { type: "ping", data: content };
		case FrameType.Pong:
			expectLen(content, 8, "pong");
			return { type: "pong", data: content };
		default:
			throw new FrameError(`unexpected client->relay frame type: ${tag}`);
	}
}

// --- Relay -> Client -------------------------------------------------------

export function encodeRelayToClient(msg: RelayToClientMsg): Uint8Array {
	switch (msg.type) {
		case "datagrams": {
			const tag = datagramTag(
				msg.datagrams,
				FrameType.RelayToClientDatagram,
				FrameType.RelayToClientDatagramBatch,
			);
			const { buf, offset } = frame(
				tag,
				ENDPOINT_ID_LENGTH + datagramsLen(msg.datagrams),
			);
			buf.set(msg.remoteEndpointId, offset);
			writeDatagrams(msg.datagrams, buf, offset + ENDPOINT_ID_LENGTH);
			return buf;
		}
		case "endpointGone": {
			const { buf, offset } = frame(FrameType.EndpointGone, ENDPOINT_ID_LENGTH);
			buf.set(msg.endpointId, offset);
			return buf;
		}
		case "ping":
		case "pong": {
			expectLen(msg.data, 8, msg.type);
			const tag = msg.type === "ping" ? FrameType.Ping : FrameType.Pong;
			const { buf, offset } = frame(tag, 8);
			buf.set(msg.data, offset);
			return buf;
		}
		case "status": {
			const { buf, offset } = frame(FrameType.Status, 1);
			buf[offset] = msg.status;
			return buf;
		}
		case "restarting": {
			const { buf, offset } = frame(FrameType.Restarting, 8);
			const dv = new DataView(buf.buffer, buf.byteOffset);
			dv.setUint32(offset, msg.reconnectInMs);
			dv.setUint32(offset + 4, msg.tryForMs);
			return buf;
		}
	}
}

export function decodeRelayToClient(bytes: Uint8Array): RelayToClientMsg {
	const { value: tag, usize: length } = decode(bytes);
	const content = bytes.subarray(length);
	assertPacketSize(content.length);
	switch (tag) {
		case FrameType.RelayToClientDatagram:
		case FrameType.RelayToClientDatagramBatch: {
			if (content.length < ENDPOINT_ID_LENGTH) {
				throw new FrameError("datagram: missing endpoint id");
			}
			return {
				type: "datagrams",
				remoteEndpointId: content.subarray(0, ENDPOINT_ID_LENGTH),
				datagrams: readDatagrams(
					content.subarray(ENDPOINT_ID_LENGTH),
					tag === FrameType.RelayToClientDatagramBatch,
				),
			};
		}
		case FrameType.EndpointGone:
			expectLen(content, ENDPOINT_ID_LENGTH, "endpointGone");
			return { type: "endpointGone", endpointId: content };
		case FrameType.Ping:
			expectLen(content, 8, "ping");
			return { type: "ping", data: content };
		case FrameType.Pong:
			expectLen(content, 8, "pong");
			return { type: "pong", data: content };
		case FrameType.Status: {
			if (content.length < 1) throw new FrameError("status: empty payload");
			return { type: "status", status: content[0] as number };
		}
		case FrameType.Restarting: {
			expectLen(content, 8, "restarting");
			const dv = new DataView(content.buffer, content.byteOffset);
			return {
				type: "restarting",
				reconnectInMs: dv.getUint32(0),
				tryForMs: dv.getUint32(4),
			};
		}
		default:
			throw new FrameError(`unexpected relay->client frame type: ${tag}`);
	}
}
