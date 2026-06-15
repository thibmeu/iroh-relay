/**
 * The relay handshake wire format (postcard-encoded frames).
 *
 * Each frame is a QUIC-varint frame-type tag followed by a postcard payload.
 * Note postcard uses its own LEB128 varints for lengths — distinct from the
 * QUIC varint used for the tag. See `iroh-relay/src/protos/handshake.rs`.
 *
 * We implement only the challenge path (the key-material 0-RTT path needs TLS
 * keying-material export, unavailable on Workers):
 *
 *   server -> ServerChallenge -> client
 *   client -> ClientAuth      -> server
 *   server -> ServerConfirmsAuth | ServerDeniesAuth -> client
 */

import { ENDPOINT_ID_LENGTH, FrameType } from "./framing.js";
import { decodeVarint, encodeVarint, varintLen } from "./varint.js";

const CHALLENGE_LENGTH = 16;
const SIGNATURE_LENGTH = 64;

/** Error raised when a handshake frame cannot be decoded. */
export class HandshakeError extends Error {}

// --- postcard LEB128 (unsigned) -------------------------------------------

function encodeLeb128(value: number): Uint8Array {
	const out: number[] = [];
	let v = value;
	do {
		let byte = v & 0x7f;
		v = Math.floor(v / 128);
		if (v !== 0) byte |= 0x80;
		out.push(byte);
	} while (v !== 0);
	return Uint8Array.from(out);
}

function decodeLeb128(
	bytes: Uint8Array,
	offset: number,
): { value: number; length: number } {
	let value = 0;
	let shift = 1;
	let i = offset;
	for (;;) {
		const byte = bytes[i];
		if (byte === undefined) throw new HandshakeError("LEB128: unexpected end");
		value += (byte & 0x7f) * shift;
		i++;
		if ((byte & 0x80) === 0) break;
		shift *= 128;
	}
	return { value, length: i - offset };
}

// --- Server -> client frames (encode) -------------------------------------

function tagged(tag: number, payload?: Uint8Array): Uint8Array {
	const tagLen = varintLen(tag);
	const buf = new Uint8Array(tagLen + (payload?.length ?? 0));
	buf.set(encodeVarint(tag), 0);
	if (payload) buf.set(payload, tagLen);
	return buf;
}

export function encodeServerChallenge(challenge: Uint8Array): Uint8Array {
	if (challenge.length !== CHALLENGE_LENGTH) {
		throw new HandshakeError(`challenge must be ${CHALLENGE_LENGTH} bytes`);
	}
	return tagged(FrameType.ServerChallenge, challenge);
}

export function encodeServerConfirmsAuth(): Uint8Array {
	return tagged(FrameType.ServerConfirmsAuth);
}

export function encodeServerDeniesAuth(reason: string): Uint8Array {
	const utf8 = new TextEncoder().encode(reason);
	const len = encodeLeb128(utf8.length);
	const payload = new Uint8Array(len.length + utf8.length);
	payload.set(len, 0);
	payload.set(utf8, len.length);
	return tagged(FrameType.ServerDeniesAuth, payload);
}

// --- Client -> server frame --------------------------------------------------

export interface ClientAuth {
	publicKey: Uint8Array;
	signature: Uint8Array;
}

/**
 * Encodes a `ClientAuth` frame: the client's public key followed by its
 * signature (serde_bytes, so LEB128 length-prefixed) over the challenge key.
 * Used by relay clients; the relay itself only decodes these.
 */
export function encodeClientAuth(
	publicKey: Uint8Array,
	signature: Uint8Array,
): Uint8Array {
	const len = encodeLeb128(signature.length);
	const payload = new Uint8Array(
		publicKey.length + len.length + signature.length,
	);
	payload.set(publicKey, 0);
	payload.set(len, publicKey.length);
	payload.set(signature, publicKey.length + len.length);
	return tagged(FrameType.ClientAuth, payload);
}

/** Decodes a `ClientAuth` frame, validating its tag and field lengths. */
export function decodeClientAuth(bytes: Uint8Array): ClientAuth {
	const { value: tag, length: tagLen } = decodeVarint(bytes);
	if (tag !== FrameType.ClientAuth) {
		throw new HandshakeError(`expected ClientAuth frame, got tag ${tag}`);
	}
	let offset = tagLen;

	if (bytes.length < offset + ENDPOINT_ID_LENGTH) {
		throw new HandshakeError("ClientAuth: missing public key");
	}
	const publicKey = bytes.subarray(offset, offset + ENDPOINT_ID_LENGTH);
	offset += ENDPOINT_ID_LENGTH;

	const { value: sigLen, length: lenBytes } = decodeLeb128(bytes, offset);
	offset += lenBytes;
	if (sigLen !== SIGNATURE_LENGTH) {
		throw new HandshakeError(
			`ClientAuth: signature must be ${SIGNATURE_LENGTH} bytes`,
		);
	}
	if (bytes.length < offset + SIGNATURE_LENGTH) {
		throw new HandshakeError("ClientAuth: truncated signature");
	}
	const signature = bytes.subarray(offset, offset + SIGNATURE_LENGTH);

	return { publicKey, signature };
}
