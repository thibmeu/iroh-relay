/**
 * QUIC variable-length integers (RFC 9000 §16).
 *
 * The two most-significant bits of the first byte encode the total length
 * (1, 2, 4 or 8 bytes); the remaining bits hold the value, big-endian.
 *
 * The relay only ever encodes small frame-type tags (0..=13), which always fit
 * in a single byte, but decoding stays general so we interoperate with any
 * conforming peer.
 */

const MAX_1 = 2 ** 6;
const MAX_2 = 2 ** 14;
const MAX_4 = 2 ** 30;

/** Encodes `value` as a QUIC varint. */
export function encodeVarint(value: number): Uint8Array {
	if (value < 0 || !Number.isSafeInteger(value)) {
		throw new RangeError(`varint out of range: ${value}`);
	}
	if (value < MAX_1) {
		return Uint8Array.of(value);
	}
	if (value < MAX_2) {
		const buf = new Uint8Array(2);
		new DataView(buf.buffer).setUint16(0, value | 0x4000);
		return buf;
	}
	if (value < MAX_4) {
		const buf = new Uint8Array(4);
		new DataView(buf.buffer).setUint32(0, (value | 0x80000000) >>> 0);
		return buf;
	}
	const buf = new Uint8Array(8);
	const dv = new DataView(buf.buffer);
	dv.setBigUint64(0, BigInt(value) | 0xc000000000000000n);
	return buf;
}

/** The number of bytes `encodeVarint(value)` produces. */
export function varintLen(value: number): number {
	if (value < MAX_1) return 1;
	if (value < MAX_2) return 2;
	if (value < MAX_4) return 4;
	return 8;
}

/** Decodes a QUIC varint at `offset`, returning the value and its byte length. */
export function decodeVarint(
	bytes: Uint8Array,
	offset = 0,
): { value: number; length: number } {
	const first = bytes[offset];
	if (first === undefined) {
		throw new RangeError("varint: unexpected end of input");
	}
	const length = 1 << (first >> 6);
	if (offset + length > bytes.length) {
		throw new RangeError("varint: unexpected end of input");
	}
	let value = first & 0x3f;
	for (let i = 1; i < length; i++) {
		value = value * 256 + (bytes[offset + i] as number);
	}
	if (!Number.isSafeInteger(value)) {
		throw new RangeError("varint: value exceeds safe integer range");
	}
	return { value, length };
}
