import { describe, expect, it } from "vitest";
import {
	deriveChallengeKey,
	verifyChallengeSignature,
} from "../src/protocol/crypto.js";
import {
	decodeClientAuth,
	encodeServerChallenge,
	encodeServerConfirmsAuth,
	encodeServerDeniesAuth,
} from "../src/protocol/handshake.js";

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

// Ground-truth vectors generated from the Rust reference stack
// (ed25519-dalek + blake3 + postcard) for SecretKey::from_bytes([42; 32]) and
// challenge [42; 16].
const PUBKEY =
	"197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61";
const CHALLENGE = "2a".repeat(16);
const DERIVED =
	"e17b7ed62b4b8eaeb8ae5b9469cd03527585c4517a3cc02022bf729e1619c9fb";
const SIGNATURE =
	"c830b3a8001dcef6fe3c9109ed652af17d52babab42a304158f04b81e31af7d3" +
	"d638992a6be6cf58eda6d7e86dd0afa36957a1c3409a1e788bf62fa06854cd01";

describe("crypto", () => {
	it("derives the challenge key like Rust blake3::derive_key", () => {
		expect(toHex(deriveChallengeKey(hex(CHALLENGE)))).toBe(DERIVED);
	});

	it("verifies a valid challenge signature from a real iroh key", async () => {
		const ok = await verifyChallengeSignature(
			hex(PUBKEY),
			hex(SIGNATURE),
			hex(CHALLENGE),
		);
		expect(ok).toBe(true);
	});

	it("rejects a signature over the wrong challenge", async () => {
		const ok = await verifyChallengeSignature(
			hex(PUBKEY),
			hex(SIGNATURE),
			hex("00".repeat(16)),
		);
		expect(ok).toBe(false);
	});

	it("rejects a malformed public key without throwing", async () => {
		const ok = await verifyChallengeSignature(
			hex("00".repeat(32)),
			hex(SIGNATURE),
			hex(CHALLENGE),
		);
		expect(ok).toBe(false);
	});
});

describe("handshake postcard codec", () => {
	it("encodes ServerChallenge", () => {
		// tag 0x00 + 16 raw challenge bytes
		expect(toHex(encodeServerChallenge(hex(CHALLENGE)))).toBe(`00${CHALLENGE}`);
	});

	it("encodes ServerConfirmsAuth as a bare tag", () => {
		expect(toHex(encodeServerConfirmsAuth())).toBe("02");
	});

	it("encodes ServerDeniesAuth with a LEB128 length", () => {
		// tag 0x03 + len 0x11 (17) + "signature invalid"
		expect(toHex(encodeServerDeniesAuth("signature invalid"))).toBe(
			"03117369676e617475726520696e76616c6964",
		);
	});

	it("decodes a ClientAuth frame", () => {
		// tag 0x01 + 32B pubkey + 0x40 (len 64) + 64B signature
		const frame = hex(`01${PUBKEY}40${SIGNATURE}`);
		const auth = decodeClientAuth(frame);
		expect(toHex(auth.publicKey)).toBe(PUBKEY);
		expect(toHex(auth.signature)).toBe(SIGNATURE);
	});

	it("rejects a ClientAuth frame with the wrong tag", () => {
		expect(() => decodeClientAuth(hex(`00${PUBKEY}40${SIGNATURE}`))).toThrow();
	});

	it("rejects a ClientAuth frame with a bad signature length", () => {
		expect(() => decodeClientAuth(hex(`01${PUBKEY}20${SIGNATURE}`))).toThrow();
	});
});
