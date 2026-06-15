/**
 * Cryptography for the relay handshake.
 *
 * An `EndpointId` is an ed25519 public key. To prove ownership of it, a client
 * signs a key derived from the server's random challenge (BLAKE3 `derive_key`,
 * not the raw challenge). The domain separation stops a malicious relay from
 * coercing a signature over attacker-chosen bytes. See
 * `iroh-relay/src/protos/handshake.rs`.
 */

import { blake3 } from "@noble/hashes/blake3.js";

const CHALLENGE_CONTEXT = new TextEncoder().encode(
	"iroh-relay handshake v1 challenge signature",
);

const ED25519 = { name: "Ed25519" } as const;

/** The 32-byte message a client signs in response to `challenge` (16 bytes). */
export function deriveChallengeKey(challenge: Uint8Array): Uint8Array {
	return blake3(challenge, { context: CHALLENGE_CONTEXT, dkLen: 32 });
}

/** A fresh 16-byte challenge from a cryptographically secure RNG. */
export function randomChallenge(): Uint8Array {
	return crypto.getRandomValues(new Uint8Array(16));
}

/**
 * Verifies a client's `ClientAuth`: that `signature` over the key derived from
 * `challenge` was made by the secret key for ed25519 public key `publicKey`.
 *
 * Returns `false` (rather than throwing) for any failure, including a malformed
 * public key. Those all count as a legitimate "authentication failed".
 */
export async function verifyChallengeSignature(
	publicKey: Uint8Array,
	signature: Uint8Array,
	challenge: Uint8Array,
): Promise<boolean> {
	try {
		const key = await crypto.subtle.importKey(
			"raw",
			publicKey,
			ED25519,
			false,
			["verify"],
		);
		return await crypto.subtle.verify(
			ED25519,
			key,
			signature,
			deriveChallengeKey(challenge),
		);
	} catch {
		return false;
	}
}
