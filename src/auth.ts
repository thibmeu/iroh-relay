/**
 * Access control: an allowlist of endpoint ids, a set of bearer tokens, or
 * both, supplied as comma-separated env vars. Like the Rust relay's
 * `AccessControl`, the decision happens once, after the handshake proves the
 * endpoint id.
 */

import type { Env } from "./types.js";

function parseList(csv: string | undefined): Set<string> | undefined {
	const items = (csv ?? "")
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
	return items.length ? new Set(items) : undefined;
}

/** Bearer token from the `Authorization` header, else the `?token=` query param. */
export function bearerToken(req: Request): string | undefined {
	const [scheme, token] = (req.headers.get("authorization") ?? "").split(" ");
	if (token && scheme?.toLowerCase() === "bearer") return token;
	return new URL(req.url).searchParams.get("token") ?? undefined;
}

/**
 * Whether to admit a handshake-authenticated client. With neither list set the
 * relay is open and admits everyone; otherwise a client gets in if its endpoint
 * is allowlisted or it presents a known token.
 */
export function admit(
	env: Env,
	endpointHex: string,
	token: string | undefined,
): boolean {
	const allow = parseList(env.RELAY_ALLOWLIST);
	const tokens = parseList(env.RELAY_AUTH_TOKENS);
	if (!allow && !tokens) return true;
	// Set.has is not constant-time; safe only for high-entropy random tokens.
	return (
		Boolean(allow?.has(endpointHex)) ||
		(token !== undefined && Boolean(tokens?.has(token)))
	);
}
