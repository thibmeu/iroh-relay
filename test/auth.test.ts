import { describe, expect, it } from "vitest";
import { admit, bearerToken } from "../src/auth.js";
import type { Env } from "../src/types.js";

const env = (allow?: string, tokens?: string) =>
	({ RELAY_ALLOWLIST: allow, RELAY_AUTH_TOKENS: tokens }) as Env;

const ID = "aa".repeat(32);

describe("admit", () => {
	it("is an open relay when neither list is set", () => {
		expect(admit(env(), ID, undefined)).toBe(true);
	});

	it("admits an allowlisted endpoint and rejects others", () => {
		expect(admit(env(ID), ID, undefined)).toBe(true);
		expect(admit(env(ID), "bb".repeat(32), undefined)).toBe(false);
	});

	it("admits a valid token and rejects a wrong/missing one", () => {
		expect(admit(env(undefined, "sekret"), ID, "sekret")).toBe(true);
		expect(admit(env(undefined, "sekret"), ID, "nope")).toBe(false);
		expect(admit(env(undefined, "sekret"), ID, undefined)).toBe(false);
	});

	it("OR semantics: either gate admits when both are set", () => {
		const e = env(ID, "sekret");
		expect(admit(e, ID, undefined)).toBe(true); // allowlist only
		expect(admit(e, "bb".repeat(32), "sekret")).toBe(true); // token only
		expect(admit(e, "bb".repeat(32), "nope")).toBe(false); // neither
	});
});

describe("bearerToken", () => {
	const req = (init: RequestInit) =>
		new Request("https://r/relay", init) as Request;

	it("reads the Bearer authorization header (case-insensitive scheme)", () => {
		expect(bearerToken(req({ headers: { authorization: "Bearer xyz" } }))).toBe(
			"xyz",
		);
		expect(bearerToken(req({ headers: { authorization: "bearer xyz" } }))).toBe(
			"xyz",
		);
	});

	it("falls back to the ?token= query param", () => {
		expect(bearerToken(new Request("https://r/relay?token=q") as Request)).toBe(
			"q",
		);
	});

	it("returns undefined when absent", () => {
		expect(bearerToken(req({}))).toBeUndefined();
	});
});
