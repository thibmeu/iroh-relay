import { describe, expect, it } from "vitest";
import { ShardRegistry } from "../src/registry.js";

// A Conn is just an identity here.
const conn = (name: string) => ({ name });

describe("ShardRegistry", () => {
	it("registers and looks up connections", () => {
		const r = new ShardRegistry<{ name: string }>();
		const a = conn("a");
		expect(r.register("aa", a)).toBeUndefined();
		expect(r.get("aa")).toBe(a);
		expect(r.get("bb")).toBeUndefined();
	});

	it("returns the displaced connection on duplicate id", () => {
		const r = new ShardRegistry<{ name: string }>();
		const a1 = conn("a1");
		const a2 = conn("a2");
		expect(r.register("aa", a1)).toBeUndefined();
		expect(r.register("aa", a2)).toBe(a1);
		expect(r.get("aa")).toBe(a2);
	});

	it("notifies recipients of a sender's recipients on unregister", () => {
		const r = new ShardRegistry<{ name: string }>();
		const a = conn("a");
		r.register("aa", a);
		r.recordSent("aa", "bb", "shard-1");
		r.recordSent("aa", "cc", "shard-2");
		const gone = r.unregister("aa", a);
		expect(gone).toEqual([
			{ dst: "bb", shard: "shard-1" },
			{ dst: "cc", shard: "shard-2" },
		]);
		expect(r.get("aa")).toBeUndefined();
	});

	it("does not fire EndpointGone for a connection displaced by a duplicate", () => {
		const r = new ShardRegistry<{ name: string }>();
		const a1 = conn("a1");
		const a2 = conn("a2");
		r.register("aa", a1);
		r.recordSent("aa", "bb", "shard-1");
		r.register("aa", a2); // a2 displaces a1
		// a1's late close must not remove a2 or notify peers.
		expect(r.unregister("aa", a1)).toEqual([]);
		expect(r.get("aa")).toBe(a2);
		// a2 still owns the reverse path.
		expect(r.unregister("aa", a2)).toEqual([{ dst: "bb", shard: "shard-1" }]);
	});

	it("overwrites the shard for a repeated recipient", () => {
		const r = new ShardRegistry<{ name: string }>();
		const a = conn("a");
		r.register("aa", a);
		r.recordSent("aa", "bb", "shard-1");
		r.recordSent("aa", "bb", "shard-9");
		expect(r.unregister("aa", a)).toEqual([{ dst: "bb", shard: "shard-9" }]);
	});
});
