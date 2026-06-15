import type { RelayDirectory } from "./relay-directory.js";
import type { RelayShard } from "./relay-shard.js";

export interface Env {
	RELAY_SHARD: DurableObjectNamespace<RelayShard>;
	RELAY_DIRECTORY: DurableObjectNamespace<RelayDirectory>;
	/** Number of shards connections are spread across. */
	SHARD_COUNT: string;
}
