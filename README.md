# iroh-relay

A TypeScript implementation of the [iroh](https://github.com/n0-computer/iroh)
relay protocol for [Cloudflare Workers](https://workers.cloudflare.com/).

The relay is a packet forwarder (a descendant of Tailscale's DERP). Iroh
endpoints that can't establish a direct QUIC path fall back to relaying their
encrypted UDP datagrams to each other through a shared relay, addressed by their
public key (`EndpointId`). The relay never decrypts payloads; it only routes
opaque datagrams between two connected, authenticated clients.

This implementation targets **relay protocol v2** and authenticates clients via
the challenge handshake (verifying each client owns the secret key for its
endpoint id), then lets all of them through. By default it's an open relay.

## Access control

Two optional env vars gate access; with both empty the relay stays open. A
client gets in by matching either one:

- `RELAY_ALLOWLIST`: comma-separated endpoint ids (hex), matched against the
  endpoint id the handshake proves. This is the hex form `iroh-doctor` prints as
  the node id.
- `RELAY_AUTH_TOKENS`: comma-separated bearer tokens, read from the
  `Authorization: Bearer <token>` header on the `/relay` upgrade or a `?token=`
  query param. It's a secret, so set it with `wrangler secret put RELAY_AUTH_TOKENS`.

> [!WARNING]
> With neither set, this is an open relay: it forwards traffic for any endpoint
> that completes the handshake. It does no rate limiting and makes no uptime or
> performance guarantees, so a public deployment should set an allowlist or
> tokens and sit behind a rate limiter.

## Architecture

Connection state is held in Durable Objects:

- **`RelayShard`**: accepts WebSockets, runs the handshake, and holds the live
  `endpointId → connection` map for the clients on that shard.
- **`RelayDirectory`**: a single, strongly consistent coordinator mapping
  `endpointId → shard`, so a datagram for a peer on another shard can be
  forwarded to the right place.

The entry Worker serves the `/ping` probe and spreads `/relay` WebSocket
upgrades across shards.

## Development

```sh
nvm use 26
npm install
npm test          # vitest, incl. wire-format conformance vectors
npm run typecheck
npm run dev        # wrangler dev
```

### Verifying against the real iroh client

The test suite includes byte-exact wire-format vectors generated from the Rust
reference and an in-runtime integration test that relays a datagram between two
clients. To additionally check interop against the real iroh stack, use
[`iroh-doctor`](https://github.com/n0-computer/iroh-doctor) against a local
`wrangler dev`:

```sh
npm run dev           # serves the relay on http://127.0.0.1:8787

# Point iroh-doctor at the local relay (iroh.config.toml):
#   [[relay_nodes]]
#   url = "http://127.0.0.1:8787"

iroh-doctor --config iroh.config.toml accept --disable-address-lookup --iterations 1
# then, with the printed node id:
iroh-doctor --config iroh.config.toml connect <node-id> \
    --relay-url http://127.0.0.1:8787 --disable-address-lookup
```

Two iroh endpoints will establish a QUIC connection and run a throughput test
bootstrapped through the relay (`Accepted connection from ...` / `Test finished`).

## Protocol

See the reference Rust implementation in
[`n0-computer/iroh`](https://github.com/n0-computer/iroh) under `iroh-relay/`.
The wire format is documented inline in `src/protocol/`.

## License

MIT
