# iroh-relay

A TypeScript implementation of the [iroh](https://github.com/n0-computer/iroh)
relay protocol for [Cloudflare Workers](https://workers.cloudflare.com/).

The relay is a packet forwarder (a descendant of Tailscale's DERP). Iroh
endpoints that can't establish a direct QUIC path fall back to relaying their
encrypted UDP datagrams to each other through a shared relay, addressed by their
public key (`EndpointId`). The relay never decrypts payloads — it only routes
opaque datagrams between two connected, authenticated clients.

This implementation targets **relay protocol v2** and authenticates clients via
the challenge handshake (verifying each client owns the secret key for its
endpoint id), then authorizes all of them — i.e. an open relay.

## Architecture

Connection state is held in Durable Objects:

- **`RelayShard`** — accepts WebSockets, runs the handshake, and holds the live
  `endpointId → connection` map for the clients on that shard.
- **`RelayDirectory`** — a single, strongly-consistent coordinator mapping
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

## Protocol

See the reference Rust implementation in
[`n0-computer/iroh`](https://github.com/n0-computer/iroh) under `iroh-relay/`.
The wire format is documented inline in `src/protocol/`.

## License

MIT OR Apache-2.0
