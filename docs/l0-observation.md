# Enrolled L0 observation candidate

The event kind is `telemetry.l0_observed`. Its `Any` is `type.googleapis.com/google.protobuf.BytesValue`. Use deterministic protobuf and the existing `antiflock.event.v1` signing domain. The contained value is at most 4,096 bytes of compact ASCII JSON with lexically sorted keys. Preserve the six fields `capture_origin`, `fields`, `observation_id`, `resource_generation`, `schema` (`antiflock.l0-observation/v1`), and `source_type`. The source type is `route`, `host`, or `app`. The envelope is DETECTED and OPERATOR_PRIVATE. The receiver pins the producer and original origin from enrollment independently. Forward the original event unchanged through relays. Legacy vectors retain their original byte contract.

Opt in to path sampling on an enrolled Linux agent with `--interval 60s --l0-route-inventory <private-file>` and the existing mTLS submit flags. The file must be private and contain compact, sorted JSON. Its shape is shown with reserved, synthetic addresses:

```json
{"capture_origin":"fixture-route","generation":1,"targets":[{"address":"192.0.2.10","alias":"fixture-backend-a"},{"address":"2001:db8::10","alias":"fixture-backend-a"},{"address":"198.51.100.10","alias":"fixture-backend-b"}]}
```

Use independently approved numeric destinations and an approved ICMP path probe. The executable uses the Linux traceroute command with an explicit family, a deadline and 16 hops maximum. The signed path contains an endpoint alias, family, elapsed collection milliseconds, ordered hop commitments or a missing-hop marker, path status, and the explicit ASN availability state. Optional `--l0-asn-catalog` and `--l0-asn-pin` select a local, independently pinned compact JSON catalog of `{"asn":64512,"prefix":"192.0.2.0/24"}` entries. Longest-prefix matches annotate the ordered hops. Zero means unavailable. Provenance is the exact catalog digest when supplied, and `UNAVAILABLE` otherwise. Route comparisons operate on hop commitments alone, so an unavailable ASN lookup cannot produce route drift. Keep hop commitments private.

The host and HTTPS payload shapes are available for enrolled producer integration. Host payloads distinguish event publisher and snapshot table and convey readiness separately from the count. This branch's installed collection flag enables the route collector. Native osquery and HTTPS forwarding require their own integration and qualification.

## BLU4 observations from L0

With `--blu4-spool-dir <private-dir> --blu4-host-id <host>` alongside the route inventory, the agent also writes each L0 route payload as a [BLU4 contract v1](https://github.com/AetherAi4/Predator/blob/feat/blu4-contract-v1/docs/research/blu4-contract-v1.md) `blu4.observation/v1`, signed with the node key as the payload's capture origin. Each origin's observations chain: the first is a root, each later one names the previous envelope digest as `parent` with the next `generation`. The plane is the L0 source type. Every L0 source reports the one rule `l0.health`, so independent planes can agree about a host: a route is `healthy` when `COMPLETE` and `firing` when `INCOMPLETE` or `FAILED`; a host is healthy when `READY`; an app probe is healthy on HTTP 200–399. The L0 payload stays local; only its SHA-256 is public, as `facts_digest`. Enroll the node's public key with the receiver as a `sensor` for the `route` plane.

Status: built-not-run on an enrolled host. `internal/model/blu4_observation_test.go` reproduces the pinned contract vectors byte for byte.
