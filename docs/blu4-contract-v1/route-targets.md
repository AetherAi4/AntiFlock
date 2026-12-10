# Signed route samples

Proposed extension to the [L0 attribution decision](../adr/proposed-blu4-l0-attribution.md)
and the aggregate spool in AntiFlock #139. The native event stream already
signs individual samples. This projection lets a private BLU4 reader verify
the approved alias and status without copying the raw route telemetry or
counting targets as independent origins.

With the BLU4 spool enabled, the agent still publishes one `l0.health`
observation per capture origin and plane per collection cycle. For a route
cycle it also writes a private JSON array at
`route-targets/<aggregate-envelope-sha256-hex>.json`. Each entry signs one L0
sample. Existing receivers continue reading the top-level aggregate files.

To verify a capture:

1. Admit the original aggregate through normal BLU4 signature, enrollment,
   parent, and freshness checks. Hash the exact envelope bytes.
2. Look up the matching bundle. For each entry verify its unpadded base64url
   Ed25519 signature under the capture origin's independently enrolled key.
   The signed message is ASCII `antiflock.blu4-route-target/v1`, one zero
   byte, and the BLU4 canonical JSON bytes of `statement`. Require that
   schema, the admitted host and origin, and the exact `aggregate_digest`.
   Where the L0 payload is available, check its exact SHA-256 against
   `facts_digest`.
3. Compare explicit samples by host, origin, endpoint alias, address family,
   and inventory generation. The generation is decimal text from the
   operator's route inventory. It is distinct from the aggregate chain
   ordinal and does not establish a backend instance identity. The cycle
   clock and order come from the admitted aggregate.
4. To establish a sibling recovery, require B to move from a fault to
   `COMPLETE` in a later cycle and require an explicit fault for A in both
   cycles. Missing, duplicate, or conflicting target samples leave that
   comparison unassessable. The array itself carries no claim of completeness.
   Additional samples from one signer contribute no extra independent votes.

The bundle is published before its aggregate. Readers ignore orphan bundles.
An identical publication is reusable; a conflicting retry cannot overwrite
the earlier bundle. Retain the companion for the same period as its aggregate
and include it when purging the private spool. A live receiver decision and
an independent host effect-ledger export are separate qualification evidence.
