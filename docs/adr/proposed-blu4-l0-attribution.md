# Proposed ADR: Signed collector attribution

Status: proposed. Synthetic examples only.

An enrolled AntiFlock agent already signs deterministic protobuf events and retains the original bytes in its durable queue. A telemetry receiver needs to differentiate a path sample, host publisher evidence, and a native app check, even when two transports relay the same capture.

Use a bounded, versioned native observation payload with one source type (`route`, `host`, `app`) and one original capture origin inside the signed content. Admit producer identity, capture origin and capabilities from independent enrollment policy. A relay preserves original signed bytes and identity, including capture origin; delivery by another transport contributes no new witness. Earlier vectors retain their original meaning and carry unknown origin where the wire omitted it. Keep receiver availability separate from capture and signing time.

Route samples target only administrator-approved endpoint aliases. Bind family and sampling time and keep probe failure, nonresponding hop and unavailable optional ASN enrichment distinct. Host samples express publisher health and provide a strict metadata projection. App retains the current HTTPS probe. Keep raw telemetry in approved private custody. Public fixtures use synthetic aliases only. This proposal confers no effect authorization.

Base `e1cbc46df43d55b7f090655319f9dadbe6353c34`. Installed producer `antiflock-agent`. Shared fixture receiver `fixture-blu4-l0-rx`, host `fixture-vps-01`, generation `1`; case IDs `l0-native-route-v4`, `l0-native-route-v6`, `l0-native-host`, `l0-native-app`, and `l0-relay-host-via-app`. Verify old and new native vectors and signature binding. Live smoke requires independent host enrollment, approved destinations and an authorized receiver.

AI assistance: OpenAI Codex prepared this proposal for maintainer review.
