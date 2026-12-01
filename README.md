# attestchain

**End-to-end chain-of-custody auditor for TEE-attested LLM inference.** Given a
client prompt, a response, and a quote from a TEE-attested endpoint (Intel TDX,
AMD SEV-SNP), verify that: the enclave is running the measurement the
vendor's policy advertises; the input bytes the enclave reports match the
client's bytes; the output bytes the enclave reports match the response; and
the signature chain terminates in a hardware root of trust.

![status: initial scaffold](https://img.shields.io/badge/status-initial%20scaffold-lightgrey)
![language: Rust](https://img.shields.io/badge/language-Rust-blue)
![license: MIT](https://img.shields.io/badge/license-MIT-blue)

## Why

TEE-backed inference is being deployed in production right now (Flashbots
BuilderNet / BOB sandbox, Phala, Marlin, Secret Network) and clients are
being asked to trust the vendor's attestation docs. There is no OSS tool
that lets an independent party *actually run* the attestation chain and
report whether it holds.

attestchain is that tool.

## What is in this scaffold

- Core types: `Policy`, `Quote`, `ChainReport`, `Verdict`, `AuditError`.
- `canonical_policy_bytes(policy)` — JSON-sorted canonical serialization
  excluding the self-referential `policy_sha256_hex` field, so a policy
  can carry its own content hash and the audit can recompute it.
- `verify_chain(policy, quote, client_nonce_hex, input_bytes, output_bytes)` —
  checks 1-4 of the pre-registered chain plus the nonce-replay guard:
  policy integrity, measurement match, nonce match, input-sha match,
  output-sha match. The vendor-specific cert-chain verifier (check 5)
  is a follow-up and the verdict is `PendingCertChain` until it lands.
  A quote with an empty nonce causes the audit to refuse (returns
  `Err(AuditError::NoNonceInQuote)`), per the pre-reg's
  replay-indistinguishability rule.
- `attestchain verify <policy.json> <quote.json> <input> <output> --nonce <hex>`
  CLI. Refusal exits 2.
- `docs/PREREGISTRATION.md` with the chain check locked.

Not in this commit (openly tracked):

- Intel DCAP cert-chain verifier (TDX quotes).
- AMD SEV-SNP cert-chain verifier.
- `attestchain verify-live --endpoint <url> --prompt <path>` that drives
  the audit against a running endpoint.
- Fixtures: one captured bundle per public TEE-inference provider.

## Usage (scaffold)

```sh
cargo install --path .
attestchain verify policy.json quote.json input.bin output.bin --nonce <hex>
```

## Tamper benchmark (synthetic, model-free)

`attestchain tamperbench --seed 7 --chains 200 --len 16 --out results/592-tamper-checkpoint.json`
builds seeded synthetic SHA-256-linked record chains (no vendor data) and
applies four tampers. Results in `results/592-tamper-checkpoint.json`:
suffix truncation of 1 to 4 records is detected at rate 0.0
(`/tamper/suffix_truncation_detection_rate_link_only`) by link verification
alone and 1.0 (`/tamper/suffix_truncation_detection_rate_with_checkpoint`) once an
external (length, head-hash) checkpoint is compared. Bit flips, reorders and
injected-clock expiry are detected at rate 1.0 in both modes, and untampered
chains are never rejected. Limit: the chains are synthetic, so this shows a
property of the construction, not of any provider.

## Chain mutation benchmark (synthetic, model-free)

`attestchain chainbench --seed 7 --chains 200 --out results/595-chain-mutation.json`
builds seeded synthetic three-link certificate-chain records (root,
intermediate, leaf; not X.509, hash tags instead of signatures) and applies
four mutations. A full verifier (issuer links, pinned root) detects missing
intermediate at rate 1.0 (`/chain_mutation/missing_intermediate_detection_rate`),
and also swap order, repeated root and self-signed leaf, with a false-reject
rate of 0.0 (`/chain_mutation/full_false_reject_rate`). A leaf-only verifier
detects missing intermediate at rate 0.0
(`/chain_mutation/leaf_only_missing_intermediate_detection_rate`). Limit: this
tests chain-walking logic on synthetic records, not real DCAP or SEV-SNP chains.

## License

MIT. See `LICENSE`.

## Log cost (synthetic, model-free)

`attestchain logcost --seed 7 --out results/631-logcost-compact.json` counts SHA-256
calls for single-record inclusion checks over logs of 64 to 8192 records. Merkle
inclusion grows by 1.0 hash per doubling (`/sweep/merkle_inclusion_hashes_per_doubling`).
Replaying a hash-linked chain to the head grows by a mean factor of 1.979 per doubling
(`/sweep/chain_inclusion_cost_ratio_mean`), with a per-doubling minimum of 1.677
(`/sweep/chain_inclusion_cost_ratio_min`), below the 1.8 bound. Chain append costs 1 hash
per record. Limit: hash counts only, synthetic records, no writer axis.

## Tamper class benchmark (synthetic, model-free)

`attestchain classbench --seed 7 --chains 200 --len 16 --out results/721-tamperclass.json`
applies eight named tamper classes to seeded synthetic SHA-256 hash chains. A link-only
verifier detects 6 of 8 classes at rate 1.0 (`/detection/chain_only_classes_detected`); it
misses tail truncation and prefix rewrite with recomputed downstream hashes at rate 0.0.
Adding an external (length, head-hash) checkpoint detects 8 of 8
(`/detection/checkpoint_classes_detected`), the always-accept baseline detects 0
(`/detection/always_accept_classes_detected`), and no untampered chain is rejected
(`/detection/untampered_false_positive_rate_chain_only`). Limit: synthetic chains and
hand-written tamper classes, so this shows a property of the construction, not of any provider.

## Canonicalisation false-tamper benchmark (synthetic, model-free)

`attestchain canonbench --seed 7 --chains 200 --len 16 --out results/723-canonbench.json`
re-serialises seeded hash-chained JSON records without changing their content. A verifier that
hashes the received bytes reports a false tamper on every chain under key reordering
(`/false_tamper_rate_by_variation/naive_key_order`), whitespace, unicode escapes and number
formatting; a verifier that canonicalises first reports 0.0
(`/false_tamper_rate_by_variation/canonical_key_order`) and still detects a real content change
at rate 1.0 (`/real_flip_detection_rate_canonical`). Limit: the canonical form is a minimal
subset of RFC 8785, not a full implementation, and the records are synthetic.

## Truncation sweep (synthetic, model-free)

`attestchain truncsweep --seed 7 --chains 2000 --len 64 --out results/756-truncsweep.json`
cuts seeded 64-record logs to a random length in 1..63 and checks the cut against the latest
checkpoint, taken every `period` records below the log length. At period 8 the measured
undetected share is 0.1305 (`/truncation_sweep/undetected_share_by_period/8`), against an
analytic 0.12698412698412698 (`/truncation_sweep/analytic_share_by_period/8`). At period 1 it is
0.0175 (`/truncation_sweep/undetected_share_by_period/1`), not 0.0: the cut to the checkpoint
length itself is undetectable. No cut shorter than the last checkpoint went undetected
(`/truncation_sweep/undetected_before_last_checkpoint_count_by_period/8`). Limit: synthetic logs,
a single in-memory checkpoint.

## Checkpoint outage sweep (synthetic, model-free)

`attestchain outagesweep --seed 7 --chains 2000 --len 64 --period 8 --out results/760-outagesweep.json`
drops each checkpoint publication independently with probability q and cuts the log uniformly at random.
At q=0.5 the undetected-truncation share is 0.248 (`/outage_sweep/undetected_share_by_miss_rate/0.5`)
against an analytic 0.25285218253968256 (`/outage_sweep/analytic_share_by_miss_rate/0.5`); with no outage it is 0.1305
(`/outage_sweep/undetected_share_by_miss_rate/0`). The median undetected suffix is 8 records at q=0.5
(`/outage_sweep/median_undetected_suffix_len_by_miss_rate/0.5`). No cut shorter than the last published checkpoint
went undetected. Limit: synthetic logs, independent misses; real outages are bursty.

## Fork detection by gossip (synthetic, model-free)

`attestchain forksweep --seed 7 --trials 2000 --rounds 100 --gossip 0.1 --out results/761-forksweep.json`
serves two valid divergent histories to R readers, each assigned to one branch at random; readers detect the fork
only when a gossip exchange pairs readers holding different heads. At R=8 the median detection round is 2
(`/fork_sweep/median_detection_round_by_readers/8`) and the detected share is 0.992
(`/fork_sweep/detected_share_by_readers/8`) against an analytic 0.9921875
(`/fork_sweep/analytic_limit_share_by_readers/8`). Single-log verification detected 0 forks
(`/fork_sweep/single_log_detected_total`). Limit: synthetic logs, uniform gossip partners, no adversarial
reader placement.

## Replay benchmark (synthetic, model-free)

`attestchain replaybench --seed 7 --receipts 500 --out results/954-replaybench.json`
builds seeded synthetic nonce-bound receipts (hash tags, no vendor data) and replays each one under three verifier
policies. Within-session replay accept rate is 1.0 for no-nonce
(`/replay/accept_rate_by_policy/no_nonce`) and per-session-nonce
(`/replay/accept_rate_by_policy/per_session_nonce`), and 0.0 for per-request-nonce
(`/replay/accept_rate_by_policy/per_request_nonce`). Fresh false-reject rate is 0.0 for all three. Limit: the
policies are modelled in-process, so this shows a property of the nonce scheme, not of any provider.

## Refill sweep (synthetic, model-free)

`attestchain refillsweep --seed 7 --chains 2000 --len 64 --out results/1004-refillsweep.json`
removes the newest k (1 to 8) records of seeded SHA-256-linked logs and appends k fresh valid-linked records.
Chain-only verification detects refills at rate 0.0 (`/refill/detection_rate_by_anchor/chain_only`), a length
(row-id) anchor at 0.0 (`/refill/detection_rate_by_anchor/length_anchor`), and a head-hash anchor at 1.0
(`/refill/detection_rate_by_anchor/head_hash_anchor`), with 0 false rejects on untampered logs
(`/refill/untampered_false_rejects/head_hash_anchor`). Anchor sizes are 8 bytes for length and 32 bytes for
head hash (`/refill/anchor_bytes`). Limit: synthetic logs; this shows a property of the construction, not of any provider.

## Fleet audit-log cost (SIMULATED, model-free)

`attestchain fleetlog --seed 7 --records 64 --max-agents 1024 --out results/1028-fleetlog.json` counts SHA-256 calls on
synthetic records. Appending costs 1 hash per record in both a single global chain and per-agent chains with a Merkle
root. Auditing one agent costs 65536 hashes in the global chain against 75 per-agent at 1024 agents, a ratio of
873.8133333333334 (`/overhead/audit_hash_ratio_at_max_n`), strictly increasing with agent count
(`/overhead/ratio_strictly_increasing`). Limit: this counts hash calls, not wall time, and models no provider.

## Field mutation benchmark (synthetic, model-free)

`attestchain fieldbench --seed 7 --trials 200 --out results/1303-fieldbench.json` mutates one byte of one quote field in
seeded synthetic bundles and runs the real `verify_chain`. The five bound fields (policy hash, measurement, input digest,
output digest, nonce) are rejected at rate 1.0 (`/fields/bound_field_reject_rate`); the two unbound fields (vendor tag,
cert_chain bytes) are accepted as PendingCertChain at rate 1.0 (`/fields/unbound_field_accept_share`), so 5 of 7 quote
fields are covered until the cert-chain verifier lands. Clean bundles are never rejected
(`/fields/clean_false_reject_rate`). Limit: synthetic bundles with hash tags, not vendor quotes.

## Verifier variant benchmark (synthetic, model-free)

`attestchain verifierbench --seed 7 --chains 200 --len 16 --out results/1305-verifierbench.json`
compares a stored-link-only verifier (seq and `prev` against the prior stored hash) with a recompute verifier
(re-derives each hash) on seeded synthetic chains, one mutated record per chain. Pre-registered expectation
(own-hash-rewrite rejected share at most 0.2 for stored-link-only) is falsified: that share is 0.94
(`/verifier/stored_link_only/own_hash_rewrite/rejected_share`), 1.0 for mid-chain records and 0.0 for the final
record, because the next row's `prev` exposes a rewritten hash. Edit-only is rejected at 0.0 by stored-link-only
and 1.0 by recompute; downstream-rewrite is rejected at 0.0 by both without a checkpoint and 1.0 with one
(`/verifier/recompute_with_checkpoint/downstream_rewrite/rejected_share`). The recompute verifier also rejects
own-hash-rewrite at 0.0 on the final record, so the pre-registered 1.0 for it was wrong too. No clean chain is
rejected. Limit: synthetic chains and a single payload edit; shows the construction, not any provider.

## Cross-chain splice benchmark (synthetic, model-free)

`attestchain splicebench --seed 7 --chains 200 --len 16 --out results/1306-splicebench.json`
splices entries from a second valid synthetic chain into a first, with the hash rule either excluding or including a
chain id. A recompute verifier rejects an interior cross-chain entry insertion (neighbours re-linked) at rate 0.0
(`/splice/chain_id_outside_hash/cross_chain_entry/rejected_share`) with the chain id outside the hash and 1.0
(`/splice/chain_id_inside_hash/cross_chain_entry/rejected_share`) inside. Tail append is rejected at 0.0
(`/splice/chain_id_outside_hash/tail_append/rejected_share`) and 1.0
(`/splice/chain_id_inside_hash/tail_append/rejected_share`). An adaptive attacker who recomputes with the victim chain
id is rejected at 0.0 in both variants (`/splice/chain_id_inside_hash/cross_chain_entry_adaptive/rejected_share`), so
the chain id helps only against copied entries when hashes are keyed or signed. Limit: synthetic chains with unkeyed
hashes, not any provider's log.

## Rewind (truncate, append, re-anchor) benchmark (synthetic, model-free)

`attestchain rewindbench --seed 7 --chains 200 --len 16 --out results/1307-rewindbench.json`
truncates 1 to 4 records from a synthetic hash-chained log, appends one honest record and issues a fresh anchor
(count, head hash, unkeyed tag) over the shortened chain. A latest-anchor-only verifier accepts these at rate 1.0
(`/rewind/latest_anchor_only_accepted_share`). A verifier that keeps a map of previously seen anchors (count to head)
accepts 0.0 (`/rewind/seen_count_to_head_map_accepted_share`). A count-only monotonic verifier accepts 0.19
(`/rewind/count_monotonic_accepted_share`): a rewind of one record plus one append returns to the old count, which a
count-only check does not flag, so the pre-registered "count monotonic rejects all" was too strong for that variant.
When the rewind is followed by enough appends to exceed the old count, both count-monotonic and the seen map accept
at 1.0 (`/rewind/scenarios/exceeds_old_count/seen_count_to_head_map/accepted_share`). No untampered chain is rejected
(the `accepted` field under `/rewind/clean_false_reject` counts rejections, 0 in every verifier). Limit: synthetic
logs, unkeyed anchors, and the verifier must have seen the earlier anchors.

## Middle-deletion benchmark (synthetic, model-free)

`attestchain middlebench --seed 7 --chains 200 --len 16 --out results/1309-middlebench.json`
deletes 1 to 4 interior records from a synthetic hash-chained log whose records carry a hashed sequence number, under
three attackers. With stale links, a chain-only verifier flags 1.0 (`/middle_delete/stale_chain_only_flagged_share`).
When the attacker recomputes the links and renumbers the rest, chain-only flags 0.0
(`/middle_delete/recomputed_chain_only_flagged_share`) and a sequence-gap verifier flags 0.0
(`/middle_delete/recomputed_sequence_gap_flagged_share`), while a verifier that checks an externally held entry count
flags 1.0 (`/middle_delete/recomputed_external_count_flagged_share`). With links recomputed but no renumbering, the
sequence-gap verifier flags 1.0 (`/middle_delete/recomputed_no_renumber_sequence_gap_flagged_share`). No untampered
chain is flagged (the `flagged` field under `/middle_delete/clean_false_flag` is 0 for every verifier). Limit:
synthetic logs with unkeyed hashes; a keyed or signed chain changes what the attacker can recompute.

## Segment-deletion benchmark (synthetic, model-free)

`attestchain segmentbench --seed 7 --chains 200 --segments 4 --seglen 8 --out results/1310-segmentbench.json`
splits a synthetic hash-chained log into rotated segments, each with a previous-tail header, and deletes or swaps
whole middle segments. Deleting one middle segment and stripping the next segment's header is flagged by a per-file
verifier at 0.0 (`/segment/middle_drop_stripped_header_per_file_flagged_share`) and by a header-linked verifier that
tolerates a missing header at 0.0 (`/segment/middle_drop_stripped_header_header_tolerant_flagged_share`), while a strict
header-linked verifier flags 1.0 (`/segment/middle_drop_stripped_header_header_strict_flagged_share`) and a manifest
verifier holding the segment count and tail hashes flags 1.0 (`/segment/middle_drop_stripped_header_manifest_flagged_share`).
With the header kept, the per-file verifier still flags 0.0 (`/segment/middle_drop_header_kept_per_file_flagged_share`)
and the tolerant header-linked verifier flags 1.0 (`/segment/middle_drop_header_kept_header_tolerant_flagged_share`).
Swapping two middle segments with headers kept is flagged by the tolerant header-linked verifier at 1.0
(`/segment/middle_swap_header_kept_header_tolerant_flagged_share`). No untampered chain is flagged (the `flagged` field
under `/segment/clean_false_flag` is 0 for every verifier). Limit: synthetic logs with unkeyed hashes; the manifest is
assumed to be held out of the attacker's reach.

## Tail-state benchmark (synthetic, model-free)

`attestchain tailbench --seed 7 --chains 200 --len 16 --out results/1311-tailbench.json`
applies four tail states to a synthetic newline-framed hash-chained log (torn final frame, clean truncation of 1 to 4
records, truncation followed by a re-written end marker, no change) and labels each with a trim-then-verify verifier
that drops an unterminated final frame, verifies the rest and answers crash, tamper or clean. Without an end marker,
clean truncation is labelled crash at 0.0 (`/tail/truncation_no_marker_labelled_crash_share`) and tamper at 0.0
(`/tail/truncation_no_marker_labelled_tamper_share`); it is labelled clean at 1.0
(`/tail/truncation_no_marker_labelled_clean_share`). With an end marker record (count and head hash), truncation is
labelled tamper at 1.0 (`/tail/truncation_with_marker_labelled_tamper_share`) and a torn final frame is labelled crash
at 1.0 (`/tail/torn_final_frame_with_marker_labelled_crash_share`). When the attacker re-writes the marker after
truncating, the marker-aware verifier labels it clean at 1.0 (`/tail/truncation_reanchored_with_marker_labelled_clean_share`).
Untampered logs are labelled clean at 1.0 in both modes (`/tail/unchanged_with_marker_labelled_clean_share`). Limit:
synthetic logs with unkeyed hashes; the marker only helps if the attacker cannot re-write it, which needs a signature
or an externally held count.

## Clock-anomaly benchmark (synthetic, model-free)

`attestchain clockbench --seed 7 --chains 200 --len 16 --out results/1313-clockbench.json`
builds seeded synthetic hash-chained records whose timestamps are part of the hash. Honest chains carry one backward
clock step of 30 s (`/step_s`); separate seeded attacks append a re-hashed record backdated by 5, 30 or 300 s
(`/shifts_s`). A strict-monotonic verifier rejects every honest chain with the step, a false-alarm share of 1.0
(`/clock/strict_false_alarm_share_honest`), against 0.0 for no timestamp check
(`/clock/no_check_false_alarm_share_honest_step`). A 60 s tolerance window rejects none of them
(`/clock/window_large_false_alarm_share_honest_step`) but detects the 30 s backdating at 0.0
(`/clock/window_large_detection_share_backdate_30s`) and the 300 s backdating at 1.0
(`/clock/window_large_detection_share_backdate_300s`). Limit: synthetic chains and unkeyed hashes, so this shows a
property of the construction, not of any logger.

## Record-swap benchmark (synthetic, model-free)

`attestchain reorderbench --seed 7 --chains 200 --len 16 --out results/1314-reorderbench.json`
swaps k disjoint record pairs (k of 1, 2 and 4) in seeded synthetic hash-chained logs and recomputes every link. A
link-only verifier detects none of them, at rate 0.0 (`/reorder/link_only_detected_share_recomputed`). A verifier that
also checks contiguous sequence numbers detects all, at rate 1.0 (`/reorder/seq_check_detected_share_recomputed`).
Neither rejects untampered chains, at rate 0.0 (`/reorder/link_only_false_reject_share_honest`,
`/reorder/seq_check_false_reject_share_honest`). Limit: synthetic chains with unkeyed hashes; an attacker who also
rewrites sequence numbers is not modelled.

## Self-rehash benchmark (synthetic, model-free)

`attestchain rehashbench --seed 7 --chains 200 --len 16 --out results/1316-rehashbench.json`
rewrites one record's payload at each of 16 positions in seeded synthetic hash chains and recomputes that
record's hash and every later link. A link-only verifier detects these at rate 0.0
(`/rehash/detected_share_without_head_digest`); a verifier that also holds a pinned head digest from before the
mutation detects them at rate 1.0 (`/rehash/detected_share_with_head_digest`). Untampered chains are rejected at
rate 0.0 (`/rehash/false_reject_share_honest_with_head_digest`). Limit: synthetic unkeyed hashes, so this shows a
property of the construction, not of any provider.

## Redaction benchmark (synthetic, model-free)

`attestchain redactbench --seed 7 --chains 200 --len 16 --out results/1317-redactbench.json`
removes one seeded field from each of 3200 synthetic 6-field records (`/redaction/records`). A verifier hashing
raw fields accepts a redacted record at share 0.0 (`/redaction/accepted_share_raw_fields`). A verifier hashing
per-field commitments accepts at share 1.0 when the removed field's commitment is kept as a placeholder
(`/redaction/accepted_share_commitment_with_placeholder`) and 0.0 when it is omitted
(`/redaction/accepted_share_commitment_without_placeholder`). A placeholder swapped for a commitment of different
content is accepted at 0.0 by a verifier that recomputes the record hash
(`/redaction/accepted_share_swapped_placeholder_recomputing_verifier`) and at 1.0 by one that only checks retained
fields (`/redaction/accepted_share_swapped_placeholder_retained_only_verifier`). Limit: synthetic records and
unkeyed hashes, so this shows a property of the construction, not of any product.

## Duplicate-record benchmark (synthetic, model-free)

`attestchain dupbench --seed 7 --chains 200 --len 16 --out results/1318-dupbench.json`
inserts a copy of one seeded record at a seeded later position in seeded synthetic hash-chained logs.
A naive copy keeps its old links and is accepted at rate 0.0 by the link-only verifier
(`/duplicate/accepted_share_naive_link_only`). A relinked and renumbered copy is accepted at rate 1.0
by the link-only verifier (`/duplicate/accepted_share_relinked_link_only`) and at rate 1.0 by a
contiguity check (`/duplicate/accepted_share_relinked_contiguity`); a payload-uniqueness check
accepts it at rate 0.0 (`/duplicate/accepted_share_relinked_payload_unique`), with a false-reject
rate of 0.0 on honest chains (`/duplicate/false_reject_share_payload_unique`). Limit: synthetic
payloads are unique by construction, so uniqueness is only usable where real records cannot legitimately repeat.

## Keyed suffix-rewrite benchmark (synthetic, model-free)

`attestchain keyedbench --seed 7 --chains 200 --len 32 --out results/1320-keyedbench.json`
rewrites one seeded record's payload and recomputes every later link, as a writer without the key would. A plain
link-only verifier detects share 0.0 (`/suffix_rewrite/detected_share_linkonly`). A keyed verifier (HMAC-SHA256) detects
share 1.0 (`/suffix_rewrite/detected_share_keyed`). An anchor verifier detects share 1.0 when its anchor is at or after
the rewritten position (`/suffix_rewrite/detected_share_anchor_at_or_after`) and 0.0 when the anchor predates it
(`/suffix_rewrite/detected_share_anchor_before`). No untampered chain was rejected
(`/suffix_rewrite/false_reject_share_keyed` is 0.0). Limit: synthetic chains, and the writer is assumed never to hold the key.

## Payload edit by position benchmark (synthetic, model-free)

`attestchain editbench --seed 7 --chains 200 --len 16 --out results/1321-editbench.json`
edits one record's payload at every position of seeded synthetic hash-chained logs without recomputing any hash.
A successor-link-only verifier detects the final-position edit at share 0.0
(`/position/detected_share_linkonly_last`); adding a pinned head digest raises it to 1.0
(`/position/detected_share_anchored_last`), and a recompute-own-hash verifier detects it at 1.0
(`/position/detected_share_recompute_last`). Interior positions are detected at 1.0 by the link-only verifier
(`/position/detected_share_linkonly_by_position`), and the false-reject share on untampered logs is 0.0
(`/position/false_reject_share_linkonly`). Limit: the logs are synthetic, so this shows a property of the construction,
not of any provider.

## Localisation benchmark (synthetic, model-free)

`attestchain localisebench --seed 7 --chains 200 --len 32 --out results/1332-localisebench.json`
asks which record a failing verifier names, not only whether it fails. After a one-byte payload flip
with no recomputation, the successor-link-only verifier names the edited record at share 0.0
(`/localise/named_share_flip_linkonly`; it detects 0.965 of flips at `/localise/flip/linkonly/detected_share`, since a flip in the
final record is never checked), and the recompute-own-hash verifier names it at share 1.0
(`/localise/named_share_flip_recompute`). After a rewrite with all later hashes recomputed, the
recompute verifier names it at share 0.0 (`/localise/named_share_rewrite_recompute`), the
head-anchored verifier detects at share 1.0 (`/localise/rewrite/anchored/detected_share`) but names the edited record at
share 0.0 (`/localise/named_share_rewrite_anchored`), and the keyed HMAC verifier names it at share 1.0
(`/localise/named_share_rewrite_keyed`). Untampered logs are never rejected
(`/localise/false_reject_share_keyed`). Limit: synthetic records, and "named" depends on the
reporting convention stated in `src/localisebench.rs`.

## Checkpoint cadence benchmark (synthetic, model-free)

`attestchain cadencebench --seed 7 --chains 2000 --out results/1334-cadencebench.json`
draws seeded Poisson record arrivals over a 600 s log, emits a checkpoint every T seconds, and cuts the tail at a
uniform seeded time. At rate 1 per second and T=60 the undetected share is 0.1067
(`/cadence/undetected_share_rate1_t60`), inside the pre-registered 0.05 to 0.15 range and near the analytic 0.1.
The second half of the hypothesis is refuted: at rate 4 per second and T=15 (same rate times interval) the share is
0.0265 (`/cadence/undetected_share_rate4_t15`). The share follows the interval alone
(rate 16 per second, T=60: 0.0995 at `/cadence/undetected_share_rate16_t60`). Limit: synthetic arrivals; cuts that
remove no record are excluded and counted in the results file.

## Burst checkpointing benchmark (synthetic, model-free)

`attestchain burstbench --seed 7 --chains 2000 --out results/1336-burstbench.json`
compares count-based (every 240 records) and time-based (every 60 s) checkpointing at the same mean arrival rate
(4 records per second over 600 s), under Poisson and on/off bursty arrivals (60 s period, 10 percent duty). The
time-policy undetected share of tail cuts is 0.1086 under bursty arrivals (`/bursty/undetected_share_time_policy`) and
0.1035 under Poisson (`/poisson/undetected_share_time_policy`), inside the pre-registered 0.08 to 0.16 range. The
count-policy share is 0.0114 under bursty arrivals (`/bursty/undetected_share_count_policy`) and 0.0525 under Poisson
(`/poisson/undetected_share_count_policy`), so the count policy differs from the time policy by more than 0.03 in both
arms; the pre-registered claim that it differs by at most 0.03 under Poisson is refuted. The pre-registered spread
claim is also refuted: the standard deviation of uncovered records is 15.40 for the time policy under bursty arrivals
(`/bursty/std_uncovered_time_policy`) against 87.06 for the count policy (`/bursty/std_uncovered_count_policy`).
Limit: the burst period equals the time interval, so each 60 s window holds exactly one burst; synthetic arrivals only.

## Stolen-key forgery benchmark (synthetic, model-free)

`attestchain forgedbench --seed 7 --chains 2000 --len 32 --out results/1337-forgedbench.json`
has a writer holding the HMAC key insert k forged records at a uniform seeded position of a 32-record log and re-tag
every later link. A keyed verifier detects 0.0 at k=10 (`/forged/detected_share_k10_keyed`). A prefix anchor at
index 16 detects 0.5125 (`/forged/detected_share_k10_prefix_anchor`), the same at k=1 and k=5, because only insertions
at or before the anchor index change the anchored record. An exact (length, head) checkpoint from the honest log detects
1.0 at k=10 (`/forged/detected_share_k10_checkpoint`). False-reject share on untampered logs is 0.0 for all three. The
pre-registered range 0.40 to 0.57 held. Limit: synthetic logs, one uniform placement rule, and the checkpoint must come
from outside the key holder's reach.

## Sampled-verifier deletion benchmark (synthetic, model-free)

`attestchain sampledbench --seed 7 --chains 2000 --len 32 --out results/1338-sampledbench.json`
deletes k middle records without relinking from seeded 32-record SHA-256-linked logs and checks only a seeded random
fraction of the link checks. At fraction 0.10 a single deleted record is flagged in 0.088 of chains
(`/sampled/detected_share_k1_fraction_0_10`), inside the pre-registered 0.07 to 0.13 range, against 1.0 for the full walk
(`/sampled/detected_share_k1_full_walk`). Four scattered deletions are flagged in 0.374
(`/sampled/detected_share_k4_scattered_fraction_0_10`) and four contiguous deletions, which break one link, in 0.1095
(`/sampled/detected_share_k4_contiguous_fraction_0_10`). The false-alarm share on untampered logs is 0.0
(`/sampled/false_alarm_share_fraction_0_10`). Limit: synthetic logs, unlinked deletions only; a writer who relinks after
deleting is outside this test.

## Truncated-tag forgery benchmark (synthetic, model-free)

`attestchain tagbench --seed 7 --chains 20000 --len 16 --out results/1340-tagbench.json`
replaces the last record's body in seeded HMAC-tagged 16-record logs and sets its stored tag to random bytes. A verifier
comparing only the first 8 bits of the tag accepts the forgery at a share of 0.00355 (`/tag/accepted_share_b8`), exact
interval 0.0027735890377892924 to 0.0044757634533693635 (`/tag/accepted_interval_b8`), which contains the ideal
0.00390625 (`/tag/ideal_share_b8`). At 1 bit the share is 0.50215 (`/tag/accepted_share_b1`) and at 4 bits 0.0608
(`/tag/accepted_share_b4`). The full-tag verifier accepts 0.0 (`/tag/accepted_share_full_tag`) and no untampered log is
rejected at any width (`/tag/false_reject_share_full_tag`). Limit: only the last record is forged, a mid-log forgery
would also have to survive every later recomputed link; synthetic logs only.
