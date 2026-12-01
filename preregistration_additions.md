# Pre-registration additions

## 2026-11-24T12:49:00Z tamper-checkpoint proposal:011f0bca934b980ffccc9c2e0c7ed946088360d8315a3a1a8cfa38ec41a7b3e9

Hypothesis: on a seeded synthetic set of SHA-256-linked attestation-record
chains (no vendor data), suffix truncation of 1 to 4 records is detected in
0 of trials by chain-link verification alone and in all trials once an
external (length, head-hash) checkpoint is compared, while bit flips,
reorders and injected-clock expiry are detected in all trials by both modes.

Pre-registered metric: `/tamper/suffix_truncation_detection_rate_with_checkpoint`.
Expected: equals 1.0 with checkpoint and 0.0 without.

Falsifier: any truncated chain accepted when a checkpoint is supplied, or any
truncated chain rejected by link verification alone.

Command: `cargo run --locked -q --release -- tamperbench --seed 7 --chains 200 --len 16 --out results/592-tamper-checkpoint.json`

## 2026-11-24T12:57:51Z chain-mutation proposal:3d5f4e958881a0c833549bcf0ee7deac0ee94de5763f4901be5da46805f9383e

Hypothesis: on seeded synthetic three-link hash-linked certificate-chain records
(root, intermediate, leaf; not X.509, no vendor data), a verifier that checks each
link's issuer name and key and terminates at a pinned root detects four mutations
(swap order, missing intermediate, repeated root, self-signed leaf) at rate 1.0 with
no false rejects, while a leaf-only verifier that checks just the leaf's signature
against the issuer key the leaf itself carries detects missing-intermediate and
self-signed-leaf at a rate below 0.5 each.

Pre-registered metric: `/chain_mutation/missing_intermediate_detection_rate`.
Expected: full verifier equals 1.0; leaf-only comparator at most 0.5.

Falsifier: any mutation where the full verifier's detection rate is below 1.0, or an
untampered chain rejected (false-reject rate above 0.0).

Command: `cargo run --locked -q --release -- chainbench --seed 7 --chains 200 --out results/595-chain-mutation.json`

## 2026-11-27T06:09:40Z logcost-compact proposal:d6d6ec315bdf1dd9237fa995daa6b14a26d55ac9e2e606976905a2b5cdd55b7c

Hypothesis: on seeded synthetic logs of 64, 128, ..., 8192 records, counting SHA-256
invocations (not wall time) and averaging over 50 seeded random record positions per
length, Merkle inclusion verification against a checkpoint costs exactly 1 more hash per
doubling of log length (mean increment within 0.01 of 1.0), while verifying a random
record's inclusion in a hash-linked chain against the head checkpoint costs a factor of at
least 1.8 more hashes per doubling; chain append costs exactly 1 hash per record.

Pre-registered metric: `/sweep/merkle_inclusion_hashes_per_doubling`.
Expected: equals 1.0 (within 0.01); mean chain inclusion cost ratio per doubling at least 1.8.

Falsifier: Merkle increment outside 0.99 to 1.01, chain ratio below 1.8, or chain append
cost differing from 1 hash per record.

Command: `cargo run --locked -q --release -- logcost --seed 7 --out results/631-logcost-compact.json`

## 2026-11-27T22:05:39Z tamperclass proposal:492af635adaedfe7ecf81f806e92d470b3d9cc08aa73d0d6e7d925aaa057c5d7

Hypothesis: on 200 seeded synthetic hash chains of length 16, a link-only verifier detects
exactly 6 of 8 tamper classes at rate 1.0 (tail truncation and prefix rewrite with recomputed
downstream hashes are missed at rate 0.0), a verifier that also compares an external
(length, head-hash) checkpoint detects all 8 at rate 1.0, the always-accept baseline detects 0,
and no untampered chain is rejected.

Pre-registered metric: `/detection/chain_only_classes_detected`.
Expected: chain-only verifier detects exactly 6 classes; checkpoint verifier detects 8.

Falsifier: chain_only_classes_detected differs from 6, checkpoint classes detected below 8, or
any untampered chain rejected.

Command: `cargo run --locked -q --release -- classbench --seed 7 --chains 200 --len 16 --out results/721-tamperclass.json`

## 2026-11-27T22:12:12Z canonbench proposal:322aed5ace1ba3837d5b82648fa76ee1a660d03021c48853e87cb4faa4db66ea

Hypothesis: on 200 seeded synthetic chains of length 16 whose JSON records are semantically
unchanged but re-serialised (key order, whitespace, unicode escapes, number formatting), a
verifier that hashes the received bytes reports a false tamper on every chain for each of the
four variations (rate 1.0), a verifier that canonicalises (sorted keys, minimal whitespace,
normalised numbers and escapes) before hashing reports 0.0, and the canonicalising verifier
still detects a real one-bit content flip at rate 1.0.

Pre-registered metric: `/false_tamper_rate_by_variation/naive_key_order`.
Expected: 1.0 for the naive verifier under key reordering; canonicalising verifier 0.0 on all
four variations.

Falsifier: naive rate below 1.0 for any variation, canonicalising false-tamper rate above 0.0,
or real content flip detected below rate 1.0.

Command: `cargo run --locked -q --release -- canonbench --seed 7 --chains 200 --len 16 --out results/723-canonbench.json`

## 2026-11-28T00:40:00Z truncsweep proposal:d3bff0eb74efd970cbbc5d7cc5617da290d415bab2ebc54dd68855812e4dee5f

Hypothesis: with logs of 64 records, uniformly random truncation to 1..63 records, and a
checkpoint every 8 records, the measured undetected-truncation share equals the analytic share
(cuts landing at or after the last checkpoint length) to within 0.02 absolute, is above 0 for
every period greater than 1, and is exactly 0.0 at period 1.

Model fixed before running: checkpoints are (length, head-hash) pairs taken at lengths
period, 2*period, ... strictly below the log length (the newest tail has no checkpoint yet);
the verifier compares the truncated log with the latest one. A cut to length L is undetected
iff L >= last checkpoint length. At period 8 the last checkpoint is at 56, so 8 of 63 cut
lengths (56..63) are undetected, 0.127; the proposal text said 7 of 63 and that is
the point of tension: the analytic share computed in code is the reference. At period 1 the
last checkpoint is at 63, so one cut length (63) is undetected, and the "exactly 0.0 at
period 1" clause is expected to fail under this model.

Pre-registered metric: `/truncation_sweep/undetected_share_by_period/8`.
Expected: about 0.11 to 0.13 (expected_range 0.09 to 0.13).

Falsifier: measured share at period 8 differs from the analytic share by more than 0.02, or any
truncation shorter than the last checkpoint length goes undetected, or period 1 yields a nonzero
share.

Command: `cargo run --locked -q --release -- truncsweep --seed 7 --chains 2000 --len 64 --out results/756-truncsweep.json`

## 2026-11-28T00:57:31Z outagesweep proposal:444e697844f6ab0180b6fb7780bb6cafaaa41784d004dff5e410712524f6309e

Hypothesis: with logs of 64 records, checkpoint period 8, each checkpoint publication independently
missed with probability q, and uniformly random truncation to 1..63 records, the undetected-truncation
share at q=0.5 is within 0.03 absolute of the analytic share computed in code, is strictly increasing
across q in 0, 0.1, 0.25, 0.5, 0.75, and exceeds the no-outage share (8/63, about 0.127) at every q > 0.

Model fixed before running: checkpoints exist at lengths 8, 16, ..., 56; each is published with
probability 1-q; a cut to length L is undetected iff no published checkpoint has length greater than L.
Analytic share = mean over L=1..63 of q^m(L), m(L) = number of checkpoints with length > L. The
analytic value at q=0.5 is computed in code and is the reference; the proposal's "about 0.25" is an estimate only.

Pre-registered metric: `/outage_sweep/undetected_share_by_miss_rate/0.5`.
Expected: rises to about 0.25 (expected_range 0.22 to 0.29).

Falsifier: measured share at q=0.5 differs from the analytic share by more than 0.03, or shares are not
strictly increasing in q, or any cut shorter than the last published checkpoint goes undetected.

Command: `cargo run --locked -q --release -- outagesweep --seed 7 --chains 2000 --len 64 --period 8 --out results/760-outagesweep.json`

## 2026-11-28T01:01:46Z forksweep proposal:224a5672b35695815eab6dcb6cda2c099bb06cd2588ad6810e6eb077e12e57c9

Hypothesis: with gossip probability 0.1 per reader per round, readers assigned uniformly at random to one of two
branches, 100 rounds and 2000 trials per reader count, the median detection round among detected forks at R=8
readers is between 1 and 3 and non-increasing across R in 2,4,8,16; the detected share at 100 rounds is within 0.03
of the analytic share (1 - 2^(1-R), the never-split case being undetectable); and single-log verification detects
the fork in 0 of all trials.

Model fixed before running: a writer serves two histories sharing a 4-record prefix and diverging for 4 more
records, each valid on its own. Each reader sees one branch. Each round, each reader independently gossips with
probability 0.1 to a uniformly random other reader; the fork is detected in the first round where any gossip pairs
readers holding different branch heads. The run also reports an exact finite-round analytic share for reference.

Pre-registered metric: `/fork_sweep/median_detection_round_by_readers/8`.
Expected: about 2 (expected_range 1 to 3), decreasing with R.

Falsifier: detected share differs from 1 - 2^(1-R) by more than 0.03 at any R, or the median detection round
increases with R, or single-log verification detects any fork.

Command: `cargo run --locked -q --release -- forksweep --seed 7 --trials 2000 --rounds 100 --gossip 0.1 --out results/761-forksweep.json`

## 2026-11-29T15:31:00Z replaybench proposal:2f587ddab0028989fb1dc4d62109626228565347c2703107aec5eac1ff3426ad

Hypothesis: on seeded synthetic nonce-bound receipts, a per-session-nonce policy accepts 100% of within-session
replays of a valid receipt, a no-nonce policy accepts 100% of replays, and a per-request-nonce policy accepts 0% of
replays, while all three have a fresh-receipt false-reject rate of 0. A constant-accept baseline is reported.

Pre-registered metric: `/replay/accept_rate_by_policy/per_session_nonce`.
Expected: equals 1.0 (expected_range 0.99 to 1.0).

Falsifier: per-session-nonce replay accept rate below 0.99, or per-request-nonce replay accept rate above 0.0, or any
fresh false rejection.

Command: `cargo run --locked -q --release -- replaybench --seed 7 --receipts 500 --out results/954-replaybench.json`

## 2026-11-29T19:54:21Z refillsweep proposal:5c1616feccb237f8414218a3d062fe1e259c7c871fedcaed017809e55350daed

Hypothesis: on seeded 64-record synthetic SHA-256-linked logs where the newest k (1 to 8) records are removed and
replaced by k fresh valid-linked records, chain-only verification and a length (row-id) anchor detect 0% of refills,
while a head-hash anchor detects 100%, with a false-reject rate of 0 on untampered logs. A constant-accept baseline is
reported.

Pre-registered metric: `/refill/detection_rate_by_anchor/length_anchor`.
Expected: equals 0.0 (expected_range 0.0 to 0.01); chain-only 0.0; head-hash anchor 1.0.

Falsifier: length-anchor or chain-only detection above 0.01, head-hash anchor detection below 0.99, or any false
reject on untampered logs.

Command: `cargo run --locked -q --release -- refillsweep --seed 7 --chains 2000 --len 64 --out results/1004-refillsweep.json`

## 2026-11-29T22:00:45Z fleetlog proposal:b578267326c13d4b491732cef3ae57f03edbf4dafa85b870b92aa85cef656a01

Hypothesis: with 64 records per agent, appending costs 1 SHA-256 call per record in both a single global hash-chained
log and per-agent chains anchored by a per-epoch Merkle root, but auditing one agent's records costs N*64 hashes in the
global chain (replay from genesis) against 64 chain hashes plus 1 leaf hash plus log2(N) Merkle-proof hashes per-agent.
At N=1024 the global-to-per-agent audit hash ratio is 65536/75 = 873.8 and grows with N. A constant-accept baseline
(0 hashes) is reported as the degenerate row. SIMULATED, model-free hash counting.

Pre-registered metric: `/overhead/audit_hash_ratio_at_max_n`.
Expected: ratio equals 873.8 at N=1024 (expected_range 850 to 900), strictly increasing with N.

Falsifier: ratio at N=1024 outside 850 to 900, ratio not strictly increasing across N, any valid audit failing
verification, or append hashes per record differing from 1 in either design.

Command: `cargo run --locked -q --release -- fleetlog --seed 7 --records 64 --max-agents 1024 --out results/1028-fleetlog.json`

## 2026-12-01T02:46:31Z fieldbench proposal:9494497acae91ed72cd68d3cc4e4812121c3f920521e97dadc5e9fd91e669775

Hypothesis: against the implemented verify_chain, single-byte mutations of the bound quote fields (policy hash,
measurement, input digest, output digest, nonce) are rejected as Broken at rate 1.0 each, while mutations of the unbound
fields (vendor tag, cert_chain bytes) are accepted as PendingCertChain at rate 1.0, so 5 of 7 mutated quote fields are
rejected until the cert-chain verifier lands. SIMULATED, model-free synthetic bundles.

Pre-registered metric: `/fields/unbound_field_accept_share`.
Expected: equals 1.0 (expected_range 0.95 to 1.0); bound-field reject rate 1.0.

Falsifier: any single-byte mutation of a bound field accepted as PendingCertChain, or unbound-field accept share below 0.95.

Command: `cargo run --locked -q --release -- fieldbench --seed 7 --trials 200 --out results/1303-fieldbench.json`

## 2026-12-01T02:55:07Z verifierbench proposal:0ac90e7088bdc0a025d8de54163c6d11f268c3914548e20915f7793a9936bfed

Hypothesis: on 200 seeded synthetic SHA-256 chains of length 16 with one mutated record each, a stored-link-only
verifier (checks seq and prev against the prior stored hash, never recomputes) rejects own-hash-rewrite mutations at
share at most 0.2 for mid-chain records and 0.0 for the final record; a recompute verifier rejects edit-only and
own-hash-rewrite at 1.0; downstream-rewrite is rejected at 0.0 by both without an external checkpoint; no untampered
chain is rejected. SIMULATED, model-free synthetic chains. Positions: one uniform-random, one mid-chain (1..len-2) and
the final record per chain per attack.

Pre-registered metric: `/verifier/stored_link_only/own_hash_rewrite/rejected_share`.
Expected: at most 0.2 (expected_range 0.0 to 0.2).

Falsifier: stored-link-only rejected share on own-hash-rewrite above 0.2, recompute verifier below 1.0 on
own-hash-rewrite, or any untampered chain rejected by either verifier.

Command: `cargo run --locked -q --release -- verifierbench --seed 7 --chains 200 --len 16 --out results/1305-verifierbench.json`

## 2026-12-01T03:00:07Z splicebench proposal:459e8c3362882300fe82fdf6260d500e0cfcbd8a1e755077c395abdb1d1dcae2

Hypothesis: with the chain id outside the hashed canonical bytes, a recompute verifier rejects 0.0 of cross-chain
single-entry insertions whose neighbours are re-linked (spliced entry copied from a second valid chain, keeping its
own chain-id field; every downstream hash rewritten by the public rule); with the chain id inside the hashed bytes it
rejects at least 0.99; untampered chains are never rejected in either variant. 200 seeded synthetic chains of length
16, interior insertion position. Also reported (no prediction beyond the above): tail append of 1 to 3 entries from a
second chain, verbatim same-position replay, and an adaptive attacker who recomputes with the victim chain id.
SIMULATED, model-free synthetic chains; hashes are unkeyed.

Pre-registered metric: `/splice/chain_id_outside_hash/cross_chain_entry/rejected_share`.
Expected: 0.0 (expected_range 0.0 to 0.05) for chain id outside the hash; at least 0.99 inside.

Falsifier: outside-hash cross_chain_entry rejected share above 0.05, inside-hash share below 0.99, or any untampered chain rejected.

Command: `cargo run --locked -q --release -- splicebench --seed 7 --chains 200 --len 16 --out results/1306-splicebench.json`

## 2026-12-01T03:05:00Z rewindbench proposal:5ecbf4fb0fa62fa325df3b23babedda904ab63fadecde6e9b5793354a7cefd5f

Hypothesis: on 200 seeded synthetic chains of length 16, with a rewind of 1 to 4 records followed by one honest
append and a fresh anchor (count, head hash, tag) over the shortened chain, a latest-anchor-only verifier accepts
every rewind (accepted share 1.0). A history verifier that also compares the new anchor against previously seen
anchors rejects every such rewind (accepted share 0.0; two variants reported: count-monotonic, and seen-count-to-head
map). No untampered chain is rejected by any verifier. Reported separately, no prediction beyond that: a rewind
followed by enough honest appends to exceed the old count (count-monotonic and map verifiers are expected to accept).
SIMULATED, model-free synthetic chains; the anchor tag is an unkeyed hash standing in for a signature.

Pre-registered metric: `/rewind/latest_anchor_only_accepted_share`.
Expected: at least 0.99 (expected 1.0, expected_range 0.99 to 1.0); history-monotonic at most 0.01 on below-count rewinds.

Falsifier: latest-anchor-only accepted share below 0.99, history accepted share above 0.01 on below-count rewinds,
or any untampered chain rejected by either verifier.

Command: `cargo run --locked -q --release -- rewindbench --seed 7 --chains 200 --len 16 --out results/1307-rewindbench.json`

## 2026-12-01T03:20:00Z middlebench proposal:7fcd471d3e386fbcf5392dbf04517fbffca7cf4b7ca53e17a9f7673a370879cc

Hypothesis: on 200 seeded synthetic chains of length 16, with k=1 to 4 middle records deleted, when the attacker
recomputes links and renumbers the remaining records, a chain-only verifier and a sequence-gap verifier flag none
(flagged share 0.0) while a verifier that checks an externally held entry count flags all (1.0). With stale links the
chain-only verifier flags all (1.0). With links recomputed but no renumbering the sequence-gap verifier flags all
(1.0). No untampered chain is flagged by any verifier. SIMULATED, model-free synthetic chains; hashes are unkeyed.

Pre-registered metric: `/middle_delete/recomputed_chain_only_flagged_share` (links recomputed and renumbered attacker).
Expected: 0.0 (expected_range 0.0 to 0.01).

Falsifier: chain-only flagged share above 0.01 under recomputed links, external-count flagged share below 0.99,
stale-link chain-only flagged share below 0.99, or any untampered chain flagged.

Command: `cargo run --locked -q --release -- middlebench --seed 7 --chains 200 --len 16 --out results/1309-middlebench.json`

## 2026-12-01T03:30:43Z segmentbench proposal:81bf31cea62d3aacf4316de180693a0efccd9847344857f5453a0bcbafe82c93

Hypothesis: on 200 seeded synthetic chains of 4 segments of 8 records, deleting one middle segment and stripping the
next segment's previous-tail header is flagged by a per-file verifier and by a header-linked verifier that tolerates a
missing header at share 0.0, while a header-linked strict verifier and a manifest verifier (externally held segment
count and tail hashes) flag all (1.0). With the header kept, the header-linked verifier flags all (1.0) and the
per-file verifier flags none (0.0). Swapping two middle segments with headers kept is flagged by the header-linked
verifier at 1.0. No untampered chain is flagged by any verifier. SIMULATED, model-free synthetic chains; unkeyed hashes.

Pre-registered metric: `/segment/middle_drop_stripped_header_per_file_flagged_share`.
Expected: stays at 0.0 (expected_range 0.0 to 0.01).

Falsifier: per-file or tolerant header-linked flagged share above 0.01 on stripped-header middle deletion, strict
header-linked or manifest flagged share below 0.99, header-kept header-linked share below 0.99, or any untampered
chain flagged.

Command: `cargo run --locked -q --release -- segmentbench --seed 7 --chains 200 --segments 4 --seglen 8 --out results/1310-segmentbench.json`

## 2026-12-01T03:35:03Z tailbench proposal:50a7d5e3db7e398fd85d799807fd54cca0f3713d5ae54e722f1ab8605b2f2e46

Hypothesis: on 200 seeded synthetic hash-chained logs of 16 newline-framed records, a trim-then-verify verifier (drops an
unterminated final frame, verifies the rest, labels crash, tamper or clean) labels every seeded clean truncation of 1 to
4 records as clean when the log has no end marker (crash-labelled share 0.0 and tamper-labelled share 0.0). With an end
marker record (count and head hash) it labels at least 0.95 of clean truncations as tamper while still labelling every
torn final frame as crash. Truncation followed by a re-written marker is labelled clean in both modes. Untampered logs
are labelled clean in both modes. SIMULATED, model-free synthetic logs; unkeyed hashes.

Pre-registered metric: `/tail/truncation_no_marker_labelled_crash_share`.
Expected: 0.0 (expected_range 0.0 to 0.05).

Falsifier: truncation_no_marker_labelled_crash_share above 0.05, or the with-marker tamper-labelled share of truncations
below 0.95, or any torn final frame not labelled crash with a marker-aware verifier.

Command: `cargo run --locked -q --release -- tailbench --seed 7 --chains 200 --len 16 --out results/1311-tailbench.json`

## 2026-12-01T03:41:42Z clockbench proposal:3d9b587c412509b97238c2e37c005328ec6fbcc812c4dd88f1aee0e98230c2b7

Hypothesis: on 200 honest seeded synthetic hash-chained logs of 16 records, each with one seeded backward clock step
larger than the smaller tolerance window, a strict-monotonic timestamp verifier rejects every chain (false-alarm
share 1.0) while a no-timestamp-check verifier rejects none (0.0). A tolerance window at least as large as the step
rejects none of the honest chains but misses seeded backdating attacks whose shift is within the window. SIMULATED,
model-free synthetic chains; unkeyed hashes.

Pre-registered metric: `/clock/strict_false_alarm_share_honest`.
Expected: 1.0 (expected_range 0.95 to 1.0).

Falsifier: strict-monotonic false-alarm share on honest chains with a seeded backward step below 0.95, or a tolerance
window at least as large as the step rejecting any honest chain.

Command: `cargo run --locked -q --release -- clockbench --seed 7 --chains 200 --len 16 --out results/1313-clockbench.json`

## 2026-12-01T03:45:54Z reorderbench proposal:2012b4e4e89c413d66c7a833b4917a2938058e5212a89d4fa0df8dd4ea4e22c0

Hypothesis: when k seeded record pairs are swapped in 200 seeded synthetic hash-chained logs of 16 records and every
later link is recomputed, a link-only verifier detects none of the swapped chains (detected share 0.0) while a
verifier that also checks contiguous sequence numbers detects all of them (1.0), and neither rejects untampered
chains. SIMULATED, model-free synthetic chains; unkeyed hashes.

Pre-registered metric: `/reorder/link_only_detected_share_recomputed`.
Expected: 0.0 (expected_range 0.0 to 0.05).

Falsifier: link-only detected share above 0.05 on swapped chains with recomputed links, or the sequence-checking
verifier detecting fewer than 0.95 of them, or any untampered chain rejected.

Command: `cargo run --locked -q --release -- reorderbench --seed 7 --chains 200 --len 16 --out results/1314-reorderbench.json`

## 2026-12-01T03:51:45Z rehashbench proposal:87cb30413de3255b5080550a77571e91de2f4416552e2682a88ac501f384b24e

Hypothesis: on 200 seeded synthetic hash-chained logs of 16 records, with one payload rewritten at a seeded position and
its own hash and all later links recomputed, a link-only verifier detects none (detected share 0.0) at every position,
while a verifier holding a pinned head digest from before the mutation detects all of them (1.0), and neither rejects
untampered chains. SIMULATED, unkeyed hashes.

Pre-registered metric: `/rehash/detected_share_without_head_digest`.
Expected: 0.0 (expected_range 0.0 to 0.05); head-digest detected share at least 0.95.

Falsifier: link-only detected share above 0.05 on self-rehashed mutations, or the head-digest verifier detecting fewer
than 0.95 of them, or any untampered chain rejected.

Command: `cargo run --locked -q --release -- rehashbench --seed 7 --chains 200 --len 16 --out results/1316-rehashbench.json`

## 2026-12-01T03:55:37Z redactbench proposal:618a35bbb0b60a1fbaf30e3c0bef82807d92ed53eda886eea09daeb2ce6458ac

Hypothesis: on 200 seeded synthetic records with 6 fields each and one seeded field removed, a verifier hashing the raw
fields rejects every redacted record (accepted share 0.0), a verifier hashing per-field commitments accepts every
redacted record when the removed field's commitment is kept as a placeholder (accepted share 1.0), and rejects every
one when the placeholder is omitted (accepted share 0.0). A commitment replaced by one of different content is
accepted only if the verifier does not recompute commitments from retained fields; the bench reports that separately.
SIMULATED, model-free synthetic records; unkeyed hashes.

Pre-registered metric: `/redaction/accepted_share_commitment_with_placeholder`.
Expected: 1.0 (expected_range 0.95 to 1.0); raw-field accepted share 0.0.

Falsifier: commitment-with-placeholder accepted share below 0.95, or raw-field accepted share above 0.0, or
placeholder-omitted accepted share above 0.0.

Command: `cargo run --locked -q --release -- redactbench --seed 7 --chains 200 --len 16 --out results/1317-redactbench.json`

## 2026-12-01T03:59:38Z dupbench proposal:047eb4e2f2f12ec6bc77be0615b13922f19f2dda0c7fac9399a6d378e1f50d10

Hypothesis: on seeded synthetic chains (200 chains, length 16, seed 7) with one duplicated record inserted at a seeded
later position, a link-only verifier accepts 0.0 of naive copies (copy keeps its old links) but accepts 1.0 of
relinked-and-renumbered copies; a contiguity check alone also accepts 1.0 of relinked-and-renumbered copies; only a
payload-uniqueness check detects them (accepted share 0.0), with a false-reject share of 0.0 on honest chains.
SIMULATED, model-free synthetic records; unkeyed hashes.

Pre-registered metric: `/duplicate/accepted_share_relinked_link_only`.
Expected: 1.0 (expected_range 1.0 to 1.0).

Falsifier: link-only accepts less than 1.0 of relinked-and-renumbered duplicates, or payload-uniqueness accepts more
than 0.0 of them, or any verifier rejects an honest chain.

Command: `cargo run --locked -q --release -- dupbench --seed 7 --chains 200 --len 16 --out results/1318-dupbench.json`

## 2026-12-01T04:06:32Z keyedbench proposal:58cdcb0978ad353e94c000cc67f07e4e0ae32ce4263c85bdbf4b087ced125ebe

Hypothesis: on 200 seeded synthetic chains of 32 records (seed 7), after a payload rewrite at a seeded position with all
later links recomputed by a writer without the key, a plain link-only verifier detects share 0.0, a keyed verifier
(HMAC-SHA256 built on sha2) detects share 1.0, and an anchor verifier detects share 1.0 when its anchor is at or after
the rewritten position and 0.0 when the anchor predates it; no untampered chain is rejected by any verifier.
SIMULATED, model-free synthetic records.

Pre-registered metric: `/suffix_rewrite/detected_share_linkonly`.
Expected: link-only detected share equals 0.0 (expected_range 0.0 to 0.05); keyed detected share at least 0.99.

Falsifier: link-only detected share above 0.05, keyed detected share below 0.99, an anchor verifier with anchor after the
rewrite position detecting below 0.99 or one with an earlier anchor detecting above 0.05, or any untampered chain rejected.

Command: `cargo run --locked -q --release -- keyedbench --seed 7 --chains 200 --len 32 --out results/1320-keyedbench.json`

## 2026-12-01T04:10:59Z editbench proposal:7d5f77a0966837e42373d76312de1bdad5764cb2815cb8423a6c10457d84e717

Hypothesis: on 200 seeded synthetic hash-chained logs of 16 records (seed 7), a payload edit with no hash recomputation
is detected by a successor-link-only verifier (record i's recomputed hash must equal record i+1's prev) at share 1.0 for
positions 0 to 14 and share 0.0 for the final position (15); adding a pinned head digest raises the final-position share
to 1.0; a recompute-own-hash verifier detects every position at share 1.0; no untampered log is rejected by any of the three.
SIMULATED, model-free synthetic records.

Pre-registered metric: `/position/detected_share_linkonly_last`.
Expected: 0.0 (expected_range 0.0 to 0.05).

Falsifier: detected_share_linkonly_last above 0.05, any interior position below 1.0 for the link-only verifier, the anchored
final-position share below 1.0, or any false reject on untampered logs.

Command: `cargo run --locked -q --release -- editbench --seed 7 --chains 200 --len 16 --out results/1321-editbench.json`

## 2026-12-01T05:10:30Z localisebench proposal:ca9f5c94475ffc906a9314c835b726c1c35afc8150f65afcf249ebcebfcd3913

Hypothesis: on 200 seeded synthetic hash-chained logs of 32 records (seed 7), after a single-byte flip in a record's
payload at a seeded position k with no hash recomputation, a successor-link-only verifier (record i recomputed hash must
equal record i+1 prev) names the edited record k as its first failing index at share 0.0 (it names k+1, or detects
nothing when k is final), while a recompute-own-hash verifier names k at share 1.0; after a recomputed rewrite at k,
plain and recompute verifiers detect at share 0.0, a head-anchored verifier detects at 1.0 but names k at share 0.0
(it fails only at the head), and a keyed HMAC verifier names k at share 1.0; no untampered log is rejected by any mode.
SIMULATED, model-free synthetic records.

Pre-registered metric: `/localise/named_share_flip_linkonly`.
Expected: named-k share for the link-only verifier on a single-byte flip equals 0.0 (expected_range 0.0 to 0.05).

Falsifier: link-only named-k share above 0.05, recompute named-k share on flips below 0.99, anchored named-k share on
recomputed rewrites above 0.05, keyed named-k share on rewrites below 0.99, or any false reject on untampered logs.

Command: `cargo run --locked -q --release -- localisebench --seed 7 --chains 200 --len 32 --out results/1332-localisebench.json`

## 2026-12-01T05:16:29Z cadencebench proposal:8fcb48d5e4085c8e47f761e1d65caad3bfb64fbfffa0d9487b29358bbebcee83

Hypothesis: on 2000 seeded synthetic Poisson record logs over 600 s (seed 7), with a checkpoint emitted every T seconds
(checkpoint at kT covers records that arrived before kT, for kT < 600), a tail cut at a uniform seeded time that removes
at least one record is fully undetected (no checkpoint covers any cut record) at a share between 0.05 and 0.15 at
rate 1 per second and T=60, and the share depends on rate times interval rather than interval alone. SIMULATED, model-free.

Pre-registered metric: `/cadence/undetected_share_rate1_t60`.
Expected: about 0.10 (expected_range 0.05 to 0.15).

Falsifier: share at rate 1, T=60 outside 0.05 to 0.15, or share at rate 4, T=15 differing from the rate 1, T=60 share
by more than 0.03 (rate times interval held at 60 records).

Command: `cargo run --locked -q --release -- cadencebench --seed 7 --chains 2000 --out results/1334-cadencebench.json`

## 2026-12-01T05:24:40Z burstbench proposal:85a2c47264d8c1722799bd202f5f603f446f072dd2b7a6c235a348eef60553d7

Hypothesis: on 2000 seeded synthetic 600 s logs (seed 7, mean rate 4 records/s; bursty arrivals are on/off with a
60 s period, 10 percent duty at 10x the off-duty-averaged rate, seeded random phase), the time-based policy (T=60 s)
leaves an undetected share of tail cuts (cuts removing at least one record, uniform seeded cut time) between 0.08 and
0.16 under both Poisson and bursty arrivals, while the count-based policy (N=240 records, matched mean interval)
differs from the time policy by more than 0.03 under bursty arrivals and by at most 0.03 under Poisson; the standard
deviation across chains of records uncovered at log end is larger under bursty arrivals for the time policy than for
the count policy. SIMULATED, model-free.

Pre-registered metric: `/bursty/undetected_share_time_policy`.
Expected: about 0.10 (expected_range 0.08 to 0.16).

Falsifier: time-policy share under bursty arrivals outside 0.08 to 0.16, or count-policy share within 0.03 of the time
policy under bursty arrivals.

Command: `cargo run --locked -q --release -- burstbench --seed 7 --chains 2000 --out results/1336-burstbench.json`

## 2026-12-01T05:28:34Z forgedbench proposal:3d5d62e85bbdef8552ce19f184116f3c557ae8b6a7b406a7722a7d3f3e114f92

Hypothesis: on 2000 seeded synthetic 32-record HMAC-tagged logs (seed 7), a writer holding the stolen key inserts k forged
records at a uniform seeded position (0 to 32, 33 positions) and re-tags every later link. The keyed verifier detects 0.0
at k=10; a prefix anchor at index 16 (hash held from the honest log) detects only insertions placed at or before the
anchor index, so the detected share at k=10 lies between 0.40 and 0.57; an exact (length, head) checkpoint taken after
the last honest record detects 1.0 at every k in {1, 5, 10}; false-reject share on untampered logs is 0.0. SIMULATED, model-free.

Pre-registered metric: `/forged/detected_share_k10_prefix_anchor`.
Expected: about 0.485 (expected_range 0.40 to 0.57).

Falsifier: prefix-anchor share at k=10 outside 0.40 to 0.57, any detection by the keyed verifier, any miss by the exact
checkpoint, or a false reject on untampered logs.

Command: `cargo run --locked -q --release -- forgedbench --seed 7 --chains 2000 --len 32 --out results/1337-forgedbench.json`

## 2026-12-01T05:32:44Z sampledbench proposal:40ed040c3cfe476c430192f1bea17b7ecca07fe4399a1d461a1ff7ad0ac9d25c

Hypothesis: on 2000 seeded synthetic 32-record SHA-256-linked logs (seed 7), k middle records are deleted without
relinking. A verifier recomputing a seeded random 10 percent of the link checks flags a single deleted record in
about 10 percent of chains (between 0.07 and 0.13), a k=4 scattered deletion in about 1-(0.9)^4, and a k=4 contiguous
deletion (one broken link) again in about 10 percent; the full walk flags 1.0 and the untampered false-alarm share is 0.0.
SIMULATED, model-free.

Pre-registered metric: `/sampled/detected_share_k1_fraction_0_10`.
Expected: about 0.10 (expected_range 0.07 to 0.13).

Falsifier: k=1 share at fraction 0.10 outside 0.07 to 0.13, any false alarm on untampered logs, or a full-walk miss.

Command: `cargo run --locked -q --release -- sampledbench --seed 7 --chains 2000 --len 32 --out results/1338-sampledbench.json`

## 2026-12-01T05:39:03Z tagbench proposal:9fcdc70138a97f32fab05361b0299b70268bf195aa124d9e0dfbe84a699bb335

Hypothesis: on 20000 seeded synthetic 16-record HMAC-tagged logs (seed 7), the last record's body is replaced and its
stored tag set to 32 random bytes. A verifier comparing only the first 8 bits of each stored tag accepts the forged
record at a share whose exact 95% interval contains 2^-8 (0.0039); the full-tag verifier accepts none; no untampered
log is rejected at any compared width b in {1, 2, 4, 8, 12, 16}. SIMULATED, model-free.

Pre-registered metric: `/tag/accepted_share_b8`.
Expected: about 0.0039 (expected_range 0.001 to 0.009).

Falsifier: the exact interval at b=8 excludes 2^-8, any untampered log is rejected, or the full-tag verifier accepts a forged record.

Command: `cargo run --locked -q --release -- tagbench --seed 7 --chains 20000 --len 16 --out results/1340-tagbench.json`
