# STREAMING NORMALIZATION CONTRACT — v1 (FROZEN)

Contract epoch 1 · Evidence: MC0-R-STREAMING-CENSUS.md at Runtime HEAD `9b69e8d`.

## Frozen rules

1. **Raw SSE chunk timing is NOT SEMANTIC.** Raw network chunk boundaries are NOT SEMANTIC by
   default. Nothing in the cache layer may interpret chunk timing, inter-arrival gaps, or chunk
   counts as response content.
2. **The cache stores a TERMINAL normalized response, never a transport stream.** There is no
   "stream record", no chunk log, no replay-from-wire-bytes in this contract.
3. **Terminality is a property of the Runtime decode, inherited unchanged**: a stream is usable only
   after its wire terminal (`data: [DONE]` or a non-null `finish_reason`); partial streams raise
   `STREAM_INTERRUPTED`, produce no Proposal, and are never retried — so no partial stream can ever
   reach the capture boundary (MC0R-N7 falsifier).
4. **`stream` remains in V1 key material** (D6): the request sent to the provider differs, so V1
   preserves exact request shape conservatively. This is NOT a claim that streaming changes model
   semantics — the measured evidence says the final normalized object is identical
   (test_s25). A future contract epoch may establish stream/non-stream equivalence and remove the
   distinction **after stronger evidence**; until then no code may merge stream and non-stream
   entries.
5. **Replay of a HIT is silent at the transport layer**: no provider call occurs, so no SSE events
   exist. A future UI may synthesize local presentation events on replay; those events are
   presentation behavior only — they are NOT historical provider timing, carry no provenance, and
   must never be recorded as if the provider had streamed.
6. **Usage asymmetry is preserved as accounting truth**: streamed usage arrives only if the provider
   sends it unprompted (Runtime sends no `stream_options`); a stored entry originating from a stream
   records `streamed_usage_complete: true | false | "unknown"` accordingly (U-1 disposition:
   FREEZE_AROUND, accounting best-effort).

## Future falsifiers (MC1–MC5 obligations)

- **F-S1 (normal):** streamed-to-terminal capture stores the same `semantic` payload as the
  equivalent non-stream capture; both records pass strict schema.
- **F-S2 (violation):** a partial stream (no terminal marker) is presented to the capture boundary.
  **RED:** no durable entry exists; capture refuses; `NON_CACHEABLE` row fires.
- **F-S3 (violation):** an implementation merges a `stream:true` record into a `stream:false`
  lookup. **RED:** request_digest differs (stream is in the canonical request), so the HIT cannot
  occur; if an index merges them, `INCOMPATIBLE_EPOCH`/`CORRUPT_REFUSAL` fires in MC1 tests.
- **F-S4 (violation):** synthesized presentation events are logged as provider events. **RED:**
  provenance layer has no such origin value; schema refuses.
