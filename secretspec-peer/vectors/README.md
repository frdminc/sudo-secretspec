# Golden vectors (draft format 0)

Checked-in fixtures for envelope and merge behavior. Phase 1 generates some
vectors from unit tests; opaque binary fixtures can be added under
`envelope/` as the encoding freezes.

Normative rules locked here:

- `op_id = H(peer-op-id-v0 ‖ unsigned_preimage)` where the preimage **excludes**
  `op_id` and `signature`
- `signature = Sign(peer-op-sign-v0 ‖ unsigned_preimage ‖ op_id)`
- Inner plaintext includes same-item `parents` and store-wide `frontier`
