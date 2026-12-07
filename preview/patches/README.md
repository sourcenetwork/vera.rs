# Patches not applied on this branch

- `vera-pq-wasm-portable.patch` and `vera-pq-wasm-shared.patch` were the
  browser verifier changes against the prototype. Their committed forms
  are in the base branch (`a162da9e17`, `9dca928630`); the patches no
  longer apply and are kept for the browser fixture's record.
- `checked-term-and-cut.patch` is an alternative to the commit
  "Keep durable approvals at the term counter boundary". The two change
  the same term actor, record and refusal code; the preview tree carries
  the latter, and this one does not apply on top of it.
