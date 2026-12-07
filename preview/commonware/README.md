# Commonware overlay for the post-quantum preview

The preview's Cargo manifests resolve Commonware from a sibling directory
named `commonware` (`path = "../commonware/..."`). That tree is the
Commonware monorepo at draft pull request #5936,
revision `d049c0f72b7776b9cf19cd4c307d51676ebf3d75` (package version
`2026.11.0`), with the two patches in this directory applied in order:

1. `commonware.patch` starts the native Simplex scheme for each epoch
   through the Glue DKG orchestrator, selects trusted per-epoch codecs in
   DKG discovery, and decodes persisted finalizations in the DKG recovery
   journal and stateful sync plan with the mixed codec. It changes
   `glue/src/dkg/orchestrator/actor.rs`, `glue/src/dkg/probe/actor/{discovery,mod}.rs`,
   `glue/src/dkg/probe/wire.rs`, `glue/src/dkg/state_sync.rs` and
   `glue/src/stateful/actor/syncer/plan.rs`.
2. `commonware-pq-after-activation.patch` serves a certified epoch boundary
   from finalized marshal history when the probe's recovery plan lacks it.
   It adds `glue/src/dkg/probe/actor/service.rs` and another hunk in
   `discovery.rs`.

Together they change seven files, all under `glue/`. Applied to the
unmodified revision, they reproduce the Glue tree the preview was
qualified against byte for byte.

```sh
git clone https://github.com/commonwarexyz/monorepo commonware
git -C commonware fetch origin d049c0f72b7776b9cf19cd4c307d51676ebf3d75
git -C commonware checkout d049c0f72b7776b9cf19cd4c307d51676ebf3d75
git -C commonware apply ../vera/preview/commonware/commonware.patch
git -C commonware apply ../vera/preview/commonware/commonware-pq-after-activation.patch
```

The source archive of the base revision used for the preview has SHA-256
`4fa7086b8dda74dfd57ce7a5ffa59a0bd088643e7098c5162b962699c2e0ae81`.
If the draft revision is no longer fetchable, a copy of that archive is
kept outside the repository with the preview's other material.

The 0.3.0 release depends on reviewed upstream support for mixed-scheme
certificates and these Glue entry points, not on this overlay.
