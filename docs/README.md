# Vera documentation

[Search the guides](https://github.com/search?q=repo%3Asourcenetwork%2Fvera.rs+path%3Adocs%2F&type=code) · [Client API](https://docs.rs/vera-client/) · [Light client API](https://docs.rs/vera-light-client/)

Start with the [architecture diagrams](architecture.md). They follow a write
from a signed request to a certified result and a read back to the client.

| Task | Guides |
|---|---|
| Understand the system | [Service boundaries](architecture.md) · [Membership](consensus-membership.md) · [Finality proofs](finality-proofs.md) |
| Build a client | [Policies](native-policies.md) · [Permission proofs](permission-proofs.md) · [Safe retries](operation-identities.md) · [Bulletin queries](bulletin-queries.md) |
| Run a shared home | [Embedded node](embedded-node.md) · [Active term](active-term.md) · [Recovery](snapshot-recovery.md) |
| Operate validators | [Operations](operating.md) · [History storage](history-storage.md) · [Execution limits](execution-limits.md) |
| Evaluate the 0.3.0 preview | [Upgrade checks](post-quantum.md#upgrading-a-persistent-02x-home) · [Trust boundaries](post-quantum-trust-boundaries.md) · [Hybrid requests](hybrid-native-commands.md) |
| Compare performance | [Animated report](post-quantum-measurements.md#recorded-replays) · [Extended benchmark](post-quantum-measurements.md#run-the-extended-benchmark) · [Sustained workloads](performance.md) |
| Prepare a release | [Qualification](release-qualification.md) · [Manual release](manual-release.md) · [Four-host checks](wan-gates.md) |

### 0.3.0 preview

Read the [hybrid signing guide](hybrid-native-commands.md) and
[sealed bulletin walkthrough](sealed-bulletin.md). For the matching
[operator procedures](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/operating.md),
[device handoff](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/active-term.md),
[embedded deployment](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/embedded-node.md) and
[release checks](https://github.com/sourcenetwork/vera.rs/blob/ce4e990bf736bedb96006e44033fb3ec3eb1b9b0/docs/release-qualification.md),
use the linked snapshot of [#406](https://github.com/sourcenetwork/vera.rs/pull/406).

Existing 0.2.x homes use Commonware 2026.10.0. Keep the original data
directory intact when evaluating the 0.3.0 preview. Dated reports describe
the revisions they measured. Check the revision before applying their budgets.
