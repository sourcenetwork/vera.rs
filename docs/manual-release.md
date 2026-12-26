# Publishing a Vera release

The maintainer publishes the seven client crates from a clean, reviewed
commit. CI validates the package boundary and prepares daemon artifacts; it has
no crates.io upload step or publishing credentials. `verad`, the node internals,
test harnesses and development tools are not published as crates.

## SDK access

Publish the SDK crates in dependency order so consumers can resolve the
selected version. Every validator of a deployment must run the same version.

Keep the 0.2.x branch on Commonware 2026.10.0. Before offering an upgrade
of an existing home, complete the [storage transfer and rollback checks](post-quantum.md#upgrading-a-persistent-02x-home).
Verify the registry graph before publishing the SDK.

`0.2.0` is not compatible with `0.1.x`, on the wire or on disk:

- **Native only.** EVM execution, EVM transactions and every `eth_*`, `net_*`
  and `web3_*` method are removed, as are the rotating VRF consensus mode and the
  account, storage and code partitions. Native BLS requests are the only
  transactions; `vera_call` is an unauthenticated read.
- **Formats.** Blocks carry a format version (2, with block ancestry), the state
  layout and native request type are versioned, and receipts are committed under
  `vera/receipts/v3`. Data directories, genesis records and fixtures from `0.1.x`
  are refused; every deployment starts from fresh state.
- **ACP engine.** Policy semantics and evaluation come from acp-rs, selected
  from the registry as `sourcenetwork-acp` and `sourcenetwork-zanzi` 0.0.1.
  `vera-acp` and `vera-zanzibar` are no longer published; their last version
  is `0.1.2`. Policies follow acp-rs: the theorem query is removed, `owner` is
  implicit, and a resource's `collection: { create: <expr> }` gates who
  registers its objects ([acp-v1.md](acp-v1.md)).
- **Policy ids** are derived from the policy, its creator and a creator-chosen
  nonce ([policy-ids.md](policy-ids.md)).
- **Anchoring.** A parent deployment records a proven, authenticated chain of
  anchors per registered deployment, with fork evidence and term changes
  ([anchoring.md](anchoring.md)).
- **Passkeys.** A P-256 operator or delegation issuer may sign with a WebAuthn
  passkey: operator approvals and term certificates carry the assertion, and
  delegation tokens have their own token type ([passkeys.md](passkeys.md)).
- **Client API.** `VeraDocumentACP` is no longer exported, the anchoring and
  signing helpers changed, and `ClientError` has new variants. Consumers with
  exhaustive matches or direct calls need review.

Review compatibility and update consumers before release.

Vera 0.2.0 used official Commonware `2026.10.0` registry packages. Record the
exact Vera revision and dependency versions for each daemon and consumer
qualification.

## Prerequisites

Verify that Vera 0.3.0 daemon and consumer lockfiles use Commonware
2026.12.0 from crates.io. Follow the
[release qualification checklist](release-qualification.md#vera-030-post-quantum-candidate).
Tagged daemon builds require a lockfile without Git dependencies.

Before publishing crates:

- Qualify the selected official Commonware registry release against the Vera
  candidate. Document the recovery limits measured on that candidate.
- Verify the selected `orbis-reporting`, `sourcenetwork-acp` and
  `sourcenetwork-zanzi` registry packages and their licenses against the
  release records below.
- Inspect the license notices in every package. `vera-identity` declares
  `Apache-2.0 OR MIT` and includes the Apache 2.0 text from its Defra source
  revision as well as the MIT notice.
  The other packages declare `MIT` and include its notice.
- Confirm ownership and publishing rights for all seven Vera names. Log in to
  crates.io locally with the maintainer account. Do not put publishing tokens
  in workflow secrets, release notes or repository files.

Do not downgrade Commonware to make packaging pass. After the dependency changes,
merge and qualify one final release candidate. Record the exact Vera source,
Commonware and Regolith versions, shared reporting dependency and actual
Defra/Backbone consumer revisions. The Orbis service stack has merged, but its
qualification must identify and test the selected Vera and Orbis revisions.

## Shared reporting crate

Merged Orbis commit `277019f5a15fd645bd0f1e866b2519e622d28a98` has the same
`crates/reporting/src` as Vera's former `06cc2d86` Git dependency. At that merged
commit, all 48 reporting unit tests passed and locked offline packaging succeeded
with Rust 1.100.0. The resulting archive has SHA-256
`996617442e5ba5804850c4d71ec5b402371b4f7f8fbd5afe7442164b7503997e` and includes
the Business Source License 1.1 and Apache 2.0 change license. Its terms restrict
managed-service use and change to Apache 2.0 on March 13, 2030.

Vera selects the published `orbis-reporting` 0.0.3 archive, SHA-256
`692fa65b3f4ac3c188158a13554ed2a10822aa9b8503ce8c17f6a816102caef3`. Its
`.cargo_vcs_info.json` identifies merged Orbis commit
`852848c93db3caa55af18c0b71d223c42ac7e3a5`. Both license files are identical to
the 0.0.1 archive above. Its report format differs from 0.0.2: the relay report
payload no longer carries an authorization anchor, and the acceptor's evidence
travels outside the on-chain envelope. Recheck the archive when qualifying a
release candidate:

```sh
curl -fsSL https://static.crates.io/crates/orbis-reporting/orbis-reporting-0.0.3.crate -o orbis-reporting-0.0.3.crate
shasum -a 256 orbis-reporting-0.0.3.crate
tar -tzf orbis-reporting-0.0.3.crate
tar -xOzf orbis-reporting-0.0.3.crate orbis-reporting-0.0.3/.cargo_vcs_info.json
```

Check `.cargo_vcs_info.json` and the license files in the archive, and record
the source revision and archive checksum.

## ACP engine crates

Vera selects the published acp-rs archives:

| Package | SHA-256 |
| --- | --- |
| `sourcenetwork-acp` 0.0.1 | `386d25b5d7316f695e9465ef7e54c98b04b3eacbc357f513094d50f5d193c04b` |
| `sourcenetwork-zanzi` 0.0.1 | `7189b16941a44578707a9cced8823276f5c41982ba357e17373e17f2b9827d11` |

Their `.cargo_vcs_info.json` identifies acp-rs commit
`235056b861f0704c96b4f43701b41bc5e3878f39`, whose tree is that of acp-rs main
at `d305b83c9ec653a3e79dd27284e2d374bc25bc0b`. Against the previously pinned
Git revision `d1966f7717dfd95c69674cc4b9307ce6151a4b5a`, every file under
`src/` and `tests/` is identical. The manifests rename the packages and keep
the library names `acp` and `zanzi`; zanzi's README and examples name the new
package. Both declare `BUSL-1.1` and include no license file; the text is
`LICENSE.txt` of the acp-rs repository, SHA-256
`9c8db4f492aff58d9f7a855c816bbc6a6c26841fa104b72df682f2de17a4fdd1`, as recorded
in the notice inventory. Recheck the archives when qualifying a release
candidate:

```sh
for package in sourcenetwork-acp sourcenetwork-zanzi; do
  curl -fsSL "https://static.crates.io/crates/$package/$package-0.0.1.crate" -o "$package-0.0.1.crate"
  shasum -a 256 "$package-0.0.1.crate"
  tar -xOzf "$package-0.0.1.crate" "$package-0.0.1/.cargo_vcs_info.json"
done
```

## Validate the candidate

Use the pinned Rust toolchain and a clean checkout of the selected commit:

```sh
git status --short
python3 .github/scripts/release-packages.py plan --output target/crate-release-plan.json
python3 .github/scripts/release-packages.py check
```

Stop if `check` fails. It inspects the resolved dependency sources as well as
manifest versions and publication metadata, and requires each crate's README to
show the version being published in its installation snippet. The uploaded CI plan can report
blockers even when the reporting job is green.

Require the candidate's normal CI and relevant recovery checks to pass. Historical
performance and consumer evidence remains bound to its recorded revisions; a
package check does not replace runtime verification. Keep the dependency plan,
checksums, source commit and check results with the release record.

## Publish crates manually

`vera-modules` depends on acp-rs's `acp` crate, published as `sourcenetwork-acp`
with its `sourcenetwork-zanzi` engine; both are selected from the registry.

Use the dependency order and package versions in the generated plan. For the
current graph the order is:

| Order | Package |
| --- | --- |
| 1 | `vera-crypto` |
| 2 | `vera-domain` |
| 3 | `vera-identity` |
| 4 | `vera-modules` |
| 5 | `vera-permission` |
| 6 | `vera-client` |
| 7 | `vera-light-client` |

For each package, verify its archive before uploading it. Start with:

```sh
VERA_RELEASE_VERSION=$(jq -er '.packages[] | select(.name == "vera-crypto") | .version' \
  target/crate-release-plan.json)
cargo package --locked --registry crates-io -p vera-crypto
shasum -a 256 "target/package/vera-crypto-$VERA_RELEASE_VERSION.crate"
cargo publish --locked --registry crates-io -p vera-crypto
```

Inspect the archive contents and `.cargo_vcs_info.json`: the source must be the
selected commit and the checkout must be clean. Record the SHA-256 of the archive
actually uploaded. Once the preceding package is available in the registry,
repeat packaging, verification and publication for each remaining package:

```sh
cargo publish --locked --registry crates-io -p vera-domain
cargo publish --locked --registry crates-io -p vera-identity
cargo publish --locked --registry crates-io -p vera-modules
cargo publish --locked --registry crates-io -p vera-permission
cargo publish --locked --registry crates-io -p vera-client
cargo publish --locked --registry crates-io -p vera-light-client
```

Run those commands one at a time. Preserve Cargo's package verification; do not
use `--no-verify`, `--allow-dirty` or bypass a failed dependency check. Confirm
registry visibility before publishing a dependent package. If interrupted,
compare the existing registry version's checksum and source with the recorded
archive before resuming at the next unpublished package. Never try to replace an
existing crate version with different contents.

From a clean environment outside this workspace, resolve and compile both SDK
roots using only registry dependencies:

```sh
VERA_RELEASE_SMOKE=$(mktemp -d)
cargo init --lib --name vera_release_smoke "$VERA_RELEASE_SMOKE"
cargo add --manifest-path "$VERA_RELEASE_SMOKE/Cargo.toml" \
  "vera-client@=$VERA_RELEASE_VERSION" "vera-light-client@=$VERA_RELEASE_VERSION"
printf '%s\n' 'pub use vera_client as client;' 'pub use vera_light_client as light_client;' > "$VERA_RELEASE_SMOKE/src/lib.rs"
cargo check --locked --manifest-path "$VERA_RELEASE_SMOKE/Cargo.toml"
cargo metadata --locked --format-version 1 --manifest-path "$VERA_RELEASE_SMOKE/Cargo.toml" > "$VERA_RELEASE_SMOKE/metadata.json"
```

Retain the smoke project's lockfile and metadata. All dependencies apart from the
smoke project itself must resolve from the registry, without local patches or
source replacements. Exercise the published client against the selected daemon
with independently configured finality trust before calling the release accepted.

## Prepare daemon assets

The [Reproducible Linux release workflow](../.github/workflows/reproducible-linux-release.yml)
builds the selected commit twice from clean targets on separate hosted runners
inside the same digest-pinned official `buildpack-deps:noble-curl` container
(Ubuntu 24.04). It compares the complete recorded container environments and
binary/archive hashes and retains the evidence. The first builder runs the
native ring lifecycle against `verad` extracted from its archive. The draft
requires the test's source commit and executable SHA-256 to match both builds
and records them under `lifecycle` in `release.json`.
Outer runner metadata is recorded separately; job setup logs identify each host
image version. GitHub can assign different host revisions during a rollout.
Build dependencies use a dated [Ubuntu archive snapshot](https://snapshot.ubuntu.com/)
and an exact Protobuf compiler/library version. The snapshot ID and installed
package inventory are recorded in the compilation environment. Update the
container digest and package pins together when qualifying a new build environment;
a rolling repository must not silently change one builder's code generator.
A `vMAJOR.MINOR.PATCH` tag additionally prepares a **draft** GitHub release; the
maintainer reviews and publishes that draft. Crate uploads remain independent
manual actions. A daemon draft alone does not satisfy the registry gates above.

### Release notes record

Before tagging, merge the release's notes record into `main` as
`docs/releases/<version>.md` (for example [`0.2.0.md`](releases/0.2.0.md)). It
holds the parts that change with each release and nothing else, as exactly two
sections in this order:

- `## Changes since <previous version>`: what changed for operators and
  consumers since the previous release, which must be an earlier version.
- `## Client crates`: the crates published at this version, and any former
  crate that has no release at it.

The draft's notes are that record placed between fixed text from
[`prepare-daemon-release.py`](../.github/scripts/prepare-daemon-release.py): an
opening paragraph with the source commit and the archive's verification, then
after the record `## Formats` and `## Qualification and limits`. The first
releases retain their documented qualification text. Later releases link to
[release qualification](release-qualification.md) at the tagged source, where
maintainers record the evidence and limits for that version.
The tag's validation job refuses to build when the record
is missing from the tagged source, has another section, an empty section or a
heading inside one, or names a previous version that is not earlier.

### Tag the release

Select the qualified commit already merged into `main`, then create and push the
version tag yourself:

```sh
VERA_RELEASE_SOURCE=$(git rev-parse HEAD)
VERA_RELEASE_TAG="v$VERA_RELEASE_VERSION"
git tag --annotate "$VERA_RELEASE_TAG" "$VERA_RELEASE_SOURCE" --message "Vera $VERA_RELEASE_TAG"
git push origin "refs/tags/$VERA_RELEASE_TAG"
```

The workflow rejects a tag pointing to a different source, a version that does
not match `verad` and the seven public crates, or a source without a valid notes
record for the version. Source must be in `main`'s history.
It binds the comparison to the checkout's source tree, lockfile and toolchain
file. Only the final draft-release job has repository write permission.
Protect release tags against updates and deletion; do not move an existing tag.

The draft includes:

- `verad-x86_64-unknown-linux-gnu-regolith.tar.gz`, containing the normal native
  release executable and `build.json` with source, compiler, features and runtime
  shared-library requirements.
- `release.json`, containing the source/tag/version and independent-build evidence.
- `SHA256SUMS`, covering the archive and `release.json`.
- The Vera license and a third-party notice inventory tied to the release
  `Cargo.lock`, including build dependencies. Review and update the inventory
  when the lockfile changes; packaging rejects a stale lockfile hash.

Download the draft assets and verify `sha256sum --check SHA256SUMS` on Linux.
Confirm the source and runtime libraries in `build.json`, run the selected binary
against the qualified configuration and review the limitations before publishing.
Only Linux x86-64 is packaged; no other target or `cargo install verad` is promised.

For evidence without a tag, dispatch the workflow with only the full `source`
commit. To retry draft creation, dispatch with that same source and its existing
`release_tag`. The workflow refuses to overwrite any existing GitHub release;
inspect and remove an incomplete draft manually before retrying. Never delete or
replace an already published release to make a rerun pass.

The release notes state that the release is qualified on a single host only,
not across separate hosts or with a specific Orbis service version, and the DKG
midpoint resharing limitation. See [release qualification](release-qualification.md) for operating limits,
key/backup handling, recovery evidence and the remaining acceptance gates.

### Verify published clients against a released daemon

After publishing the crates and attaching the daemon to a prerelease, dispatch
the reproducible Linux workflow with the full source commit and
`published_binary_sha256` from the independent build comparison. Leave
`release_tag` empty. This mode downloads the tagged archive and verifies the
executable before starting it. It skips the clean builds and draft creation.

The tagged SDK example runs outside the workspace with crates.io dependencies
and trust from the local deployment's genesis file. It checks certified policy
creation, object registration, owner access, outsider denial and header updates.
The `published-consumer` artifact retains the manifest, resolved dependency
graph, lockfile, binary digest and result. Enabling the post-quantum features
checks SDK compatibility. The single-validator example uses BLS finality.
