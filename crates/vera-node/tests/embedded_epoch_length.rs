//! A home created with an epoch length its host chose.

#[expect(
    dead_code,
    reason = "this test takes only the shared configuration and runtime helpers"
)]
mod support;

use std::time::{Duration, Instant};

use support::block_on;
use vera_jsonrpc::NodeStatus;
use vera_node::{EmbedError, EmbeddedNode, SoloError, read_solo_public_genesis};

const BLOCKS_PER_EPOCH: u64 = 32;

fn status(node: &EmbeddedNode) -> NodeStatus {
    block_on(node.rpc().call_empty("vera_nodeStatus")).unwrap()
}

#[test]
fn a_home_runs_the_epochs_its_host_chose() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = support::config(directory.path(), 9_641);
    config.genesis.blocks_per_epoch = BLOCKS_PER_EPOCH;
    config.pacing = None;
    let node = block_on(EmbeddedNode::start(config.clone())).unwrap();

    let deadline = Instant::now() + Duration::from_secs(120);
    let crossed = loop {
        let status = status(&node);
        if status.finalized_height.unwrap_or(0) > 2 * BLOCKS_PER_EPOCH {
            break status;
        }
        assert!(Instant::now() < deadline, "stalled below the third epoch");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        crossed.finalized_epoch,
        crossed
            .finalized_height
            .map(|height| height / BLOCKS_PER_EPOCH)
    );
    block_on(node.stop()).unwrap();

    assert_eq!(
        read_solo_public_genesis(directory.path())
            .unwrap()
            .blocks_per_epoch
            .get(),
        BLOCKS_PER_EPOCH
    );
    let mut other = config.clone();
    other.genesis.blocks_per_epoch = vera_node::SOLO_BLOCKS_PER_EPOCH;
    assert!(matches!(
        block_on(EmbeddedNode::start(other)),
        Err(EmbedError::Deployment(SoloError::Mismatch("epoch length")))
    ));
    let node = block_on(EmbeddedNode::start(config)).unwrap();
    assert!(status(&node).finalized_height.unwrap_or(0) > 2 * BLOCKS_PER_EPOCH);
    block_on(node.stop()).unwrap();
}
