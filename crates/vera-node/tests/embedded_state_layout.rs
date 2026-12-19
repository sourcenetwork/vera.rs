//! A data directory written under another state layout is refused before it is read.

mod support;

use std::path::{Path, PathBuf};

use support::{block_on, config, finalize_a_write};
use vera_client::BlsSigner;
use vera_domain::UnsupportedVersion;
use vera_node::{EmbedError, EmbeddedNode};

fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                found.push((path, bytes));
            }
        }
    }
    found.sort();
    found
}

/// A directory of a Commonware 2026.10 build carries state layout 2 and
/// consensus and QMDB journals this build cannot decode.
#[test]
fn a_directory_of_the_commonware_2026_10_layout_is_refused_with_its_version() {
    let directory = tempfile::tempdir().unwrap();
    let settings = config(directory.path(), 9_471);
    let node = block_on(EmbeddedNode::start(settings.clone())).unwrap();
    finalize_a_write(&node, &BlsSigner::new(40u64.into(), 9_471).unwrap());
    block_on(node.stop()).unwrap();

    let marker = directory.path().join("native-genesis.bin");
    let mut record = std::fs::read(&marker).unwrap();
    record[0] = 2;
    std::fs::write(&marker, &record).unwrap();
    for (journal, bytes) in files(&directory.path().join("commonware")) {
        if journal.file_name().is_some_and(|name| name != ".node-hold") {
            std::fs::write(journal, vec![0xa5; bytes.len().max(1)]).unwrap();
        }
    }
    let before = files(directory.path());

    let refused = block_on(EmbeddedNode::start(settings)).unwrap_err();
    assert!(
        matches!(
            refused,
            EmbedError::UnsupportedVersion(UnsupportedVersion {
                format: "state layout",
                found: 2,
                supported: 3,
            })
        ),
        "{refused:?}"
    );
    assert_eq!(files(directory.path()), before);
}
