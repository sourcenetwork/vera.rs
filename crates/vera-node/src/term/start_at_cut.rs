//! Whether a start under a takeover begins on the certificate's cut.

use alloy_primitives::B256;
use vera_domain::TermCut;

use super::{Archived, TermRefusal};

/// Accept a start under a takeover whose cut is `cut`, once marshal has
/// recovered its processed block at height `recovered`, holds `above` at the
/// height after the cut, and holds the block `at_cut` at the cut's height.
///
/// A block above the cut, or its certificate, arrived from the device being
/// replaced, and the takeover is abandoned. Finalized history records a
/// block before marshal records it as processed, so a node stopped between
/// the two recovers below its history's newest block, which seating checked
/// is the cut. Marshal then delivers its archived blocks up to the cut again
/// before consensus proposes, and the start is on the cut when the block it
/// holds there is the cut's.
pub(crate) fn start_at_cut(
    recovered: u64,
    cut: &TermCut,
    above: Archived,
    at_cut: Option<B256>,
) -> Result<(), TermRefusal> {
    if above != Archived::Nothing {
        return Err(TermRefusal::NotAtCut {
            head: recovered.max(cut.height + 1),
            cut: cut.height,
        });
    }
    let delivered_again = recovered < cut.height && at_cut == Some(cut.block);
    if recovered == cut.height || delivered_again {
        return Ok(());
    }
    Err(TermRefusal::NotAtCut {
        head: recovered,
        cut: cut.height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CUT: TermCut = TermCut {
        height: 64,
        block: B256::repeat_byte(7),
    };

    #[test]
    fn a_start_on_the_cut_takes_over() {
        assert!(start_at_cut(64, &CUT, Archived::Nothing, Some(CUT.block)).is_ok());
    }

    #[test]
    fn a_start_whose_processed_block_lags_its_history_takes_over_on_the_cut() {
        assert!(start_at_cut(63, &CUT, Archived::Nothing, Some(CUT.block)).is_ok());
    }

    #[test]
    fn a_start_below_the_cut_without_its_block_is_refused() {
        for at_cut in [None, Some(B256::repeat_byte(8))] {
            assert!(matches!(
                start_at_cut(63, &CUT, Archived::Nothing, at_cut),
                Err(TermRefusal::NotAtCut { head: 63, cut: 64 })
            ));
        }
    }

    #[test]
    fn anything_archived_above_the_cut_is_refused() {
        for above in [Archived::Block, Archived::Certificate] {
            for recovered in [63, 64, 65] {
                let head = recovered.max(65);
                assert!(matches!(
                    start_at_cut(recovered, &CUT, above, Some(CUT.block)),
                    Err(TermRefusal::NotAtCut { head: refused, cut: 64 }) if refused == head
                ));
            }
        }
    }
}
