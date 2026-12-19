use std::time::Duration;

pub(super) struct Dispatch {
    pub(super) signer: usize,
    pub(super) ready: Duration,
    pub(super) commands: Vec<usize>,
}

pub(super) fn schedule(
    count: usize,
    signers: usize,
    interval: Duration,
    limit: usize,
    timeout: Duration,
) -> Vec<Dispatch> {
    let mut pending: Vec<Vec<usize>> = (0..signers).map(|_| Vec::new()).collect();
    let mut dispatches = Vec::new();
    for index in 0..count {
        let signer = index % signers;
        let queue = &mut pending[signer];
        let arrival = interval * index as u32;
        if let Some(first) = queue.first() {
            let deadline = interval * *first as u32 + timeout;
            if arrival >= deadline {
                dispatches.push(take(signer, deadline, queue));
            }
        }
        queue.push(index);
        if queue.len() == limit {
            dispatches.push(take(signer, arrival, queue));
        }
    }
    for (signer, queue) in pending.iter_mut().enumerate() {
        if let Some(first) = queue.first() {
            let deadline = interval * *first as u32 + timeout;
            dispatches.push(take(signer, deadline, queue));
        }
    }
    dispatches.sort_by_key(|batch| (batch.ready, batch.signer));
    dispatches
}

fn take(signer: usize, ready: Duration, queue: &mut Vec<usize>) -> Dispatch {
    Dispatch {
        signer,
        ready,
        commands: std::mem::take(queue),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flushes_full_batches_at_arrival_and_partial_batches_at_deadline() {
        let ms = Duration::from_millis;
        let batches = schedule(5, 1, ms(1), 3, ms(5));
        assert_eq!(batches[0].commands, [0, 1, 2]);
        assert_eq!(batches[0].ready, ms(2));
        assert_eq!(batches[1].commands, [3, 4]);
        assert_eq!(batches[1].ready, ms(8));
    }

    #[test]
    fn timeout_wins_at_equal_timestamp_and_signers_stay_separate() {
        let ms = Duration::from_millis;
        let batches = schedule(5, 2, ms(1), 8, ms(2));
        assert_eq!(batches.len(), 5);
        for (index, batch) in batches.iter().enumerate() {
            assert_eq!(batch.signer, index % 2);
            assert_eq!(batch.commands, [index]);
            assert_eq!(batch.ready, ms(index as u64 + 2));
        }
    }
}
