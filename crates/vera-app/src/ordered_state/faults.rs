use super::*;

impl OrderedState {
    pub(super) async fn apply_with_faults(
        mut self,
        batches: Sealed,
        height: u64,
        changed: bool,
    ) -> Self {
        macro_rules! commit {
            ($index:tt) => {{
                let db = batches.$index.apply(self.databases.$index).await;
                let (db, _, barrier) = db.finalize().await;
                assert!(barrier.durable().await);
                self.databases.$index = db;
                if changed {
                    self.executor.after_module_commit(height, $index);
                }
            }};
        }
        commit!(0);
        commit!(1);
        commit!(2);
        commit!(3);
        self.databases.4 = self.databases.4.apply(batches.4).await;
        self
    }
}
