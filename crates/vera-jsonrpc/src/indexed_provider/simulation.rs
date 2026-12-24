//! Executions that read committed state at the head revision and write nothing.

use alloy_primitives::{Address, Bytes, U64};
use vera_domain::{NativeCallRequest, NativeCallSimulation, SimulatedLog, ViewCallResult};
use vera_executor::{
    ExecutionError, ModuleState, NativeSimulateError, NativeSimulateRequest, SimulationContext,
    ViewCall, ViewCallError, simulate_native_call, view_call,
};

use super::IndexedStateProvider;
use crate::error::RpcError;

impl IndexedStateProvider {
    /// The deployment and the head revision's height and time. Before a
    /// revision is indexed the height and time are zero.
    pub(super) fn head_context(&self) -> SimulationContext {
        let head = self
            .index
            .get_block_by_number(self.index.head_block_number());
        let (number, timestamp) = head
            .as_ref()
            .map_or((0, 0), |block| (block.number, block.timestamp));
        let mut context =
            SimulationContext::at_block(&self.config, self.block_gas_limit, number, timestamp);
        context.holder_term = head.map(|block| block.term);
        context
    }
}

impl IndexedStateProvider {
    /// Run an execution off the async workers against a module snapshot, so it
    /// neither occupies a worker nor holds the lock finalization publishes under.
    /// A caller waits briefly for a slot behind a bounded queue; the slot stays
    /// taken until the execution ends, even if the caller leaves.
    ///
    /// The head context is read under the module lock once the slot is held,
    /// so a call that waited does not run newer values at an older height.
    pub(super) async fn simulate<T: Send + 'static>(
        &self,
        run: impl FnOnce(&SimulationContext, &ModuleState) -> Result<T, ExecutionError> + Send + 'static,
    ) -> Result<T, RpcError> {
        let permit = self.simulations.acquire().await?;
        let (context, modules) = {
            let modules = self
                .modules
                .read()
                .map_err(|_| RpcError::Internal("lock poisoned".to_string()))?;
            (self.head_context(), modules.clone())
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            run(&context, &modules)
        })
        .await
        .map_err(|error| RpcError::Internal(error.to_string()))?
        .map_err(|error| RpcError::ExecutionFailed(error.to_string()))
    }

    /// Dry-run a native module call under the admission view calls share.
    pub(super) async fn simulate_native(
        &self,
        request: NativeCallRequest,
    ) -> Result<NativeCallSimulation, RpcError> {
        let request = NativeSimulateRequest::new(&request.signer, request.target, request.calldata)
            .map_err(|error: NativeSimulateError| RpcError::InvalidParams(error.to_string()))?;
        let (result, context) = self
            .simulate(move |context, modules| {
                simulate_native_call(context, &request, modules).map(|result| (result, *context))
            })
            .await?;
        Ok(NativeCallSimulation {
            success: result.success,
            refusal: result.refusal,
            gas_used: U64::from(result.gas_used),
            output: result.output,
            logs: result
                .logs
                .into_iter()
                .map(|log| SimulatedLog {
                    address: log.address,
                    topics: log.data.topics().to_vec(),
                    data: log.data.data.clone(),
                })
                .collect(),
            block_number: U64::from(context.block_number),
            timestamp: U64::from(context.timestamp),
        })
    }

    /// Evaluate a signerless module call under the admission dry runs share.
    pub(super) async fn view(
        &self,
        target: Address,
        calldata: Bytes,
    ) -> Result<ViewCallResult, RpcError> {
        let call = ViewCall::new(target, calldata)
            .map_err(|error: ViewCallError| RpcError::InvalidParams(error.to_string()))?;
        let (result, context) = self
            .simulate(move |context, modules| {
                view_call(context, &call, modules).map(|result| (result, *context))
            })
            .await?;
        Ok(ViewCallResult {
            output: result.output,
            refusal: result.refusal,
            block_number: U64::from(context.block_number),
            timestamp: U64::from(context.timestamp),
        })
    }
}
