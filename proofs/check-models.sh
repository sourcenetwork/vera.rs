#!/usr/bin/env bash
set -euo pipefail
: "${TLA_TOOLS_JAR:?Set TLA_TOOLS_JAR to the absolute path of tla2tools.jar}"
cd "$(dirname "$0")/tla"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

run_check() {
    local model=$1 case=$2 expected=$3 message=${4:-"Model checking completed. No error has been found."}
    local status=0
    echo "Checking $case"
    java -XX:+UseParallelGC -cp "$TLA_TOOLS_JAR" tlc2.TLC -workers 1 \
        -metadir "$tmp/$case" -config "$case.cfg" "$model.tla" >"$tmp/log" 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq "$message" "$tmp/log"; then
        cat "$tmp/log"
        exit 1
    fi
}

check() {
    printf '%s.cfg\n' "$2" >>"$tmp/selected"
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >>"$tmp/cases"
}

counterexample() {
    check "$1" "$1$2" 12 "Invariant $3 is violated."
}

check Handoff Handoff 0
counterexample Handoff NoAuthorization AuthorizationBound
counterexample Handoff NoFence OldHolderFenced
counterexample Handoff CopySecrets KeysStayLocal
counterexample Handoff Reachability NoStoppedSuccessorFinalization
check ReceiptEpoch ReceiptEpoch 0
counterexample ReceiptEpoch Stale NoStaleError
check EpochTransition EpochTransition 0
counterexample EpochTransition NoFence SuccessorEpochFenced
counterexample EpochTransition WrongScheme EveryCertificateUsesItsEpochScheme
counterexample EpochTransition Reachability NoSuccessorEpochCommit
check HandoverCutConfirmation HandoverCutConfirmation 0
check BackupCutEvidence BackupCutEvidence 0
counterexample BackupCutEvidence NoCheck Verified
counterexample BackupCutEvidence PublishFirst Durable
check BackupCutEvidence BackupCutEvidenceNoQuery 13 "Temporal properties were violated."
counterexample HandoverCutConfirmation RedBurstOne NoRateLimiterDrop
counterexample HandoverCutConfirmation RedCrossTermHint NoCrossTermHint
for case in RedCombined RedNoHintFinalized; do
    check HandoverCutConfirmation "HandoverCutConfirmation$case" 13 "Temporal properties were violated."
done
check HolderHeadQuery HolderHeadQuery 0
counterexample HolderHeadQuery RedNoReplyCheck AnswerMatchesQuery
counterexample HolderHeadQuery RedNoHolderGuard NoAnswerWhileHoldingBack
for case in RedSingleShot RedPacketLoss RedNoCancelOnChange RedNoTermMismatchFail; do
    check HolderHeadQuery "HolderHeadQuery$case" 13 "Temporal properties were violated."
done
check P2pListenerStartup P2pListenerStartup 0
check P2pListenerStartup P2pListenerStartupFaultFreeLiveness 0
counterexample P2pListenerStartup EarlyReportReady ReadyImpliesListenerBound
counterexample P2pListenerStartup ReleaseBeforeBind NoBindPanic
counterexample P2pListenerStartup DurableBeforeBind NoDurableMutationOnBindFailure
counterexample P2pListenerStartup ExplicitFallback ExplicitPortExactOrRefused
check P2pListenerStartup P2pListenerStartupReleaseLiveness 13 "Temporal properties were violated."

bash ../check-inventory.sh "$tmp/selected"
while IFS=$'\t' read -r model config expected message; do
    run_check "$model" "$config" "$expected" "$message"
done <"$tmp/cases"
