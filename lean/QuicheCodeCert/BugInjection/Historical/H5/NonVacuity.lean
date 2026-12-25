import QuicheCodeCert.BugInjection.Historical.H5.Witness

namespace QuicheCodeCert.BugInjection.Historical.H5

open QuicheCodeCert.Spec.CongestionAckGuard

theorem witness_covers_skip :
    ackRangesContainSkip h5WitnessRanges h5WitnessSkipPn = true := rfl

theorem clean_rejects_optimistic_ack :
    processAckWithSkipGuard h5WitnessRanges (some h5WitnessSkipPn) h5WitnessDelta = (false, 0) := rfl

theorem reverted_inflates_cwnd :
    processAckReverted h5WitnessRanges (some h5WitnessSkipPn) h5WitnessDelta = (true, 1200) := rfl

end QuicheCodeCert.BugInjection.Historical.H5
