import QuicheCodeCert.BugInjection.Historical.H5.Witness
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.BugInjection.Historical.H5
-- Must fail: clean optimistic-ACK guard does NOT allow CWND inflation on skip_pn=42.
theorem neg_05_false :
    (processAckWithSkipGuard h5WitnessRanges (some h5WitnessSkipPn) h5WitnessDelta).1 = true := by
  decide
