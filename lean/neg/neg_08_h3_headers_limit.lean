import QuicheCodeCert.BugInjection.Mutants.M2.Witness
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.BugInjection.Mutants.M2
-- Must fail: clean Stream::set_frame_payload_len rejects 100KB HEADERS at max=256.
theorem neg_08_false : h3HeadersFrameLenAllowed m2DeclaredLen m2MaxFieldSection = true := by
  decide
