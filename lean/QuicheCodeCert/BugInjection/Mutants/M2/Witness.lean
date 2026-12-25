import QuicheCodeCert.Spec.H3QpackBudget

namespace QuicheCodeCert.BugInjection.Mutants.M2

/-- Mutant `M2`: drops early `len > self.max_encoded_headers_payload_size` rejection
    in `Stream::set_frame_payload_len` (`quiche/src/h3/stream.rs`). -/
def h3HeadersFrameLenReverted (_declaredLen _maxFieldSectionSize : Nat) : Bool :=
  true

def m2DeclaredLen : Nat := 100000
def m2MaxFieldSection : Nat := 256

end QuicheCodeCert.BugInjection.Mutants.M2
