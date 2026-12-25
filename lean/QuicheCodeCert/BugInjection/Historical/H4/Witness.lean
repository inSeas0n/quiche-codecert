import QuicheCodeCert.Spec.H3QpackBudget

namespace QuicheCodeCert.BugInjection.Historical.H4

open QuicheCodeCert.Spec.H3QpackBudget

/-- Reverted pre-`0.29.3` (`CVE-2026-12523`) QPACK tracker omitting the mandatory
    32-byte per-field RFC 9114 §4.2.2 overhead in `on_field_start`. -/
def qpackTrackFieldsReverted : Nat → List HeaderFieldLens → Option Nat
  | rem, [] => some rem
  | rem, f :: fs =>
    let body := f.nameLen + f.valueLen
    if decide (body ≤ rem) then
      qpackTrackFieldsReverted (rem - body) fs
    else
      none

def qpackFieldSectionAllowedReverted (maxSize : Nat) (fields : List HeaderFieldLens) : Bool :=
  match qpackTrackFieldsReverted maxSize fields with
  | some _ => true
  | none => false

/-- Concrete witness: 10 headers of `("hello", "world")` (`10 * 10 = 100` raw bytes,
    `10 * 42 = 420` RFC 9114 bytes) under `maxSize = 100`. -/
def h4WitnessFields : List HeaderFieldLens :=
  List.replicate 10 { nameLen := 5, valueLen := 5 }

def h4WitnessMaxSize : Nat := 100

end QuicheCodeCert.BugInjection.Historical.H4
