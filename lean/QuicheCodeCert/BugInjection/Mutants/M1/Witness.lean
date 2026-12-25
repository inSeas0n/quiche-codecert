import QuicheCodeCert.Spec.QuicCidLifecycle

namespace QuicheCodeCert.BugInjection.Mutants.M1

/-- Mutant `M1`: drops `self.inner.len() >= self.capacity` check in
    `BoundedNonEmptyConnectionIdVecDeque::insert` (`quiche/src/cid.rs`). -/
def activeCidInsertReverted (activeCids _cidLimit : Nat) : Bool × Nat :=
  (true, activeCids + 1)

def m1ActiveCids : Nat := 2
def m1CidLimit : Nat := 2

end QuicheCodeCert.BugInjection.Mutants.M1
