import QuicheCodeCert.BugInjection.Mutants.M1.Witness

namespace QuicheCodeCert.BugInjection.Mutants.M1

open QuicheCodeCert.Spec.QuicCidLifecycle

theorem clean_rejects_at_limit :
    activeCidInsertCheck m1ActiveCids m1CidLimit = (false, 2) := rfl

theorem reverted_exceeds_limit :
    activeCidInsertReverted m1ActiveCids m1CidLimit = (true, 3) := rfl

end QuicheCodeCert.BugInjection.Mutants.M1
