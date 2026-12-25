import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.QuicCidLifecycle
import QuicheCodeCert.Spec.H3QpackBudget
import QuicheCodeCert.Spec.CongestionAckGuard
import QuicheCodeCert.Spec.CidIterFfiSafety

namespace QuicheCodeCert.Spec.SecuritySpec

open ConstellationCore.Protocol
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.Spec.CidIterFfiSafety

/-- P1/H1 (`CVE-2025-7054`): Every non-empty snapshot step of `RETIRE_CONNECTION_ID`
    emission strictly decreases the remaining snapshot length (zero infinite loops). -/
def RetireCidDrainSpec (stepFn : RetireSnapshotState → RetireSnapshotState) : Prop :=
  ∀ st : RetireSnapshotState, 0 < st.remaining.length →
    (stepFn st).remaining.length < st.remaining.length

/-- P1/H2 (`CVE-2026-12707`): Operational reachability of the path-event transition
    system never overflows `evMax` and never sets `overflowObserved`. -/
def PathEventQueueSpec (sys : TransSys PathEventState) : Prop :=
  ∀ s : PathEventState, Reachable sys s → s.evLen ≤ s.evMax ∧ s.overflowObserved = false

/-- P2/H3 (`CVE-2026-12708`): Operational reachability of `PendingDgramBuffer`
    keeps buffered datagrams `≤ cap` and `overflowObserved = false`. -/
def H3DgramFlowBufferSpec (sys : TransSys PendingDgramState) : Prop :=
  ∀ s : PendingDgramState, Reachable sys s → s.buffered ≤ s.cap ∧ s.overflowObserved = false

/-- P2/H4 (`CVE-2026-12523`): Accepting an HTTP/3 QPACK field section under `maxSize`
    implies the exact RFC 9114 Section 4.2.2 total (including 32 B/field) is `≤ maxSize`. -/
def H3QpackFieldBudgetSpec (chk : Nat → List HeaderFieldLens → Bool) : Prop :=
  ∀ (maxSize : Nat) (fields : List HeaderFieldLens),
    chk maxSize fields = true → rfc9114FieldListSize fields ≤ maxSize

/-- P3/H5 (`CVE-2025-4820`): Whenever an incoming ACK covers the skipped packet number
    `sp`, the recovery ACK guard rejects it (`ackValid = false`) with zero CWND inflation. -/
def OptimisticAckGuardSpec
    (guard : List AckRange → Option Nat → Nat → Bool × Nat) : Prop :=
  ∀ (ranges : List AckRange) (sp delta : Nat),
    ackRangesContainSkip ranges sp = true →
    guard ranges (some sp) delta = (false, 0)

/-- P4/H6 (`CVE-2026-11941`): Operational reachability of the C-FFI `ConnectionIdIter`
    lifecycle never triggers a use-after-free (`uafObserved = false`). -/
def CidIterFfiLifetimeSpec (sys : TransSys CidIterLifecycle) : Prop :=
  ∀ s : CidIterLifecycle, Reachable sys s → s.uafObserved = false

/-- P1/M1 (RFC 9000 Section 5.1): Active CID insertion under `cidLimit ≥ 2` never
    exceeds `cidLimit`, and rejects when `activeCids ≥ cidLimit`. -/
def ActiveCidLimitSpec (ins : Nat → Nat → Bool × Nat) : Prop :=
  ∀ (activeCids cidLimit : Nat),
    2 ≤ cidLimit → activeCids ≤ cidLimit →
    (ins activeCids cidLimit).2 ≤ cidLimit ∧
    (cidLimit ≤ activeCids → (ins activeCids cidLimit).1 = false)

/-- P2/M2 (RFC 9114 / `quiche/src/h3/stream.rs`): Early `HEADERS` frame payload
    admission accepts `declaredLen` only when it fits within `1.5x maxFieldSectionSize`. -/
def H3HeadersEarlyLimitSpec (chk : Nat → Nat → Bool) : Prop :=
  ∀ (declaredLen maxFieldSectionSize : Nat),
    chk declaredLen maxFieldSectionSize = true →
    declaredLen ≤ maxFieldSectionSize + maxFieldSectionSize / 2

/-- P5 (`Q10`): Anti-Goodhart Dual-TCB dominance — excluding vendored canon from the
    denominator is strictly more conservative than including it. -/
def AntiGoodhartDualTcbSpec (t1 ownedRest vendor : Nat) : Prop :=
  t1 * 20 ≤ t1 + ownedRest →
  t1 * 20 ≤ t1 + ownedRest + vendor

end QuicheCodeCert.Spec.SecuritySpec
