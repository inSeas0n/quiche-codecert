import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.QuicCidLifecycle
import QuicheCodeCert.Spec.SecuritySpec

namespace QuicheCodeCert.Proofs.QuicCidLifecycle

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.SecuritySpec

/-- P1/H1 (`CVE-2025-7054` / `Q01`): `retireSnapshotStep` strictly decreases the
    remaining snapshot list length whenever it is non-empty, even if `seq == activeDcidSeq`. -/
theorem retireSnapshotStep_safe : RetireCidDrainSpec retireSnapshotStep := by
  intro st hpos
  cases hrem : st.remaining with
  | nil =>
    rw [hrem] at hpos
    exact False.elim (Nat.not_lt_zero 0 hpos)
  | cons seq rest =>
    unfold retireSnapshotStep
    rw [hrem]
    dsimp only
    cases hEq : decide (seq = st.activeDcidSeq) with
    | true =>
      show rest.length < rest.length + 1
      exact Nat.lt_succ_self rest.length
    | false =>
      show rest.length < rest.length + 1
      exact Nat.lt_succ_self rest.length

/-- Snapshot run drains the entire `retire_dcid_seqs` list in `st.remaining.length` steps. -/
theorem retireSnapshotRun_drains :
    ∀ (n : Nat) (st : RetireSnapshotState),
      st.remaining.length ≤ n → (retireSnapshotRun n st).remaining = []
  | 0, st, hle => by
    cases hrem : st.remaining with
    | nil =>
      show st.remaining = []
      exact hrem
    | cons x xs =>
      rw [hrem] at hle
      exact False.elim (Nat.not_succ_le_zero xs.length hle)
  | n + 1, st, hle => by
    cases hrem : st.remaining with
    | nil =>
      have hstep : retireSnapshotStep st = st := by
        unfold retireSnapshotStep
        rw [hrem]
      unfold retireSnapshotRun
      rw [hstep]
      exact retireSnapshotRun_drains n st (by rw [hrem]; exact Nat.zero_le n)
    | cons seq rest =>
      have hlt : (retireSnapshotStep st).remaining.length < st.remaining.length :=
        retireSnapshotStep_safe st (by rw [hrem]; exact Nat.zero_lt_succ rest.length)
      have hle' : (retireSnapshotStep st).remaining.length ≤ n :=
        Nat.le_of_lt_succ (Nat.lt_of_lt_of_le hlt hle)
      unfold retireSnapshotRun
      exact retireSnapshotRun_drains n (retireSnapshotStep st) hle'

/-- Scalar decrement measure (`Q01`): for `1 ≤ pend`, `retireQueueDec pend < pend`. -/
theorem retireQueueDec_strict_lt (pend : Nat) (h : 1 ≤ pend) :
    retireQueueDec pend < pend :=
  Nat.sub_lt (Nat.lt_of_lt_of_le (Nat.zero_lt_one) h) Nat.zero_lt_one

/-- Helper: `pathEventStepClean` preserves the non-circular path-admission invariant
    `evLen ≤ pathsUsed ∧ pathsUsed ≤ pathCap ∧ pathCap = evMax ∧ overflowObserved = false`. -/
theorem pathEventStepClean_preserves (s : PathEventState)
    (hInv : s.evLen ≤ s.pathsUsed ∧ s.pathsUsed ≤ s.pathCap ∧
            s.pathCap = s.evMax ∧ s.overflowObserved = false) :
    (pathEventStepClean s).evLen ≤ (pathEventStepClean s).pathsUsed ∧
    (pathEventStepClean s).pathsUsed ≤ (pathEventStepClean s).pathCap ∧
    (pathEventStepClean s).pathCap = (pathEventStepClean s).evMax ∧
    (pathEventStepClean s).overflowObserved = false := by
  unfold pathEventStepClean
  cases h1 : decide (s.pathsUsed < s.pathCap) with
  | false =>
    have hEvCap : s.evLen ≤ s.pathCap := Nat.le_trans hInv.1 hInv.2.1
    have hEvMax : s.evLen ≤ s.evMax := hInv.2.2.1 ▸ hEvCap
    have hnot : decide (s.evMax < s.evLen) = false :=
      decide_eq_false (Nat.not_lt.mpr hEvMax)
    refine ⟨hInv.1, hInv.2.1, hInv.2.2.1, ?_⟩
    show (s.overflowObserved || decide (s.evMax < s.evLen)) = false
    rw [hInv.2.2.2, hnot]; rfl
  | true =>
    have hlt : s.pathsUsed < s.pathCap := of_decide_eq_true h1
    have hPaths' : s.pathsUsed + 1 ≤ s.pathCap := Nat.succ_le_of_lt hlt
    have hEv' : s.evLen + 1 ≤ s.pathsUsed + 1 := Nat.succ_le_succ hInv.1
    have hEvMax' : s.evLen + 1 ≤ s.evMax := hInv.2.2.1 ▸ Nat.le_trans hEv' hPaths'
    have hnot : decide (s.evMax < s.evLen + 1) = false :=
      decide_eq_false (Nat.not_lt.mpr hEvMax')
    refine ⟨hEv', hPaths', hInv.2.2.1, ?_⟩
    show (s.overflowObserved || decide (s.evMax < s.evLen + 1)) = false
    rw [hInv.2.2.2, hnot]; rfl

/-- P1/H2 (`CVE-2026-12707` / `Q02`): Every state reachable in `pathEventCleanSys cap`
    satisfies `s.evLen ≤ s.evMax ∧ s.overflowObserved = false`, proved via the
    strengthened path-admission invariant (`evLen ≤ pathsUsed ≤ pathCap = evMax`). -/
theorem pathEventCleanSys_safe (cap : Nat) :
    PathEventQueueSpec (pathEventCleanSys cap) := by
  have hReach : ∀ s : PathEventState, Reachable (pathEventCleanSys cap) s →
      s.evLen ≤ s.pathsUsed ∧ s.pathsUsed ≤ s.pathCap ∧
      s.pathCap = s.evMax ∧ s.overflowObserved = false :=
    inv_holds_all_reachable (pathEventCleanSys cap)
      (fun st => st.evLen ≤ st.pathsUsed ∧ st.pathsUsed ≤ st.pathCap ∧
                 st.pathCap = st.evMax ∧ st.overflowObserved = false)
      ⟨fun _ hInit =>
        ⟨by rw [hInit.1, hInit.2.2.1]; exact Nat.le_refl 0,
         by rw [hInit.1]; exact Nat.zero_le _,
         hInit.2.1.trans hInit.2.2.2.1.symm,
         hInit.2.2.2.2⟩,
       fun s1 _ hInv hStep => by
         cases hStep with
         | inl hClean =>
           rw [hClean]
           exact pathEventStepClean_preserves s1 hInv
         | inr hPop =>
           rw [hPop.2]
           exact ⟨Nat.le_trans (Nat.sub_le s1.evLen 1) hInv.1, hInv.2.1, hInv.2.2.1, hInv.2.2.2⟩⟩
  intro s hr
  have h := hReach s hr
  exact ⟨h.2.2.1 ▸ Nat.le_trans h.1 h.2.1, h.2.2.2⟩

/-- Scalar bounded queue admission (`Q02`): `pathEventAdmitCount qLen qMax ≤ qMax`. -/
theorem pathEventAdmitCount_le (qLen qMax : Nat) (hle : qLen ≤ qMax) :
    pathEventAdmitCount qLen qMax ≤ qMax := by
  unfold pathEventAdmitCount
  cases h : decide (qLen < qMax) with
  | true => exact Nat.succ_le_of_lt (of_decide_eq_true h)
  | false => exact hle

/-- P1/M1 (RFC 9000 Section 5.1 / `Q07`): `activeCidInsertCheck` enforces
    `active_after ≤ cidLimit` and rejects when `cidLimit ≤ activeCids`. -/
theorem activeCidInsertCheck_safe : ActiveCidLimitSpec activeCidInsertCheck := by
  intro activeCids cidLimit hLim hLe
  unfold activeCidInsertCheck
  cases h1 : decide (2 ≤ cidLimit) with
  | false =>
    exact False.elim (of_decide_eq_false h1 hLim)
  | true =>
    cases h2 : decide (activeCids < cidLimit) with
    | true =>
      have hlt : activeCids < cidLimit := of_decide_eq_true h2
      constructor
      · exact Nat.succ_le_of_lt hlt
      · intro hge
        exact False.elim (Nat.not_lt.mpr hge hlt)
    | false =>
      exact ⟨hLe, fun _ => rfl⟩

end QuicheCodeCert.Proofs.QuicCidLifecycle
