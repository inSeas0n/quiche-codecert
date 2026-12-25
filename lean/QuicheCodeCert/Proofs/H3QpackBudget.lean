import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.H3QpackBudget
import QuicheCodeCert.Spec.SecuritySpec

namespace QuicheCodeCert.Proofs.H3QpackBudget

open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ConstellationCore.MemLayout
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.SecuritySpec

/-- Helper: `pendingDgramPushClean` preserves `buffered ≤ cap ∧ overflowObserved = false`. -/
theorem pendingDgramPushClean_preserves (s : PendingDgramState) (fid : Nat)
    (hInv : s.buffered ≤ s.cap ∧ s.overflowObserved = false) :
    (pendingDgramPushClean s fid).buffered ≤ (pendingDgramPushClean s fid).cap ∧
    (pendingDgramPushClean s fid).overflowObserved = false := by
  unfold pendingDgramPushClean
  cases hValid : dgramFlowIdValid fid with
  | false =>
    have hnot : decide (s.cap < s.buffered) = false :=
      decide_eq_false (Nat.not_lt.mpr hInv.1)
    constructor
    · exact hInv.1
    · show (s.overflowObserved || decide (s.cap < s.buffered)) = false
      rw [hInv.2, hnot]; rfl
  | true =>
    cases hPos : decide (0 < s.cap) with
    | false =>
      have hnot : decide (s.cap < 0) = false :=
        decide_eq_false (Nat.not_lt_zero s.cap)
      constructor
      · exact Nat.zero_le s.cap
      · show (s.overflowObserved || decide (s.cap < 0)) = false
        rw [hInv.2, hnot]; rfl
    | true =>
      have hcapPos : 0 < s.cap := of_decide_eq_true hPos
      cases hFull : decide (s.cap ≤ s.buffered) with
      | true =>
        have hEq : s.buffered = s.cap := Nat.le_antisymm hInv.1 (of_decide_eq_true hFull)
        have hle' : s.buffered - 1 + 1 ≤ s.cap := by
          rw [hEq, Nat.sub_add_cancel hcapPos]
          exact Nat.le_refl s.cap
        have hnot : decide (s.cap < s.buffered - 1 + 1) = false :=
          decide_eq_false (Nat.not_lt.mpr hle')
        constructor
        · exact hle'
        · show (s.overflowObserved || decide (s.cap < s.buffered - 1 + 1)) = false
          rw [hInv.2, hnot]; rfl
      | false =>
        have hlt : s.buffered < s.cap := Nat.lt_of_not_ge (of_decide_eq_false hFull)
        have hle' : s.buffered + 1 ≤ s.cap := Nat.succ_le_of_lt hlt
        have hnot : decide (s.cap < s.buffered + 1) = false :=
          decide_eq_false (Nat.not_lt.mpr hle')
        constructor
        · exact hle'
        · show (s.overflowObserved || decide (s.cap < s.buffered + 1)) = false
          rw [hInv.2, hnot]; rfl

/-- P2/H3 (`CVE-2026-12708` / `Q03`): Operational reachability of `pendingDgramCleanSys`
    guarantees `s.buffered ≤ s.cap ∧ s.overflowObserved = false`. -/
theorem pendingDgramCleanSys_safe (cap : Nat) :
    H3DgramFlowBufferSpec (pendingDgramCleanSys cap) :=
  inv_holds_all_reachable (pendingDgramCleanSys cap)
    (fun st => st.buffered ≤ st.cap ∧ st.overflowObserved = false)
    ⟨fun _ hInit => ⟨by rw [hInit.1]; exact Nat.zero_le _, hInit.2.2⟩,
     fun s1 _ hInv hStep => by
       cases hStep with
       | inl hPush =>
         cases hPush with
         | intro fid hEq =>
           rw [hEq]
           exact pendingDgramPushClean_preserves s1 fid hInv
       | inr hDrain =>
         rw [hDrain.2]
         exact ⟨Nat.le_trans (Nat.sub_le s1.buffered 1) hInv.1, hInv.2⟩⟩

/-- Scalar bounded flow-map admission (`Q03`). -/
theorem dgramBufferPushCount_le (flows fMax : Nat) (seen : Bool) (hle : flows ≤ fMax) :
    dgramBufferPushCount flows fMax seen ≤ fMax := by
  unfold dgramBufferPushCount
  cases seen with
  | true => exact hle
  | false =>
    cases h : decide (flows < fMax) with
    | true => exact Nat.succ_le_of_lt (of_decide_eq_true h)
    | false => exact hle

/-- RFC 9297 Section 2.1 quarter stream ID soundness. -/
theorem dgramFlowIdValid_sound (fid : Nat) (h : dgramFlowIdValid fid = true) :
    fid ≤ MAX_QUARTER_STREAM_ID :=
  of_decide_eq_true h

/-- Helper: `qpackTrackFields fields rem = some rem'` implies
    `rfc9114FieldListSize fields + rem' = rem` (exact byte-conservation identity). -/
theorem qpackTrackFields_exact :
    ∀ (fields : List HeaderFieldLens) (rem rem' : Nat),
      qpackTrackFields fields rem = some rem' →
      rfc9114FieldListSize fields + rem' = rem
  | [], rem, rem', h => by
    injection h with hEq
    rw [hEq]
    exact Nat.zero_add rem'
  | f :: fs, rem, rem', h => by
    change (if decide (QPACK_FIELD_OVERHEAD ≤ rem) = true then
              if decide (f.nameLen + f.valueLen ≤ rem - QPACK_FIELD_OVERHEAD) = true then
                qpackTrackFields fs (rem - QPACK_FIELD_OVERHEAD - (f.nameLen + f.valueLen))
              else none
            else none) = some rem' at h
    cases h1 : decide (QPACK_FIELD_OVERHEAD ≤ rem) with
    | false =>
      rw [h1] at h
      change none = some rem' at h
      cases h
    | true =>
      rw [h1] at h
      have hOver : QPACK_FIELD_OVERHEAD ≤ rem := of_decide_eq_true h1
      change (if decide (f.nameLen + f.valueLen ≤ rem - QPACK_FIELD_OVERHEAD) = true then
                qpackTrackFields fs (rem - QPACK_FIELD_OVERHEAD - (f.nameLen + f.valueLen))
              else none) = some rem' at h
      cases h2 : decide (f.nameLen + f.valueLen ≤ rem - QPACK_FIELD_OVERHEAD) with
      | false =>
        rw [h2] at h
        change none = some rem' at h
        cases h
      | true =>
        rw [h2] at h
        change qpackTrackFields fs (rem - QPACK_FIELD_OVERHEAD - (f.nameLen + f.valueLen)) = some rem' at h
        have hBody : f.nameLen + f.valueLen ≤ rem - QPACK_FIELD_OVERHEAD :=
          of_decide_eq_true h2
        have hRec := qpackTrackFields_exact fs (rem - QPACK_FIELD_OVERHEAD - (f.nameLen + f.valueLen)) rem' h
        show ((f.nameLen + f.valueLen + QPACK_FIELD_OVERHEAD) + rfc9114FieldListSize fs) + rem' = rem
        rw [Nat.add_assoc, hRec]
        rw [Nat.add_comm (f.nameLen + f.valueLen) QPACK_FIELD_OVERHEAD]
        rw [Nat.add_assoc, Nat.add_comm (f.nameLen + f.valueLen)]
        rw [Nat.sub_add_cancel hBody, Nat.add_comm, Nat.sub_add_cancel hOver]

/-- P2/H4 (`CVE-2026-12523`): `qpackFieldSectionAllowed` enforces the exact RFC 9114
    Section 4.2.2 field-section byte budget including 32 bytes overhead per field. -/
theorem qpackFieldSectionAllowed_safe : H3QpackFieldBudgetSpec qpackFieldSectionAllowed := by
  intro maxSize fields hOk
  unfold qpackFieldSectionAllowed at hOk
  cases hTr : qpackTrackFields fields maxSize with
  | none =>
    rw [hTr] at hOk
    exact Bool.noConfusion hOk
  | some rem' =>
    have hEq := qpackTrackFields_exact fields maxSize rem' hTr
    rw [← hEq]
    exact Nat.le_add_right (rfc9114FieldListSize fields) rem'

/-- P2 (`Q04`): `h3QpackMemoryAllowed` implies aggregate table + blocked-stream cost `≤ memCap`. -/
theorem h3QpackMemoryAllowed_sound (tblBytes blkStreams perStreamCost memCap : Nat)
    (h : h3QpackMemoryAllowed tblBytes blkStreams perStreamCost memCap = true) :
    1 ≤ perStreamCost ∧ 1 ≤ memCap ∧ tblBytes + blkStreams * perStreamCost ≤ memCap := by
  unfold h3QpackMemoryAllowed at h
  have h12 := bool_and_left h
  have h3 := of_decide_eq_true (bool_and_right h)
  exact ⟨of_decide_eq_true (bool_and_left h12), of_decide_eq_true (bool_and_right h12), h3⟩

/-- P2/M2 (`quiche/src/h3/stream.rs`): Early `HEADERS` frame length admission enforces
    `declaredLen ≤ maxFieldSectionSize + maxFieldSectionSize / 2`. -/
theorem h3HeadersFrameLenAllowed_safe : H3HeadersEarlyLimitSpec h3HeadersFrameLenAllowed := by
  intro declaredLen maxFieldSectionSize hOk
  exact of_decide_eq_true hOk

/-- P2 (`Q08`): QPACK dynamic table eviction + insertion preserves `tCap`. -/
theorem qpackEvictInsertAllowed_sound (tCur tEvict tIns tCap : Nat)
    (h : qpackEvictInsertAllowed tCur tEvict tIns tCap = true) :
    tEvict ≤ tCur ∧ tIns ≤ tCap ∧ tCur - tEvict + tIns ≤ tCap := by
  unfold qpackEvictInsertAllowed at h
  have h12 := bool_and_left h
  have h3 := of_decide_eq_true (bool_and_right h)
  exact ⟨of_decide_eq_true (bool_and_left h12), of_decide_eq_true (bool_and_right h12), h3⟩

/-- Bridge to `ConstellationCore.MemLayout.mulFitsBound_sound` for blocked-stream
    multiplication overflow safety (`blkStreams * perStreamCost ≤ memCap`). -/
theorem h3BlockedStreamsMul_safe (blkStreams perStreamCost memCap : Nat)
    (hCur : blkStreams ≤ memCap)
    (h : mulFitsBound blkStreams perStreamCost memCap = true) :
    blkStreams * perStreamCost ≤ memCap :=
  mulFitsBound_sound hCur h

end QuicheCodeCert.Proofs.H3QpackBudget
