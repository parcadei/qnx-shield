/-
  CBFIntervalSoundness.lean — Machine-Checked Formal Soundness Proof for
  Q32.32 Fixed-Point Interval-Arithmetic CBF Dual-Checker

  References:
    - Textbook interval arithmetic & outward directed rounding (Moore, Kearfott, Cloud 2009)
    - Interval Control Barrier Functions under bounded state uncertainty
      (Zhang, Walters, Xu, ACC 2021)

  Target C99 implementation:
    - qnx_shield/include/cbf_q32_interval.h
    - qnx_shield/src/cbf_q32_interval.c

  Zero Mathlib dependencies (pure Lean 4.36.0 core).
  Zero `sorry`, zero custom axioms, zero `native_decide` / `Lean.ofReduceBool`, zero warnings.

  Formalized Theorems (10):
    1. `interval_add_sound`                       — Interval addition containment
    2. `interval_sub_sound`                       — Interval subtraction containment
    3. `interval_mul_outward_sound`               — Outward-rounded Q32.32 multiplication containment
    4. `interval_sq_upper_bound`                  — Signed interval squared-magnitude upper bound
    5. `interval_ke_stopping_sound`               — Cleared-denominator Directional-KE containment
    6. `interval_ke_stopping_box_sound`           — Box Directional-KE containment & non-penetration
    7. `interval_actuator_ball_sound`             — 2D actuator L2 ball interval containment
    8. `interval_sensor_noise_fail_closed`        — Fail-closed soundness under bounded sensor noise
    9. `interval_malformed_fails_closed`          — Malformed box / invalid parameter fail-closed
   10. `interval_dual_checker_nonpenetration`     — End-to-end continuous braking non-penetration
-/

namespace QNXShieldInterval

/-! ============================================================================
    SECTION 1: Q32.32 Fixed-Point Scale & Directed Rounding Helpers
============================================================================ -/

/-- Exact Q32.32 fixed-point denominator `2^32`. -/
def Q32_SCALE : Int := 4294967296

/-- Exact mathematical floor division by `2^32` (matches C99 `q32_i128_floor_shr32`). -/
def floorDivQ32 (x : Int) : Int :=
  x / Q32_SCALE

/-- Exact mathematical ceiling division by `2^32` (matches C99 `q32_i128_ceil_shr32`). -/
def ceilDivQ32 (x : Int) : Int :=
  (x + Q32_SCALE - 1) / Q32_SCALE

private theorem int_sq_nonneg (x : Int) : 0 ≤ x * x := by
  rcases Int.lt_trichotomy x 0 with hlt | rfl | hgt
  · exact Int.le_of_lt (Int.mul_pos_of_neg_of_neg hlt hlt)
  · simp
  · exact Int.le_of_lt (Int.mul_pos hgt hgt)

private theorem int_nonneg_of_pos_mul_nonneg {k x : Int} (hk : 0 < k) (hkx : 0 ≤ k * x) :
    0 ≤ x := by
  rcases Int.lt_trichotomy x 0 with hlt | rfl | hgt
  · have hneg : k * x < 0 := Int.mul_neg_of_pos_of_neg hk hlt
    omega
  · omega
  · omega

private theorem sq_le_sq_of_nonneg {a b : Int} (ha : 0 ≤ a) (hab : a ≤ b) :
    a * a ≤ b * b := by
  have hb : 0 ≤ b := Int.le_trans ha hab
  have h1 : a * a ≤ a * b := Int.mul_le_mul_of_nonneg_left hab ha
  have h2 : a * b ≤ b * b := Int.mul_le_mul_of_nonneg_right hab hb
  exact Int.le_trans h1 h2

private theorem floorDivQ32_sound (x : Int) :
    floorDivQ32 x * Q32_SCALE ≤ x := by
  unfold floorDivQ32 Q32_SCALE
  omega

private theorem ceilDivQ32_sound (x : Int) :
    x ≤ ceilDivQ32 x * Q32_SCALE := by
  unfold ceilDivQ32 Q32_SCALE
  omega

/-! ============================================================================
    SECTION 2: Q32.32 Intervals & Outward-Rounded Arithmetic Soundness
============================================================================ -/

/-- Closed interval `[lo, hi]` in Q32.32 fixed-point units (matching `q32_interval_t`). -/
structure Q32Interval where
  lo : Int
  hi : Int
  deriving Repr, DecidableEq

/-- Well-formed interval predicate (`lo <= hi`). -/
def Q32Interval.WellFormed (iv : Q32Interval) : Prop :=
  iv.lo ≤ iv.hi

/-- Interval containment predicate (`x ∈ [iv.lo, iv.hi]`). -/
def Q32Interval.Mem (x : Int) (iv : Q32Interval) : Prop :=
  iv.lo ≤ x ∧ x ≤ iv.hi

/-- Interval addition `[a.lo + b.lo, a.hi + b.hi]`. -/
def ivAdd (a b : Q32Interval) : Q32Interval :=
  { lo := a.lo + b.lo, hi := a.hi + b.hi }

/-- Interval subtraction `[a.lo - b.hi, a.hi - b.lo]`. -/
def ivSub (a b : Q32Interval) : Q32Interval :=
  { lo := a.lo - b.hi, hi := a.hi - b.lo }

/-- Four-corner product minimum in exact integer arithmetic (`__int128` in C99). -/
def ivMulRawMin (a b : Q32Interval) : Int :=
  min (min (a.lo * b.lo) (a.lo * b.hi)) (min (a.hi * b.lo) (a.hi * b.hi))

/-- Four-corner product maximum in exact integer arithmetic (`__int128` in C99). -/
def ivMulRawMax (a b : Q32Interval) : Int :=
  max (max (a.lo * b.lo) (a.lo * b.hi)) (max (a.hi * b.lo) (a.hi * b.hi))

/-- Outward-rounded Q32.32 interval multiplication (matches `q32_iv_mul`). -/
def ivMul (a b : Q32Interval) : Q32Interval :=
  { lo := floorDivQ32 (ivMulRawMin a b)
    hi := ceilDivQ32 (ivMulRawMax a b) }

/-- Exact cleared-denominator squared-magnitude upper bound for a signed interval. -/
def ivMaxSq (iv : Q32Interval) : Int :=
  max (iv.lo * iv.lo) (iv.hi * iv.hi)

/-- Positive-part upper bound for closing velocity `max(0, v.hi)`. -/
def ivPosHi (iv : Q32Interval) : Int :=
  max 0 iv.hi

/-- Theorem 1 (Interval Addition Monotonicity & Containment):
    If `x ∈ a` and `y ∈ b`, then `x + y ∈ ivAdd a b`. -/
theorem interval_add_sound
    (x y : Int) (a b : Q32Interval)
    (hx : a.Mem x) (hy : b.Mem y) :
    (ivAdd a b).Mem (x + y) := by
  rcases hx with ⟨hax, hxa⟩
  rcases hy with ⟨hby, hyb⟩
  exact ⟨by dsimp [ivAdd]; omega, by dsimp [ivAdd]; omega⟩

/-- Theorem 2 (Interval Subtraction Monotonicity & Containment):
    If `x ∈ a` and `y ∈ b`, then `x - y ∈ ivSub a b`. -/
theorem interval_sub_sound
    (x y : Int) (a b : Q32Interval)
    (hx : a.Mem x) (hy : b.Mem y) :
    (ivSub a b).Mem (x - y) := by
  rcases hx with ⟨hax, hxa⟩
  rcases hy with ⟨hby, hyb⟩
  exact ⟨by dsimp [ivSub]; omega, by dsimp [ivSub]; omega⟩

private theorem mul_between_corners
    (x y : Int) (a b : Q32Interval)
    (hx : a.Mem x) (hy : b.Mem y) :
    ivMulRawMin a b ≤ x * y ∧ x * y ≤ ivMulRawMax a b := by
  rcases hx with ⟨hax, hxa⟩
  rcases hy with ⟨hby, hyb⟩
  have hlo_le : min (a.lo * y) (a.hi * y) ≤ x * y := by
    by_cases hy0 : 0 ≤ y
    · exact Int.le_trans (Int.min_le_left _ _) (Int.mul_le_mul_of_nonneg_right hax hy0)
    · have hyneg : 0 ≤ -y := by omega
      have hmul : x * (-y) ≤ a.hi * (-y) := Int.mul_le_mul_of_nonneg_right hxa hyneg
      have h1 : a.hi * y ≤ x * y := by grind
      exact Int.le_trans (Int.min_le_right _ _) h1
  have hhi_ge : x * y ≤ max (a.lo * y) (a.hi * y) := by
    by_cases hy0 : 0 ≤ y
    · exact Int.le_trans (Int.mul_le_mul_of_nonneg_right hxa hy0) (Int.le_max_right _ _)
    · have hyneg : 0 ≤ -y := by omega
      have hmul : a.lo * (-y) ≤ x * (-y) := Int.mul_le_mul_of_nonneg_right hax hyneg
      have h1 : x * y ≤ a.lo * y := by grind
      exact Int.le_trans h1 (Int.le_max_left _ _)
  have hcorner_lo : ∀ c : Int, min (c * b.lo) (c * b.hi) ≤ c * y := by
    intro c
    by_cases hc : 0 ≤ c
    · exact Int.le_trans (Int.min_le_left _ _) (Int.mul_le_mul_of_nonneg_left hby hc)
    · have hcneg : 0 ≤ -c := by omega
      have hmul : (-c) * y ≤ (-c) * b.hi := Int.mul_le_mul_of_nonneg_left hyb hcneg
      have h1 : c * b.hi ≤ c * y := by grind
      exact Int.le_trans (Int.min_le_right _ _) h1
  have hcorner_hi : ∀ c : Int, c * y ≤ max (c * b.lo) (c * b.hi) := by
    intro c
    by_cases hc : 0 ≤ c
    · exact Int.le_trans (Int.mul_le_mul_of_nonneg_left hyb hc) (Int.le_max_right _ _)
    · have hcneg : 0 ≤ -c := by omega
      have hmul : (-c) * b.lo ≤ (-c) * y := Int.mul_le_mul_of_nonneg_left hby hcneg
      have h1 : c * y ≤ c * b.lo := by grind
      exact Int.le_trans h1 (Int.le_max_left _ _)
  have hmin1 : ivMulRawMin a b ≤ a.lo * y := by
    unfold ivMulRawMin
    exact Int.le_trans (Int.min_le_left _ _) (hcorner_lo a.lo)
  have hmin2 : ivMulRawMin a b ≤ a.hi * y := by
    unfold ivMulRawMin
    exact Int.le_trans (Int.min_le_right _ _) (hcorner_lo a.hi)
  have hmax1 : a.lo * y ≤ ivMulRawMax a b := by
    unfold ivMulRawMax
    exact Int.le_trans (hcorner_hi a.lo) (Int.le_max_left _ _)
  have hmax2 : a.hi * y ≤ ivMulRawMax a b := by
    unfold ivMulRawMax
    exact Int.le_trans (hcorner_hi a.hi) (Int.le_max_right _ _)
  constructor
  · exact Int.le_trans (Int.le_min.mpr ⟨hmin1, hmin2⟩) hlo_le
  · exact Int.le_trans hhi_ge (Int.max_le.mpr ⟨hmax1, hmax2⟩)

/-- Theorem 3 (Outward-Rounded Q32.32 Multiplication Containment):
    For any `x ∈ a` and `y ∈ b`, the exact unscaled product `x * y` is enclosed by
    the outward-rounded Q32.32 interval `[ivMul.lo * 2^32, ivMul.hi * 2^32]`. -/
theorem interval_mul_outward_sound
    (x y : Int) (a b : Q32Interval)
    (hx : a.Mem x) (hy : b.Mem y) :
    (ivMul a b).lo * Q32_SCALE ≤ x * y ∧ x * y ≤ (ivMul a b).hi * Q32_SCALE := by
  have ⟨hmin, hmax⟩ := mul_between_corners x y a b hx hy
  unfold ivMul
  exact ⟨Int.le_trans (floorDivQ32_sound _) hmin,
         Int.le_trans hmax (ceilDivQ32_sound _)⟩

/-- Theorem 4 (Squared-Speed Upper Bound Containment):
    For any signed velocity `v ∈ [v_iv.lo, v_iv.hi]`, `v^2 <= max(v_iv.lo^2, v_iv.hi^2)`. -/
theorem interval_sq_upper_bound
    (v : Int) (v_iv : Q32Interval)
    (hv : v_iv.Mem v) :
    v * v ≤ ivMaxSq v_iv := by
  rcases hv with ⟨hlo, hhi⟩
  unfold ivMaxSq
  by_cases hv0 : 0 ≤ v
  · have hsq : v * v ≤ v_iv.hi * v_iv.hi := sq_le_sq_of_nonneg hv0 hhi
    exact Int.le_trans hsq (Int.le_max_right _ _)
  · have hneg : 0 ≤ -v := by omega
    have hle : -v ≤ -v_iv.lo := by omega
    have hsq : (-v) * (-v) ≤ (-v_iv.lo) * (-v_iv.lo) := sq_le_sq_of_nonneg hneg hle
    have h1 : v * v = (-v) * (-v) := by grind
    have h2 : v_iv.lo * v_iv.lo = (-v_iv.lo) * (-v_iv.lo) := by grind
    rw [← h1, ← h2] at hsq
    exact Int.le_trans hsq (Int.le_max_left _ _)

/-! ============================================================================
    SECTION 3: Cleared-Denominator Directional-KE & Actuator Ball Soundness
============================================================================ -/

/-- Cleared-denominator Directional-KE predicate: `v^2 <= 2 * a_brake * d`. -/
def DirectionalKESafe (d v a_brake : Int) : Prop :=
  v * v ≤ 2 * a_brake * d

/-- Interval Directional-KE predicate checked by `cbf_q32_check_ke_stopping`:
    well-formed boxes, `a_brake > 0`, `d_iv.lo >= 0`, and
    `max(0, v_iv.hi)^2 <= 2 * a_brake * d_iv.lo`. -/
def IntervalKESafe (d_iv v_iv : Q32Interval) (a_brake : Int) : Prop :=
  d_iv.WellFormed ∧
  v_iv.WellFormed ∧
  0 < a_brake ∧
  0 ≤ d_iv.lo ∧
  ivPosHi v_iv * ivPosHi v_iv ≤ 2 * a_brake * d_iv.lo

/-- Interval 2D actuator L2 ball predicate checked by `cbf_q32_check_actuator_ball_iv`:
    `max(ax_lo^2, ax_hi^2) + max(ay_lo^2, ay_hi^2) <= u_max^2`. -/
def IntervalActuatorBallSafe (ax_iv ay_iv : Q32Interval) (u_max : Int) : Prop :=
  ax_iv.WellFormed ∧
  ay_iv.WellFormed ∧
  0 ≤ u_max ∧
  ivMaxSq ax_iv + ivMaxSq ay_iv ≤ u_max * u_max

/-- Theorem 5 (Cleared-Denominator Stopping-Distance Containment):
    If `a_brake > 0`, `d >= d_lo`, `0 <= v <= v_hi`, and `2 * a_brake * d_lo >= v_hi^2`,
    then `2 * a_brake * d >= v^2`. -/
theorem interval_ke_stopping_sound
    (d d_lo v v_hi a_brake : Int)
    (ha_pos : 0 < a_brake)
    (hd : d_lo ≤ d)
    (hv_nonneg : 0 ≤ v)
    (hv_le : v ≤ v_hi)
    (h_cert : v_hi * v_hi ≤ 2 * a_brake * d_lo) :
    DirectionalKESafe d v a_brake := by
  unfold DirectionalKESafe
  have hv2 : v * v ≤ v_hi * v_hi := sq_le_sq_of_nonneg hv_nonneg hv_le
  have h2a_nonneg : 0 ≤ 2 * a_brake := by omega
  have hd_mono : 2 * a_brake * d_lo ≤ 2 * a_brake * d :=
    Int.mul_le_mul_of_nonneg_left hd h2a_nonneg
  exact Int.le_trans (Int.le_trans hv2 h_cert) hd_mono

/-- Theorem 6 (Interval-Box Directional-KE Containment & Non-Penetration):
    If the interval checker certifies `IntervalKESafe d_iv v_iv a_brake`, then EVERY
    true state `(d, v)` inside the uncertainty box `(d_iv, v_iv)` has non-negative
    clearance (`0 <= d`) and satisfies `DirectionalKESafe d (max 0 v) a_brake`. -/
theorem interval_ke_stopping_box_sound
    (d v a_brake : Int) (d_iv v_iv : Q32Interval)
    (hd_mem : d_iv.Mem d)
    (hv_mem : v_iv.Mem v)
    (h_iv_safe : IntervalKESafe d_iv v_iv a_brake) :
    DirectionalKESafe d (max 0 v) a_brake ∧ 0 ≤ d := by
  rcases h_iv_safe with ⟨_, _, ha_pos, hd_lo_nn, h_cert⟩
  have hv_pos_nn : 0 ≤ max 0 v := Int.le_max_left 0 v
  have hv_pos_le : max 0 v ≤ ivPosHi v_iv := by
    unfold ivPosHi
    exact Int.max_le.mpr ⟨Int.le_max_left 0 v_iv.hi, Int.le_trans hv_mem.2 (Int.le_max_right 0 v_iv.hi)⟩
  have hke : DirectionalKESafe d (max 0 v) a_brake :=
    interval_ke_stopping_sound d d_iv.lo (max 0 v) (ivPosHi v_iv) a_brake
      ha_pos hd_mem.1 hv_pos_nn hv_pos_le h_cert
  exact ⟨hke, Int.le_trans hd_lo_nn hd_mem.1⟩

/-- Theorem 7 (2D Actuator L2 Ball Interval Containment):
    If `IntervalActuatorBallSafe ax_iv ay_iv u_max` holds, then every command
    `(ax, ay) ∈ ax_iv × ay_iv` satisfies `ax^2 + ay^2 <= u_max^2`. -/
theorem interval_actuator_ball_sound
    (ax ay u_max : Int) (ax_iv ay_iv : Q32Interval)
    (hax : ax_iv.Mem ax)
    (hay : ay_iv.Mem ay)
    (h_ball : IntervalActuatorBallSafe ax_iv ay_iv u_max) :
    ax * ax + ay * ay ≤ u_max * u_max := by
  rcases h_ball with ⟨_, _, _, hsum⟩
  have hx2 : ax * ax ≤ ivMaxSq ax_iv := interval_sq_upper_bound ax ax_iv hax
  have hy2 : ay * ay ≤ ivMaxSq ay_iv := interval_sq_upper_bound ay ay_iv hay
  omega

/-! ============================================================================
    SECTION 4: Fail-Closed Dual-Checker Verdict Under Bounded Sensor Noise
============================================================================ -/

/-- Dual-checker verdict matching `cbf_q32_verdict_code_t` in `cbf_q32_interval.h`. -/
inductive DualVerdict where
  | safe
  | brake
  deriving Repr, DecidableEq

/-- Exact executable dual-checker decision function (mirrors `cbf_q32_interval.c`). -/
def dualCheckDecide
    (d_iv v_iv ax_iv ay_iv : Q32Interval) (a_brake u_max : Int) : DualVerdict :=
  if decide (d_iv.lo ≤ d_iv.hi) &&
     decide (v_iv.lo ≤ v_iv.hi) &&
     decide (ax_iv.lo ≤ ax_iv.hi) &&
     decide (ay_iv.lo ≤ ay_iv.hi) &&
     decide (0 < a_brake) &&
     decide (0 ≤ u_max) &&
     decide (0 ≤ d_iv.lo) &&
     decide (ivPosHi v_iv * ivPosHi v_iv ≤ 2 * a_brake * d_iv.lo) &&
     decide (ivMaxSq ax_iv + ivMaxSq ay_iv ≤ u_max * u_max)
  then DualVerdict.safe
  else DualVerdict.brake

/-- Construct symmetric sensor-noise interval `[meas - eps, meas + eps]`. -/
def sensorNoiseBox (meas eps : Int) : Q32Interval :=
  { lo := meas - eps, hi := meas + eps }

/-- Theorem 8 (Fail-Closed Soundness Under Bounded Sensor Noise):
    Suppose the true clearance `d_true` and true closing speed `v_true` lie within
    bounded sensor noise `|d_true - d_meas| <= eps_d` and `|v_true - v_meas| <= eps_v`,
    and the command lies in `ax_iv × ay_iv`.
    If `dualCheckDecide` returns `DualVerdict.safe`, then the TRUE physical state is
    guaranteed safe (`DirectionalKESafe d_true (max 0 v_true) a_brake ∧ 0 <= d_true`)
    AND the command lies inside the actuator L2 ball (`ax^2 + ay^2 <= u_max^2`). -/
theorem interval_sensor_noise_fail_closed
    (d_true d_meas eps_d v_true v_meas eps_v ax ay a_brake u_max : Int)
    (ax_iv ay_iv : Q32Interval)
    (hd_noise : d_meas - eps_d ≤ d_true ∧ d_true ≤ d_meas + eps_d)
    (hv_noise : v_meas - eps_v ≤ v_true ∧ v_true ≤ v_meas + eps_v)
    (hax : ax_iv.Mem ax)
    (hay : ay_iv.Mem ay)
    (hverdict :
      dualCheckDecide (sensorNoiseBox d_meas eps_d) (sensorNoiseBox v_meas eps_v)
        ax_iv ay_iv a_brake u_max = DualVerdict.safe) :
    DirectionalKESafe d_true (max 0 v_true) a_brake ∧
    0 ≤ d_true ∧
    ax * ax + ay * ay ≤ u_max * u_max := by
  unfold dualCheckDecide at hverdict
  split at hverdict
  · rename_i hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    rcases hcond with ⟨⟨⟨⟨⟨⟨⟨⟨hd_wf, hv_wf⟩, hax_wf⟩, hay_wf⟩, ha_pos⟩, hu_nn⟩, hd_lo_nn⟩, hke_cert⟩, hball_cert⟩
    have hke_box : IntervalKESafe (sensorNoiseBox d_meas eps_d) (sensorNoiseBox v_meas eps_v) a_brake :=
      ⟨hd_wf, hv_wf, ha_pos, hd_lo_nn, hke_cert⟩
    have hball_box : IntervalActuatorBallSafe ax_iv ay_iv u_max :=
      ⟨hax_wf, hay_wf, hu_nn, hball_cert⟩
    have ⟨hke_true, hd_nn⟩ :=
      interval_ke_stopping_box_sound d_true v_true a_brake
        (sensorNoiseBox d_meas eps_d) (sensorNoiseBox v_meas eps_v)
        hd_noise hv_noise hke_box
    have hball_true := interval_actuator_ball_sound ax ay u_max ax_iv ay_iv hax hay hball_box
    exact ⟨hke_true, hd_nn, hball_true⟩
  · contradiction

/-- Theorem 9 (Malformed Box / Invalid Parameter Fail-Closed):
    If any input interval is inverted (`lo > hi`) or `a_brake <= 0` or `u_max < 0`,
    `dualCheckDecide` unconditionally returns `DualVerdict.brake`. -/
theorem interval_malformed_fails_closed
    (d_iv v_iv ax_iv ay_iv : Q32Interval) (a_brake u_max : Int)
    (hbad : d_iv.hi < d_iv.lo ∨ v_iv.hi < v_iv.lo ∨
            ax_iv.hi < ax_iv.lo ∨ ay_iv.hi < ay_iv.lo ∨
            a_brake ≤ 0 ∨ u_max < 0) :
    dualCheckDecide d_iv v_iv ax_iv ay_iv a_brake u_max = DualVerdict.brake := by
  unfold dualCheckDecide
  split
  · rename_i hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    omega
  · rfl

private theorem ke_completing_square (d v a t : Int) :
    2 * a * (2 * d - 2 * v * t + a * t * t) =
      2 * (2 * a * d - v * v) + 2 * ((a * t - v) * (a * t - v)) := by
  grind

/-- Theorem 10 (End-to-End Continuous Braking Non-Penetration Under Sensor Noise):
    If `dualCheckDecide` certifies `DualVerdict.safe` on the sensor-noise boxes
    around `(d_meas, v_meas)`, then for EVERY true state `(d_true, v_true)` within the
    noise bounds and EVERY braking deceleration `a >= a_brake`, the true robot clearance
    `2 * d(t) = 2 * d_true - 2 * max(0, v_true) * t + a * t^2` stays non-negative for ALL `t`. -/
theorem interval_dual_checker_nonpenetration
    (d_true d_meas eps_d v_true v_meas eps_v ax ay a_brake a u_max t : Int)
    (ax_iv ay_iv : Q32Interval)
    (ha_ge : a_brake ≤ a)
    (hd_noise : d_meas - eps_d ≤ d_true ∧ d_true ≤ d_meas + eps_d)
    (hv_noise : v_meas - eps_v ≤ v_true ∧ v_true ≤ v_meas + eps_v)
    (hax : ax_iv.Mem ax)
    (hay : ay_iv.Mem ay)
    (hverdict :
      dualCheckDecide (sensorNoiseBox d_meas eps_d) (sensorNoiseBox v_meas eps_v)
        ax_iv ay_iv a_brake u_max = DualVerdict.safe) :
    0 ≤ 2 * d_true - 2 * max 0 v_true * t + a * t * t := by
  have ha_pos : 0 < a_brake := by
    by_cases hpos : 0 < a_brake
    · exact hpos
    · have hle : a_brake ≤ 0 := by omega
      have hbrake := interval_malformed_fails_closed
        (sensorNoiseBox d_meas eps_d) (sensorNoiseBox v_meas eps_v)
        ax_iv ay_iv a_brake u_max (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hle)))))
      rw [hbrake] at hverdict
      contradiction
  have ⟨hke, hd_nn, _⟩ :=
    interval_sensor_noise_fail_closed d_true d_meas eps_d v_true v_meas eps_v
      ax ay a_brake u_max ax_iv ay_iv hd_noise hv_noise hax hay hverdict
  unfold DirectionalKESafe at hke
  have hdiff_nn : 0 ≤ (a - a_brake) * d_true := Int.mul_nonneg (by omega) hd_nn
  have hmono : 2 * a_brake * d_true ≤ 2 * a * d_true := by
    have hsub : 2 * a * d_true - 2 * a_brake * d_true = 2 * ((a - a_brake) * d_true) := by grind
    omega
  have hgap : 0 ≤ 2 * a * d_true - max 0 v_true * max 0 v_true := by omega
  have hsq : 0 ≤ (a * t - max 0 v_true) * (a * t - max 0 v_true) := int_sq_nonneg _
  have hid := ke_completing_square d_true (max 0 v_true) a t
  have hprod : 0 ≤ 2 * a * (2 * d_true - 2 * max 0 v_true * t + a * t * t) := by
    rw [hid]
    omega
  exact int_nonneg_of_pos_mul_nonneg (by omega) hprod

end QNXShieldInterval

/-! ============================================================================
    AXIOM AUDIT — Must contain ZERO custom axioms and ZERO `sorryAx`
============================================================================ -/
#print axioms QNXShieldInterval.interval_add_sound
#print axioms QNXShieldInterval.interval_sub_sound
#print axioms QNXShieldInterval.interval_mul_outward_sound
#print axioms QNXShieldInterval.interval_sq_upper_bound
#print axioms QNXShieldInterval.interval_ke_stopping_sound
#print axioms QNXShieldInterval.interval_ke_stopping_box_sound
#print axioms QNXShieldInterval.interval_actuator_ball_sound
#print axioms QNXShieldInterval.interval_sensor_noise_fail_closed
#print axioms QNXShieldInterval.interval_malformed_fails_closed
#print axioms QNXShieldInterval.interval_dual_checker_nonpenetration
