/-
Fee-rate ordering for the mempool fee diagram
(`crates/mempool/src/fee_diagram.rs`). `rate_cmp` compares two fee/weight pairs
by cross multiplication; the theorems below show that relation is a total
preorder, which is what the diagram solver relies on.
-/

namespace Mempool.FeeDiagram

/-- A fee and a strictly positive weight. The Rust owner keeps the weight in
`0..i32::MAX`, so positivity is the only fact the ordering needs. -/
structure FeeWeight where
  fee : Int
  weight : Int
  weight_pos : 0 < weight

/-- Left side of the cross multiplication. -/
def cross (a b : FeeWeight) : Int := a.fee * b.weight

/-- `rate_cmp`: `a` compares below `b` when `a.fee * b.weight < b.fee * a.weight`. -/
def rateCmp (a b : FeeWeight) : Ordering :=
  if cross a b < cross b a then Ordering.lt
  else if cross a b = cross b a then Ordering.eq
  else Ordering.gt

/-- Non-strict rate order. -/
def rateLe (a b : FeeWeight) : Prop := cross a b ≤ cross b a

/-- Rate equality is mutual cross-multiplication equality. -/
def rateEq (a b : FeeWeight) : Prop := cross a b = cross b a

/-- Strict rate order. -/
def rateLt (a b : FeeWeight) : Prop := rateLe a b ∧ ¬ rateLe b a

theorem rotate (x y z : Int) : x * y * z = x * z * y := by
  rw [Int.mul_assoc, Int.mul_assoc, Int.mul_comm y z]

theorem rateLe_refl (a : FeeWeight) : rateLe a a := by
  unfold rateLe
  exact Int.le_refl _

/-- Cross-multiplied comparison is transitive on positive weights. -/
theorem rateLe_trans {a b c : FeeWeight} (hab : rateLe a b) (hbc : rateLe b c) :
    rateLe a c := by
  unfold rateLe cross at *
  have h1 : a.fee * b.weight * c.weight ≤ b.fee * a.weight * c.weight :=
    Int.mul_le_mul_of_nonneg_right hab (Int.le_of_lt c.weight_pos)
  have h2 : b.fee * c.weight * a.weight ≤ c.fee * b.weight * a.weight :=
    Int.mul_le_mul_of_nonneg_right hbc (Int.le_of_lt a.weight_pos)
  rw [rotate a.fee b.weight c.weight] at h1
  rw [rotate b.fee c.weight a.weight, rotate c.fee b.weight a.weight] at h2
  exact Int.le_of_mul_le_mul_right (Int.le_trans h1 h2) b.weight_pos

theorem rateLe_total (a b : FeeWeight) : rateLe a b ∨ rateLe b a := by
  unfold rateLe
  exact Int.le_total _ _

theorem rateLe_antisymm {a b : FeeWeight} (hab : rateLe a b) (hba : rateLe b a) :
    rateEq a b := by
  unfold rateLe rateEq at *
  exact Int.le_antisymm hab hba

theorem rateLt_trichotomy (a b : FeeWeight) :
    rateLt a b ∨ rateEq a b ∨ rateLt b a := by
  unfold rateLt rateEq rateLe
  rcases Int.lt_trichotomy (cross a b) (cross b a) with hlt | heq | hgt
  · exact Or.inl ⟨Int.le_of_lt hlt, Int.not_le.mpr hlt⟩
  · exact Or.inr (Or.inl heq)
  · exact Or.inr (Or.inr ⟨Int.le_of_lt hgt, Int.not_le.mpr hgt⟩)

theorem rateCmp_eq_iff {a b : FeeWeight} :
    (rateCmp a b = Ordering.eq) ↔ rateEq a b := by
  unfold rateCmp rateEq
  split
  · rename_i hlt; simp; omega
  · split
    · rename_i hlt heq; simp; omega
    · rename_i hlt hne; simp; omega
theorem rateCmp_lt_iff {a b : FeeWeight} :
    (rateCmp a b = Ordering.lt) ↔ cross a b < cross b a := by
  unfold rateCmp
  split
  · rename_i hlt; simp; omega
  · split
    · rename_i hlt heq; simp; omega
    · rename_i hlt hne; simp; omega
theorem rateCmp_gt_iff {a b : FeeWeight} :
    (rateCmp a b = Ordering.gt) ↔ cross b a < cross a b := by
  unfold rateCmp
  split
  · rename_i hlt; simp; omega
  · split
    · rename_i hlt heq; simp; omega
    · rename_i hlt hne; simp; omega
theorem rateCmp_not_gt_iff {a b : FeeWeight} :
    (rateCmp a b ≠ Ordering.gt) ↔ rateLe a b := by
  unfold rateCmp rateLe
  split
  · rename_i hlt; simp; omega
  · split
    · rename_i hlt heq; simp; omega
    · rename_i hlt hne; simp; omega
-- POL-05
/-- `rate_cmp` is a total preorder: reflexive, transitive, total, and
antisymmetric up to rate equality. -/
theorem rateCmp_total_preorder (a b c : FeeWeight) :
    (rateCmp a a = Ordering.eq)
    ∧ (rateCmp a b ≠ Ordering.gt → rateCmp b c ≠ Ordering.gt →
        rateCmp a c ≠ Ordering.gt)
    ∧ (rateCmp a b = Ordering.lt ∨ rateCmp a b = Ordering.eq
        ∨ rateCmp a b = Ordering.gt) := by
  refine ⟨?_, ?_, ?_⟩
  · rw [rateCmp_eq_iff]
    exact rateLe_antisymm (rateLe_refl a) (rateLe_refl a)
  · intro hab hbc
    rw [rateCmp_not_gt_iff] at hab hbc ⊢
    exact rateLe_trans hab hbc
  · rcases Int.lt_trichotomy (cross a b) (cross b a) with hlt | heq | hgt
    · exact Or.inl (rateCmp_lt_iff.mpr hlt)
    · exact Or.inr (Or.inl (rateCmp_eq_iff.mpr heq))
    · exact Or.inr (Or.inr (rateCmp_gt_iff.mpr hgt))

namespace Chain

/-- The total fee and weight of two consecutive groups. -/
private def combine (a b : FeeWeight) : FeeWeight :=
  ⟨a.fee + b.fee, a.weight + b.weight, Int.add_pos a.weight_pos b.weight_pos⟩

/-- A positive gain means that the group's rate exceeds the rate of `p`. -/
def gain (p : FeeWeight) (xs : List FeeWeight) : Int :=
  (xs.map fun x => cross x p - cross p x).sum

private theorem append_gain (p : FeeWeight) (xs ys : List FeeWeight) :
    gain p (xs ++ ys) = gain p xs + gain p ys := by
  simp [gain, List.sum_append]

/-- Every proper nonempty prefix scores strictly below at least one endpoint.
The empty prefix scores zero. The full prefix scores `gain p members`. -/
structure Chunk where
  members : List FeeWeight
  total : FeeWeight
  nonempty : members ≠ []
  value : ∀ p, gain p members = cross total p - cross p total
  inside : ∀ p xs ys, members = xs ++ ys → xs ≠ [] → ys ≠ [] →
    gain p xs < max 0 (gain p members)

private def single (x : FeeWeight) : Chunk where
  members := [x]
  total := x
  nonempty := by simp
  value := by simp [gain]
  inside := by
    intro _ xs ys split hx hy
    have h₁ := List.length_pos_iff.mpr hx
    have h₂ := List.length_pos_iff.mpr hy
    have := congrArg List.length split
    simp only [List.length_singleton, List.length_append] at this
    omega

private def join (a b : Chunk) (h : rateCmp a.total b.total = .lt) : Chunk where
  members := a.members ++ b.members
  total := combine a.total b.total
  nonempty := by simp [a.nonempty]
  value := by
    intro p
    rw [append_gain, a.value, b.value]
    simp only [combine, cross, Int.mul_add, Int.add_mul]
    omega
  inside := by
    intro p xs ys split hx hy
    have boundary : gain p a.members < 0 ∨ 0 < gain p b.members := by
      rw [a.value, b.value]
      rw [rateCmp_lt_iff] at h
      by_cases ha : rateLe p a.total
      · have hb : ¬ rateLe b.total p := fun h' => Int.not_le.mpr h (rateLe_trans h' ha)
        unfold rateLe at hb
        omega
      · unfold rateLe at ha
        omega
    rw [append_gain]
    rcases List.append_eq_append_iff.mp split with ⟨us, rfl, rhs⟩ | ⟨us, lhs, _⟩
    · rw [append_gain]
      by_cases hu : us = []
      · rw [hu]
        have : gain p [] = 0 := rfl
        omega
      · have := b.inside p us ys rhs hu hy
        omega
    · by_cases hu : us = []
      · rw [hu, List.append_nil] at lhs
        rw [← lhs]
        omega
      · have := a.inside p xs us lhs hx hu
        omega

private def push (b : Chunk) : List Chunk → List Chunk
  | [] => [b]
  | a :: rest =>
    if h : rateCmp a.total b.total = .lt then push (join a b h) rest else b :: a :: rest

private def ordered (a b : Chunk) := rateLe a.total b.total

private theorem push_spec (b : Chunk) (stack : List Chunk) (h : stack.Pairwise ordered) :
    (push b stack).reverse.flatMap Chunk.members =
      stack.reverse.flatMap Chunk.members ++ b.members ∧
    (push b stack).Pairwise ordered := by
  induction stack generalizing b with
  | nil => simp [push]
  | cons a rest ih =>
    obtain ⟨first, tail⟩ := List.pairwise_cons.mp h
    rw [push]
    split
    · rename_i lt
      obtain ⟨same, sorted⟩ := ih (join a b lt) tail
      rw [same]
      exact ⟨by simp [join], sorted⟩
    · rename_i ge
      refine ⟨by simp, List.pairwise_cons.mpr ⟨?_, h⟩⟩
      rw [rateCmp_lt_iff] at ge
      have le : rateLe b.total a.total := Int.not_lt.mp ge
      intro c hc
      rcases List.mem_cons.mp hc with rfl | hc
      · exact le
      · exact rateLe_trans le (first c hc)

def linearize (xs : List FeeWeight) : List Chunk :=
  (xs.foldl (fun stack x => push (single x) stack) []).reverse

private theorem stack_spec (xs : List FeeWeight) :
    (linearize xs).flatMap Chunk.members = xs ∧
    (linearize xs).Pairwise (fun a b => ordered b a) := by
  unfold linearize
  rw [List.pairwise_reverse]
  suffices aux : ∀ s : List Chunk, s.Pairwise ordered →
      let out := xs.foldl (fun stack x => push (single x) stack) s
      out.reverse.flatMap Chunk.members = s.reverse.flatMap Chunk.members ++ xs ∧
        out.Pairwise ordered by
    simpa using aux [] (by simp)
  induction xs with
  | nil =>
    intro s h
    simpa
  | cons x xs ih =>
    intro s h
    obtain ⟨same, sorted⟩ := push_spec (single x) s h
    obtain ⟨next, done⟩ := ih _ sorted
    refine ⟨?_, done⟩
    rw [List.foldl_cons, next, same, List.append_assoc]
    rfl

private theorem prefix_bound (p : FeeWeight) (cs : List Chunk)
    (h : ∀ c ∈ cs, rateLe c.total p) (xs ys : List FeeWeight)
    (split : cs.flatMap Chunk.members = xs ++ ys) : gain p xs ≤ 0 := by
  induction cs generalizing xs with
  | nil =>
    simp at split
    rw [split.1]
    exact Int.le_refl 0
  | cons c cs ih =>
    have le : gain p c.members ≤ 0 := by
      rw [c.value]
      exact Int.sub_nonpos_of_le (h c (by simp))
    rw [List.flatMap_cons] at split
    rcases List.append_eq_append_iff.mp split with ⟨us, rfl, rhs⟩ | ⟨us, lhs, _⟩
    · have := ih (fun d hd => h d (List.mem_cons_of_mem c hd)) us rhs
      rw [append_gain]
      omega
    · by_cases hu : us = []
      · rw [hu, List.append_nil] at lhs
        exact lhs ▸ le
      by_cases hx : xs = []
      · rw [hx]
        exact Int.le_refl 0
      have := c.inside p xs us lhs hx hu
      omega

-- POL-05
theorem shortest_best_prefix (xs : List FeeWeight) :
    (linearize xs).flatMap Chunk.members = xs ∧
    ∀ before a after, linearize xs = before ++ a :: after →
      gain a.total a.members = 0 ∧
      ∀ us vs, (a :: after).flatMap Chunk.members = us ++ vs → us ≠ [] →
        gain a.total us ≤ 0 ∧ (us.length < a.members.length → gain a.total us < 0) := by
  obtain ⟨same, sorted⟩ := stack_spec xs
  refine ⟨same, ?_⟩
  intro before a after split
  rw [split] at sorted
  have h := (List.pairwise_cons.mp (List.pairwise_append.mp sorted).2.1).1
  have self : gain a.total a.members = 0 := by rw [a.value, Int.sub_self]
  refine ⟨self, ?_⟩
  intro us vs eq ne
  have le : ∀ c ∈ a :: after, rateLe c.total a.total := by
    intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · exact rateLe_refl _
    · exact h c hc
  refine ⟨prefix_bound _ _ le _ _ eq, ?_⟩
  intro shorter
  rw [List.flatMap_cons] at eq
  rcases List.append_eq_append_iff.mp eq with ⟨ws, rfl, _⟩ | ⟨ws, lhs, _⟩
  · rw [List.length_append] at shorter
    omega
  · have ne' : ws ≠ [] := by
      intro hw
      simp [lhs, hw] at shorter
    have := a.inside a.total us ws lhs ne ne'
    omega

private theorem nonpositive_gain (p : FeeWeight) (xs : List FeeWeight)
    (le : ∀ x ∈ xs, rateLe x p) : gain p xs ≤ 0 := by
  induction xs with
  | nil => exact Int.le_refl _
  | cons x xs ih =>
    have hx : cross x p ≤ cross p x := le x (by simp)
    have h := ih (fun y hy => le y (List.mem_cons_of_mem x hy))
    simp only [gain, List.map_cons, List.sum_cons] at h ⊢
    omega

/-- In descending rate order, a prefix always matches or improves the gain
of a selection. If the gains tie, the prefix is identical or shorter. -/
private theorem better_prefix (p : FeeWeight) {picked leaves : List FeeWeight}
    (sub : picked.Sublist leaves)
    (sorted : leaves.Pairwise (fun x y => rateLe y x)) :
    ∃ front back, leaves = front ++ back ∧ gain p picked ≤ gain p front ∧
      (gain p picked = gain p front → front = picked ∨ front.length < picked.length) := by
  induction sub with
  | slnil => exact ⟨[], [], rfl, Int.le_refl _, fun _ => Or.inl rfl⟩
  | @cons xs ys x sub ih =>
    obtain ⟨head, tail⟩ := List.pairwise_cons.mp sorted
    by_cases le : rateLe x p
    · have h := nonpositive_gain p xs (fun y hy => rateLe_trans (head y (sub.mem hy)) le)
      exact ⟨[], x :: ys, rfl, h, by cases xs <;> simp⟩
    · obtain ⟨pre, post, eq, bound, _⟩ := ih tail
      have strict : gain p xs < gain p (x :: pre) := by
        unfold rateLe at le
        simp only [gain, List.map_cons, List.sum_cons] at bound ⊢
        omega
      exact ⟨x :: pre, post, by simp [eq], Int.le_of_lt strict, by omega⟩
  | @cons_cons xs ys x _ ih =>
    obtain ⟨pre, post, eq, bound, tie⟩ := ih (List.pairwise_cons.mp sorted).2
    refine ⟨x :: pre, post, by simp [eq], ?_⟩
    simp only [gain, List.map_cons, List.sum_cons, List.length_cons] at bound tie ⊢
    refine ⟨by omega, ?_⟩
    intro same
    rcases tie (by omega) with rfl | lt
    · exact Or.inl rfl
    · exact Or.inr (by omega)

-- POL-05
theorem shortest_best_with_children (xs stem leaves : List FeeWeight)
    (ne : stem ≠ []) (sorted : leaves.Pairwise (fun x y => rateLe y x))
    (before : List Chunk) (a : Chunk) (rest : List Chunk)
    (eq : linearize xs = before ++ a :: rest)
    (live : (a :: rest).flatMap Chunk.members = stem ++ leaves)
    (picked : List FeeWeight) (sub : picked.Sublist leaves) :
    gain a.total (stem ++ picked) ≤ 0 ∧
    (gain a.total (stem ++ picked) = 0 →
      a.members = stem ++ picked ∨ a.members.length < (stem ++ picked).length) := by
  obtain ⟨pre, post, hs, le, tie⟩ := better_prefix a.total sub sorted
  have optimal := (shortest_best_prefix xs).2 before a rest eq
  have split : (a :: rest).flatMap Chunk.members = (stem ++ pre) ++ post := by
    rw [live, hs, List.append_assoc]
  obtain ⟨bound, shorter⟩ := optimal.2 _ _ split (by simp [ne])
  simp only [append_gain] at bound shorter ⊢
  refine ⟨by omega, ?_⟩
  intro same
  have len : a.members.length ≤ (stem ++ pre).length := by omega
  rcases tie (by omega) with rfl | lt
  · rcases Nat.eq_or_lt_of_le len with eqLen | lt
    · rw [List.flatMap_cons] at split
      exact Or.inl (List.append_inj_left split eqLen)
    · exact Or.inr lt
  · simp only [List.length_append] at len ⊢
    exact Or.inr (by omega)

-- POL-05
theorem independent_tail_singleton (xs : List FeeWeight) (x : FeeWeight) (ys : List FeeWeight)
    (sorted : (x :: ys).Pairwise (fun u v => rateLe v u))
    (before : List Chunk) (a : Chunk) (rest : List Chunk)
    (eq : linearize xs = before ++ a :: rest)
    (live : (a :: rest).flatMap Chunk.members = x :: ys) :
    a.members = [x] := by
  have h : ∀ y ∈ a.members, rateLe y x := by
    intro y hy
    have mem : y ∈ x :: ys := by
      rw [← live, List.flatMap_cons]
      exact List.mem_append_left _ hy
    rcases List.mem_cons.mp mem with rfl | mem
    · exact rateLe_refl _
    · exact (List.pairwise_cons.mp sorted).1 _ mem
  have le := nonpositive_gain x a.members h
  rw [a.value] at le
  have opt := (shortest_best_prefix xs).2 before a rest eq
  have bound := (opt.2 [x] ys live (by simp)).2
  have short : a.members.length ≤ 1 := by
    simp [gain] at bound
    omega
  rw [List.flatMap_cons] at live
  have ne := a.nonempty
  cases h : a.members with
  | nil => contradiction
  | cons y zs =>
    rw [h] at short live
    simp at short
    simp [short] at live ⊢
    exact live.1

end Chain

end Mempool.FeeDiagram
