import Mempool.FeeDiagram

/-!
The bounded solver uses the group's fee rate as the pivot. A positive
gain means that a set beats that rate. Dependency edges point from child
to parent. A group is closed if it includes every parent of its members.

The flow certificate consists of positive source balances, remaining
sink demands and nonzero transfers along dependencies. The balance
hypothesis records conservation. These theorems concern the resulting
cuts and ties. They do not model the Rust queue or machine integers.
-/

namespace Mempool.FeeDiagram.Bounded

variable {α : Type}
abbrev Group (α : Type) := α → Prop

def Closed (edge : α → α → Prop) (s : Group α) :=
  ∀ ⦃x y⦄, s x → edge x y → s y

def Sub (s t : Group α) := ∀ ⦃x⦄, s x → t x

variable (fee : α → FeeWeight)

open Classical in
noncomputable def gain (p : FeeWeight) (s : Group α) (nodes : List α) : Int :=
  (nodes.map fun x => if s x then cross (fee x) p - cross p (fee x) else 0).sum

open Classical in
noncomputable def weight (s : Group α) (nodes : List α) : Int :=
  (nodes.map fun x => if s x then (fee x).weight else 0).sum

private theorem modular (p : FeeWeight) (s t : Group α) (nodes : List α) :
    gain fee p (fun x => s x ∧ t x) nodes + gain fee p (fun x => s x ∨ t x) nodes =
      gain fee p s nodes + gain fee p t nodes := by
  classical
  induction nodes with
  | nil => simp [gain]
  | cons x xs ih =>
    unfold gain at ih ⊢
    by_cases hs : s x <;> by_cases ht : t x <;> simp [hs, ht] at ih ⊢ <;> omega

private theorem scaled (p q : FeeWeight) (s : Group α) (nodes : List α) :
    gain fee p s nodes * q.weight - gain fee q s nodes * p.weight =
      (cross q p - cross p q) * weight fee s nodes := by
  classical
  induction nodes with
  | nil => simp [gain, weight]
  | cons x xs ih =>
    unfold gain weight at ih ⊢
    by_cases hs : s x
    · simp only [List.map_cons, List.sum_cons, hs, ↓reduceIte, cross,
        Int.add_mul, Int.mul_add, Int.sub_mul] at ih ⊢
      rw [rotate (fee x).fee p.weight q.weight, rotate p.fee (fee x).weight q.weight,
          rotate q.fee (fee x).weight p.weight]
      omega
    · simpa [hs] using ih

private theorem grows {s t : Group α} (h : Sub s t) (xs : List α) :
    weight fee s xs ≤ weight fee t xs ∧
      (weight fee s xs = weight fee t xs → ∀ x ∈ xs, t x → s x) := by
  classical
  induction xs with
  | nil => simp [weight]
  | cons x xs ih =>
    have bump : (if s x then (fee x).weight else 0) ≤ (if t x then (fee x).weight else 0) := by
      have pos := (fee x).weight_pos
      split
      · rename_i hx; simp [h hx]
      · split <;> omega
    have cons (a : Group α) : weight fee a (x :: xs) =
        (if a x then (fee x).weight else 0) + weight fee a xs := by simp [weight]
    rw [cons, cons]
    refine ⟨by omega, ?_⟩
    intro eq y hy ht
    rcases List.mem_cons.mp hy with rfl | mem
    · apply Classical.byContradiction
      intro hn
      simp [ht, hn] at eq
      have pos := (fee y).weight_pos
      omega
    · exact ih.2 (by omega) y mem ht

private theorem difference (p q : FeeWeight) (s t : Group α) (xs : List α) :
    (gain fee p t xs - gain fee p s xs) * q.weight -
    (gain fee q t xs - gain fee q s xs) * p.weight =
    (cross q p - cross p q) * (weight fee t xs - weight fee s xs) := by
  have hs := scaled fee p q s xs
  have ht := scaled fee p q t xs
  rw [Int.sub_mul, Int.sub_mul, Int.mul_sub]
  omega

private theorem better {p q : FeeWeight} {s t : Group α} {xs : List α}
    (sub : Sub s t) (hp : gain fee p s xs < gain fee p t xs)
    (hq : gain fee q t xs ≤ gain fee q s xs) : cross p q < cross q p := by
  have gt := Int.mul_pos (Int.sub_pos_of_lt hp) q.weight_pos
  have le := Int.mul_le_mul_of_nonneg_right
    (Int.sub_nonpos_of_le hq) (Int.le_of_lt p.weight_pos)
  have eq := difference fee p q s t xs
  apply Int.not_le.mp
  intro h
  have bad := Int.mul_le_mul_of_nonneg_right
    (Int.sub_nonpos_of_le h) (Int.sub_nonneg_of_le (grows fee sub xs).1)
  simp only [Int.zero_mul] at le bad
  omega

private theorem no_increase {p q : FeeWeight} {s t : Group α} {xs : List α}
    (sub : Sub s t) (rate : cross p q < cross q p)
    (old : gain fee p t xs ≤ gain fee p s xs) (newer : gain fee q s xs ≤ gain fee q t xs) :
    weight fee s xs = weight fee t xs := by
  apply Int.le_antisymm (grows fee sub xs).1
  apply Int.not_lt.mp
  intro h
  have lhs := Int.mul_le_mul_of_nonneg_right (Int.sub_nonpos_of_le old)
    (Int.le_of_lt q.weight_pos)
  have rhs := Int.mul_nonneg (Int.sub_nonneg_of_le newer) (Int.le_of_lt p.weight_pos)
  have nz := Int.mul_pos (Int.sub_pos_of_lt rate) (Int.sub_pos_of_lt h)
  have eq := difference fee p q s t xs
  rw [Int.zero_mul] at lhs
  omega

variable {edge : α → α → Prop} {xs : List α} {p q : FeeWeight} {high done choice : Group α}

/-- The source side is the inclusion-minimal closed maximizer at rate p. -/
structure Cut (edge : α → α → Prop) (xs : List α) (p : FeeWeight) (high : Group α) : Prop where
  closed : Closed edge high
  best : ∀ s, Closed edge s → gain fee p s xs ≤ gain fee p high xs
  least : ∀ s, Closed edge s → gain fee p s xs = gain fee p high xs → Sub high s

-- POL-05
/-- Until the high side is exhausted, every best next choice stays inside
it. This holds for every tie. The choice includes the completed prefix. -/
theorem optimal_above (all : ∀ x, x ∈ xs) (cut : Cut fee edge xs p high)
    (closed : Closed edge done) (part : Sub done high) (left : ¬ Sub high done)
    (ok : Closed edge choice) (included : Sub done choice)
    (atRate : gain fee q choice xs = gain fee q done xs)
    (optimal : ∀ a, Closed edge a → Sub done a → gain fee q a xs ≤ gain fee q done xs) :
    rateCmp p q = .lt ∧ Sub choice high := by
  have gt : gain fee p done xs < gain fee p high xs := by
    have le := cut.best done closed
    have ne : gain fee p done xs ≠ gain fee p high xs := fun h => left (cut.least done closed h)
    omega
  have rate := better fee part gt (optimal high cut.closed part)
  refine ⟨rateCmp_lt_iff.mpr rate, ?_⟩
  let both := fun x => high x ∧ choice x
  let either := fun x => high x ∨ choice x
  have bc : Closed edge both := fun {_ _} h e => ⟨cut.closed h.1 e, ok h.2 e⟩
  have ec : Closed edge either := fun {_ _} h e => h.imp (fun g => cut.closed g e) (fun g => ok g e)
  have sub : Sub high either := fun {_} h => Or.inl h
  have old := cut.best either ec
  have common := optimal both bc (fun {_} h => ⟨part h, included h⟩)
  have union : gain fee q high xs ≤ gain fee q either xs := by
    have eq := modular fee q high choice xs
    unfold both at common
    unfold either
    omega
  have same := no_increase fee sub rate old union
  exact fun {x} hx => (grows fee sub xs).2 same x (all x) (Or.inr hx)

-- POL-05
/-- Once all high members are taken, no remaining extension beats the pivot. -/
theorem remaining_at_most (all : ∀ x, x ∈ xs) (cut : Cut fee edge xs p high)
    (ok : Closed edge choice) (next : Sub high choice) (more : ¬ Sub choice high)
    (atRate : gain fee q choice xs = gain fee q high xs) :
    rateLe q p := by
  apply Int.not_lt.mp
  intro rate
  have same := no_increase fee next rate (cut.best choice ok) (Int.le_of_eq atRate.symm)
  exact more (fun {x} hx => (grows fee next xs).2 same x (all x) hx)

/-- Each transfer adds to the child's original gain and subtracts from
the parent's original gain when the final balances are expanded. -/
inductive Kind (α : Type)
  | source (x : α)
  | sink (x : α)
  | sent (child parent : α)

structure Entry (α : Type) where
  kind : Kind α
  amount : Int
  positive : 0 < amount

def Entry.valid (e : Entry α) (edge : α → α → Prop) :=
  match e.kind with
  | .sent x y => edge x y
  | _ => True

def Entry.bound (e : Entry α) :=
  match e.kind with
  | .source _ => e.amount
  | _ => 0

open Classical in
noncomputable def Entry.value (e : Entry α) (s : Group α) : Int :=
  let atNode := fun x => if s x then e.amount else 0
  match e.kind with
  | .source x => atNode x
  | .sink x => -atNode x
  | .sent x y => atNode x - atNode y

def Entry.tight (e : Entry α) (s : Group α) :=
  match e.kind with
  | .source x => s x
  | .sink x => ¬ s x
  | .sent x y => s y → s x

private theorem account (e : Entry α) (valid : e.valid edge) (ok : Closed edge choice) :
    e.value choice ≤ e.bound ∧ (e.value choice = e.bound ↔ e.tight choice) := by
  classical
  have pos := e.positive
  unfold Entry.valid at valid
  unfold Entry.value Entry.bound Entry.tight
  cases k : e.kind with
  | source x => by_cases h : choice x <;> simp [h] <;> omega
  | sink x => by_cases h : choice x <;> simp [h] <;> omega
  | sent x y =>
    rw [k] at valid
    have impl : choice x → choice y := fun h => ok h valid
    by_cases hx : choice x <;> by_cases hy : choice y <;> simp [hx,hy] at impl ⊢ <;> omega

private theorem total (entries : List (Entry α)) (valid : ∀ e ∈ entries, e.valid edge)
    (ok : Closed edge choice) :
    (entries.map (fun e => e.value choice)).sum ≤ (entries.map Entry.bound).sum ∧
    ((entries.map (fun e => e.value choice)).sum = (entries.map Entry.bound).sum ↔
      ∀ e ∈ entries, e.tight choice) := by
  induction entries with
  | nil => simp
  | cons e es ih =>
    simp only [List.forall_mem_cons] at valid
    obtain ⟨h, eq⟩ := account e valid.1 ok
    obtain ⟨h', eq'⟩ := ih valid.2
    simp only [List.map_cons, List.sum_cons, List.forall_mem_cons, ← eq, ← eq']
    omega

/-- A sent amount opens a reverse edge. All original parent edges stay open. -/
inductive Reached (edge : α → α → Prop) (es : List (Entry α)) : Group α
  | start {e x} (mem : e ∈ es) (src : e.kind = .source x) : Reached edge es x
  | forward {x y} (seen : Reached edge es x) (link : edge x y) : Reached edge es y
  | reverse {e x y} (seen : Reached edge es y) (mem : e ∈ es) (link : e.kind = .sent x y) :
      Reached edge es x

-- POL-05
/-- Each positive balance, negative balance and nonzero transfer contributes
once to the original gain. If no residual path reaches an unpaid sink,
the source side is the least maximizer. -/
theorem certified_cut (es : List (Entry α)) (valid : ∀ e ∈ es, e.valid edge)
    (balance : ∀ s, gain fee p s xs = (es.map (fun e => e.value s)).sum)
    (stopped : ∀ e ∈ es, ∀ x, e.kind = .sink x → ¬ Reached edge es x) :
    Cut fee edge xs p (Reached edge es) := by
  have closed : Closed edge (Reached edge es) := fun {_ _} h e => .forward h e
  have eq : gain fee p (Reached edge es) xs = (es.map Entry.bound).sum := by
    rw [balance]
    apply (total es valid closed).2.mpr
    intro e mem
    unfold Entry.tight
    cases h : e.kind with
    | source x => exact .start mem h
    | sink x => exact stopped e mem x h
    | sent x y => exact fun seen => .reverse seen mem h
  refine ⟨closed, ?_, ?_⟩
  · intro s ok
    rw [eq, balance]
    exact (total es valid ok).1
  intro s ok optimal x hx
  rw [eq, balance] at optimal
  have tight := (total es valid ok).2.mp optimal
  induction hx with
  | start mem src =>
    have h := tight _ mem
    rwa [Entry.tight, src] at h
  | forward _ link ih => exact ok ih link
  | reverse _ mem link ih =>
    have h := tight _ mem
    rw [Entry.tight, link] at h
    exact h ih

def Residual (edge : α → α → Prop) (es : List (Entry α)) (x y : α) :=
  edge x y ∨ ∃ e ∈ es, e.kind = .sent y x

-- POL-05
/-- With all balances settled, a closed set ties the group rate exactly
when every positive transfer into it comes from another member. -/
theorem tied_iff_closed (es : List (Entry α)) (valid : ∀ e ∈ es, e.valid edge)
    (balance : ∀ s, gain fee p s xs = (es.map (fun e => e.value s)).sum)
    (settled : ∀ e ∈ es, ∃ x y, e.kind = .sent x y)
    (ok : Closed edge choice) :
    gain fee p choice xs ≤ 0 ∧ (gain fee p choice xs = 0 ↔ Closed (Residual edge es) choice) := by
  have zero : (es.map Entry.bound).sum = 0 := by
    suffices h : es.map Entry.bound = es.map (fun _ => (0 : Int)) by
      rw [h]
      suffices z : ∀ l : List (Entry α), (l.map (fun _ => (0 : Int))).sum = 0 from z es
      intro l
      induction l with
      | nil => rfl
      | cons _ _ ih => simp [ih]
    apply List.map_congr_left
    intro e mem
    obtain ⟨x, y, h⟩ := settled e mem
    simp [Entry.bound, h]
  obtain ⟨bound, eq⟩ := total es valid ok
  rw [zero] at bound eq
  rw [balance, eq]
  refine ⟨bound, ?_⟩
  constructor
  · intro tight x y hx hxy
    rcases hxy with link | ⟨e, mem, link⟩
    · exact ok hx link
    have h := tight e mem
    rw [Entry.tight, link] at h
    exact h hx
  · intro closed e mem
    obtain ⟨x, y, h⟩ := settled e mem
    rw [Entry.tight, h]
    exact fun hy => closed hy (Or.inr ⟨e, mem, h⟩)

def Reach (edge : α → α → Prop) (x y : α) :=
  ∀ s, Closed edge s → s x → s y

-- POL-05
/-- A shortest nonempty closed set has no nonempty closed proper subset.
It therefore appears among the closures that the tie rule compares. -/
theorem least_is_reach (ok : Closed edge choice)
    (least : ∀ s, Closed edge s → Sub s choice → (∃ y, s y) → Sub choice s)
    {x : α} (hx : choice x) : ∀ y, choice y ↔ Reach edge x y := by
  have closed : Closed edge (Reach edge x) := by
    intro y z hy link s cs hs
    exact cs (hy s cs hs) link
  have sub : Sub (Reach edge x) choice := fun {_} h => h choice ok hx
  have back := least _ closed sub ⟨x, fun _ _ h => h⟩
  exact fun _ => ⟨fun h => back h, fun h => sub h⟩

-- POL-05
/-- Deleting an already selected closure preserves paths between survivors. -/
theorem reuse (closed : Closed edge done) {x y : α} (hy : ¬ done y) :
    Reach edge x y ↔ Reach (fun a b => ¬ done a ∧ edge a b ∧ ¬ done b) x y := by
  constructor
  · intro h s ok hx
    have union : Closed edge (fun a => s a ∨ done a) := by
      intro a b ha link
      by_cases hb : done b
      · exact Or.inr hb
      have na : ¬ done a := fun h => hb (closed h link)
      exact Or.inl (ok (ha.resolve_right na) ⟨na, link, hb⟩)
    exact (h _ union (Or.inl hx)).resolve_right hy
  · intro h s ok hx
    exact h s (fun {_ _} ha link => ok ha link.2.1) hx

/-- A singleton does not need a cut. A tie settles the whole group with
one cut. Each other cut leaves two strictly smaller groups. -/
inductive Solves : Nat → Nat → Prop
  | singleton : Solves 1 0
  | tied {n} (many : 2 ≤ n) : Solves n 1
  | split {m n l r} (high : Solves m l) (low : Solves n r) : Solves (m + n) (1 + l + r)

-- POL-05
theorem solve_bound {n calls : Nat} (tree : Solves n calls) : calls < n := by
  induction tree <;> omega

end Mempool.FeeDiagram.Bounded
