namespace Storage.EpochCommit

abbrev Coin := Option Nat

inductive Phase where
  | idle | pending | synced | written | flipped
  deriving DecidableEq

inductive Entry where
  | absent
  | clean (value : Nat)
  | dirty (value : Coin)

inductive Miss where
  | idle
  | waiting (value : Nat)
  | stale (value : Nat)
  deriving DecidableEq

def Miss.invalidate : Miss → Miss
  | .idle => .idle
  | .waiting v | .stale v => .stale v

def Miss.valid (disk : Coin) : Miss → Prop
  | .waiting v => disk = some v
  | _ => True

def Entry.valid (disk : Coin) : Entry → Prop
  | .clean v => disk = some v
  | _ => True

def Entry.read (disk : Coin) : Entry → Coin
  | .absent => disk
  | .clean v => some v
  | .dirty v => v

def Entry.committed (disk : Coin) : Entry → Coin
  | .clean v => some v
  | _ => disk

def Entry.flush (disk : Coin) : Entry → Coin
  | .dirty v => v
  | _ => disk

def Entry.flip : Entry → Entry
  | .dirty none => .absent
  | .dirty (some v) => .clean v
  | e => e

def Entry.install : Entry → Miss → Entry
  | .absent, .waiting v => .clean v
  | e, _ => e

structure State where
  phase : Phase
  tip : Coin
  head : Coin
  published : Coin
  disk : Coin
  cache : Entry
  miss : Miss

def initial : State := ⟨.idle, none, none, none, none, .absent, .idle⟩

def State.publicRead (s : State) : Option Coin :=
  if s.phase = .idle then some (s.cache.committed s.disk) else none

def Phase.beforeWrite : Phase → Prop
  | .idle | .pending | .synced => True
  | _ => False

structure Safe (s : State) : Prop where
  durable : s.disk = s.head
  overlay : s.cache.read s.disk = s.tip
  clean : s.cache.valid s.disk
  sampled : s.miss.valid s.disk
  visible : s.phase.beforeWrite → s.head = s.published
  current : s.phase ≠ .pending → s.phase ≠ .synced → s.tip = s.head
  settled : s.phase = .idle ∨ s.phase = .flipped → s.cache.flip = s.cache

inductive Step (s : State) : State → Prop where
  | keep (h : s.phase = .idle ∨ s.phase = .pending) :
      Step s { s with phase := .pending }
  | change (h : s.phase = .idle ∨ s.phase = .pending) (v : Coin) :
      Step s { s with phase := .pending, tip := v, cache := .dirty v }
  | cancelCreate (h : s.phase = .pending) (empty : s.disk = none) :
      Step s { s with tip := none, cache := .absent }
  | sync (h : s.phase = .pending) : Step s { s with phase := .synced }
  | write (h : s.phase = .synced) :
      Step s { s with
        phase := .written
        head := s.tip
        disk := s.cache.flush s.disk
        miss := s.miss.invalidate }
  | flip (h : s.phase = .written) :
      Step s { s with phase := .flipped, cache := s.cache.flip }
  | publish (h : s.phase = .flipped) :
      Step s { s with phase := .idle, published := s.head }
  | crash : Step s ⟨.idle, s.head, s.head, s.head, s.disk, .absent, .idle⟩
  | disconnect (h : s.phase = .idle) (previous : Coin) :
      Step s ⟨.idle, previous, previous, previous, previous,
        if previous = s.disk then s.cache else .absent, s.miss.invalidate⟩
  | evict (v : Nat) (h : s.cache = .clean v) : Step s { s with cache := .absent }
  | sample (v : Nat) (free : s.miss = .idle) (absent : s.cache = .absent)
      (hit : s.disk = some v) : Step s { s with miss := .waiting v }
  | install (h : s.miss ≠ .idle) :
      Step s { s with cache := s.cache.install s.miss, miss := .idle }

private theorem invalidated (m : Miss) (d : Coin) : m.invalidate.valid d := by
  cases m <;> trivial

private theorem flushed (e : Entry) (d : Coin) (h : e.valid d) :
    e.flush d = e.read d ∧ e.valid (e.flush d) ∧ e.read (e.flush d) = e.read d := by
  cases e <;> simp_all [Entry.valid, Entry.flush, Entry.read]

private theorem flipped (e : Entry) (d : Coin) (h : e.read d = d) (valid : e.valid d) :
    e.flip.read d = d ∧ e.flip.valid d ∧ e.flip.flip = e.flip := by
  cases e with
  | dirty v => cases v <;> simp_all [Entry.read, Entry.valid, Entry.flip]
  | _ => simp_all [Entry.read, Entry.valid, Entry.flip]

private theorem installed (e : Entry) (m : Miss) (d : Coin)
    (clean : e.valid d) (sampled : m.valid d) :
    (e.install m).read d = e.read d ∧ (e.install m).valid d ∧
    (e.flip = e → (e.install m).flip = e.install m) := by
  cases e <;> cases m <;> simp_all [Entry.read, Entry.install, Entry.valid, Miss.valid, Entry.flip]

private theorem open_visible {s : State} (safe : Safe s)
    (h : s.phase = .idle ∨ s.phase = .pending) : s.head = s.published := by
  apply safe.visible
  rcases h with h | h <;> simp [h, Phase.beforeWrite]

private theorem disconnected {s : State} (safe : Safe s) (idle : s.phase = .idle) (v : Coin) :
    Safe ⟨.idle, v, v, v, v, if v = s.disk then s.cache else .absent, s.miss.invalidate⟩ := by
  have settled := safe.settled (.inl idle)
  have live : s.cache.read s.disk = s.disk := by
    rw [safe.overlay, safe.current (by simp [idle]) (by simp [idle]), safe.durable]
  by_cases eq : v = s.disk
  · rw [ite_eq_left eq, eq]
    exact ⟨rfl, live, safe.clean, invalidated _ _, fun _ => rfl, fun _ _ => rfl, fun _ => settled⟩
  · rw [ite_eq_right eq]
    exact ⟨rfl, rfl, trivial, invalidated _ _, fun _ => rfl, fun _ _ => rfl, fun _ => rfl⟩

-- CMT-03, SYNC-05
theorem preserves {s t : State} (safe : Safe s) (move : Step s t) : Safe t := by
  cases move with
  | keep h =>
    exact ⟨safe.durable, safe.overlay, safe.clean, safe.sampled, fun _ => open_visible (s := s) safe h,
      fun ne => False.elim (ne rfl), by simp⟩
  | change h v =>
    exact ⟨safe.durable, rfl, trivial, safe.sampled, fun _ => open_visible (s := s) safe h,
      fun ne => False.elim (ne rfl), by simp⟩
  | cancelCreate h empty =>
    exact ⟨safe.durable, empty, trivial, safe.sampled, safe.visible, by simp [h], by simp [h]⟩
  | sync h =>
    exact ⟨safe.durable, safe.overlay, safe.clean, safe.sampled,
      fun _ => open_visible (s := s) safe (.inr h), fun _ ne => False.elim (ne rfl), by simp⟩
  | write _ =>
    obtain ⟨batch, valid, live⟩ := flushed _ _ safe.clean
    exact ⟨batch.trans safe.overlay, live.trans safe.overlay, valid, invalidated _ _,
      by simp [Phase.beforeWrite], fun _ _ => rfl, by simp⟩
  | flip h =>
    have live := safe.current (by simp [h]) (by simp [h])
    have head := safe.durable.trans live.symm
    obtain ⟨read, valid, fixed⟩ := flipped _ _ (safe.overlay.trans head.symm) safe.clean
    exact ⟨safe.durable, read.trans head, valid, safe.sampled, by simp [Phase.beforeWrite],
      fun _ _ => live, fun _ => fixed⟩
  | publish h =>
    exact ⟨safe.durable, safe.overlay, safe.clean, safe.sampled, fun _ => rfl,
      fun _ _ => safe.current (by simp [h]) (by simp [h]), fun _ => safe.settled (.inr h)⟩
  | crash => exact ⟨safe.durable, safe.durable, trivial, trivial, fun _ => rfl, fun _ _ => rfl, fun _ => rfl⟩
  | disconnect h v => exact disconnected safe h v
  | evict v h =>
    have clean := safe.clean
    have live := safe.overlay
    rw [h] at clean live
    exact ⟨safe.durable, Eq.trans (show s.disk = some v from clean) live, trivial,
      safe.sampled, safe.visible, safe.current, fun _ => rfl⟩
  | sample _ _ _ hit => exact ⟨safe.durable, safe.overlay, safe.clean, hit, safe.visible, safe.current, safe.settled⟩
  | install _ =>
    obtain ⟨read, valid, fixed⟩ := installed _ _ _ safe.clean safe.sampled
    exact ⟨safe.durable, read.trans safe.overlay, valid, trivial, safe.visible, safe.current,
      fun h => fixed (safe.settled h)⟩

inductive Reachable : State → Prop where
  | start : Reachable initial
  | next {s t : State} : Reachable s → Step s t → Reachable t

-- CMT-03, SYNC-05
theorem reachable_safe {s : State} (run : Reachable s) : Safe s := by
  induction run with
  | start => exact ⟨rfl, rfl, trivial, trivial, fun _ => rfl, fun _ _ => rfl, fun _ => rfl⟩
  | next _ move ih => exact preserves ih move

-- CMT-03, SYNC-05
theorem committed_matches_head {s : State} (run : Reachable s) :
    s.cache.committed s.disk = s.head := by
  have safe := reachable_safe run
  have valid := safe.clean
  rw [← safe.durable]
  cases h : s.cache <;> simp_all [Entry.committed, Entry.valid]

-- CMT-03, SYNC-05
theorem public_matches_publication {s : State} (run : Reachable s) :
    s.publicRead = some s.published ∧ s.phase = .idle ∨
    s.publicRead = none ∧ s.phase ≠ .idle := by
  by_cases h : s.phase = .idle
  · exact .inl ⟨by simp [State.publicRead, h, committed_matches_head run,
        open_visible (reachable_safe run) (.inl h)], h⟩
  · exact .inr ⟨by simp [State.publicRead, h], h⟩

-- CMT-03, SYNC-05
theorem recovery_restores_head {s : State} (run : Reachable s) :
    let recovered : State := ⟨.idle, s.head, s.head, s.head, s.disk, .absent, .idle⟩
    Reachable recovered ∧ recovered.publicRead = some s.head := by
  exact ⟨.next run .crash, congrArg some (reachable_safe run).durable⟩

-- CMT-03, SYNC-05
theorem delayed_fill_after_disconnect (v : Nat) :
    let restored : State := ⟨.idle, none, none, none, none, .absent, .stale v⟩
    let finished := { restored with
      cache := restored.cache.install restored.miss
      miss := .idle }
    Reachable restored ∧ Reachable finished ∧ finished.publicRead = some none := by
  have added := Reachable.next .start (.change (.inl rfl) (some v))
  have synced := Reachable.next added (.sync rfl)
  have written := Reachable.next synced (.write rfl)
  have recovered := Reachable.next written .crash
  have sampled := Reachable.next recovered (.sample v rfl rfl rfl)
  have undone := Reachable.next sampled (.disconnect rfl none)
  have stale : Reachable ⟨.idle, none, none, none, none, .absent, .stale v⟩ := undone
  exact ⟨stale, .next stale (.install (by simp)), rfl⟩

end Storage.EpochCommit
