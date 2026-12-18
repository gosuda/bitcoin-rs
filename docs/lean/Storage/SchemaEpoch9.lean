namespace Storage.SchemaEpoch9

inductive Marker where
  | absent
  | malformed
  | canonical (epoch : Nat)
  | noncanonicalNumber (epoch : Nat)
  deriving DecidableEq

def Marker.epoch : Marker → Nat
  | .canonical n | .noncanonicalNumber n => n
  | .absent | .malformed => 0

inductive Images where
  | copy
  | replay
  | convert
  deriving DecidableEq

structure Plan where
  target : Nat
  rewriteBlocks : Bool
  recodeUndoFrom : Nat
  rewriteCoins : Bool
  images : Images

def route : Nat → Option Plan
  | 2 => some ⟨3, false, 0, false, .copy⟩
  | 3 => some ⟨9, true, 1, false, .replay⟩
  | 4 | 5 => some ⟨9, true, 1, true, .convert⟩
  | 6 => some ⟨9, true, 2, true, .convert⟩
  | 7 => some ⟨9, false, 2, true, .convert⟩
  | 8 => some ⟨9, false, 0, true, .convert⟩
  | 9 => some ⟨9, false, 0, false, .convert⟩
  | _ => none

-- RCV-09
theorem supported_routes (source target : Nat) :
    (route source).map Plan.target = some target ↔
      (source = 2 ∧ target = 3) ∨ (3 ≤ source ∧ source ≤ 9 ∧ target = 9) := by
  unfold route
  split <;> simp <;> grind

inductive Roots where
  | disjoint
  | same
  | underSource
  | underTarget
  deriving DecidableEq

inductive Request where
  | node (marker : Marker) (fresh : Bool)
  | convert (marker : Marker) (targetsEmpty : Bool) (roots : Roots)

inductive Column where
  | txConfirmed | txMempool | blockHeaders | funding | spending | coinstats | blockTree
  | utxoMeta | blockBodies | undoData | scriptLive | coins | poolLedger | idxMeta | txDir
  | scriptDict | scriptPost | spendDir | scriptStats | filters
  deriving DecidableEq

def Column.all : List Column :=
  [.txConfirmed, .txMempool, .blockHeaders, .funding, .spending, .coinstats, .blockTree,
   .utxoMeta, .blockBodies, .undoData, .scriptLive, .coins, .poolLedger, .idxMeta, .txDir,
   .scriptDict, .scriptPost, .spendDir, .scriptStats, .filters]

structure LegacyCoin where
  key : Nat
  embeddedTxid : Nat
  outputs : List Nat

inductive Scope where
  | live | txindex | ledger | image
  deriving DecidableEq

def Scope.chainstate : Scope → Bool
  | .live | .image => true
  | .txindex | .ledger => false

inductive BlockInput where
  | external (outpoint : Nat)
  | sameBlock (outpoint : Nat)
  deriving DecidableEq

def BlockInput.outpoint : BlockInput → Nat
  | .external key | .sameBlock key => key

inductive UndoBody where
  | missing
  | invalid
  | present (file recordIndex : Nat) (inputs : List BlockInput)

def UndoBody.available : UndoBody → Bool
  | .present .. => true
  | .missing | .invalid => false

structure LegacyUndo where
  height : Nat
  keyHash : Nat
  version : Nat
  embeddedHash : Nat
  restores : List (Nat × Nat)
  removes : Option (List Nat)
  entriesParsed : Bool
  trailingBytes : Nat
  body : UndoBody

structure UndoV3 where
  key : Nat × Nat
  hash : Nat
  inputCoins : List (Option Nat)
  extras : List (Nat × Nat)

structure BlockRecord where
  height : Nat
  hash : Nat
  body : List Nat
  deriving DecidableEq

structure BlockImage where
  number : Nat
  bytes : List Nat
  records : List BlockRecord
  deriving DecidableEq

structure BlockFile extends BlockImage where
  readBack : List (Option BlockRecord)
  targetDigest : Nat

def BlockFile.recordAt (files : List BlockFile) (number index : Nat) : Option BlockRecord := do
  let file ← files.find? (fun f => f.number == number)
  file.records[index]?

def LegacyUndo.inputCoin (r : LegacyUndo) (i : BlockInput) : Option Nat :=
  (r.restores.find? (fun c => c.1 == i.outpoint)).map Prod.snd

def LegacyUndo.covers (r : LegacyUndo) (inputs : List BlockInput) : Bool :=
  decide ((inputs.map BlockInput.outpoint).Nodup) &&
    inputs.all (fun i => match i with
      | .external _ => (r.inputCoin i).isSome
      | .sameBlock _ => true)

def LegacyUndo.valid (version : Nat) (scope : Scope) (files : List BlockFile)
    (authenticatedBlock : List Nat → Option (Nat × List BlockInput)) (r : LegacyUndo) : Bool :=
  r.version == version && r.embeddedHash == r.keyHash &&
    r.entriesParsed && r.trailingBytes == 0 &&
    ((version == 1 && r.removes.isSome) || (version == 2 && r.removes.isNone)) &&
    decide ((r.restores.map Prod.fst ++ r.removes.getD []).Nodup) &&
    (!scope.chainstate || match r.body with
      | .missing => true
      | .invalid => false
      | .present number index inputs =>
        match BlockFile.recordAt files number index with
        | none => false
        | some b => b.height == r.height && b.hash == r.keyHash &&
            authenticatedBlock b.body == some (r.keyHash, inputs) && r.covers inputs)

def LegacyUndo.encodeV3 (scope : Scope) (r : LegacyUndo) : UndoV3 :=
  let inputs := match r.body with
    | .present _ _ xs => if scope.chainstate then xs else []
    | _ => []
  let outpoints := inputs.map BlockInput.outpoint
  ⟨(r.height, r.keyHash), r.keyHash, inputs.map r.inputCoin,
    r.restores.filter (fun c => !(outpoints.contains c.1))⟩

inductive Boundary where
  | position | liveExtent | imageExtent
  deriving DecidableEq

def reboundOffset (storedLength : BlockRecord → Nat) (boundary : Boundary) :
    List BlockRecord → Nat → Option Nat
  | [], offset => if boundary ≠ .position ∧ offset = 0 then some 0 else none
  | r :: rs, offset =>
    if offset = 0 then some 0
    else if offset < 44 + r.body.length then none
    else (reboundOffset storedLength boundary rs (offset - (44 + r.body.length))).map
      (fun next => 48 + storedLength r + next)

inductive SourceReference where
  | unchanged
  | malformedHead
  | recordAfterUnframedBytes
  | location (file offset : Nat)

structure Binding where
  key : Nat
  payload : Nat
  source : SourceReference
  target : Option (Nat × Nat)

def Binding.valid (files : List BlockFile) (storedLength : BlockRecord → Nat)
    (boundary : Boundary) (r : Binding) : Bool :=
  match r.source with
  | .unchanged => r.target == none
  | .malformedHead | .recordAfterUnframedBytes => false
  | .location file offset =>
    match files.find? (fun f => f.number == file) with
    | none => boundary != .liveExtent && r.target == some (file, offset)
    | some f =>
      match reboundOffset storedLength boundary f.records offset with
      | none => boundary == .position && r.target == some (file, offset)
      | some next => r.target == some (file, next)

def Binding.destination (r : Binding) := (r.key, r.payload, r.target)

structure Family where
  column : Column
  sourceRows : Nat
  targetRows : Nat
  sourceDigest : Nat
  targetDigest : Nat

structure Engine where
  families : List Family
  coins : List LegacyCoin
  undo : List LegacyUndo
  positions : List Binding
  metadata : List Binding

structure Replay where
  checkpointHeight : Nat
  headHeight : Nat
  canonicalHash : Nat → Nat

def Replay.covers (s : Replay) (undo : List LegacyUndo) : Bool :=
  decide (s.checkpointHeight ≤ s.headHeight) &&
    (List.range (s.headHeight - s.checkpointHeight)).all (fun i =>
      let height := s.checkpointHeight + i + 1
      undo.any (fun row => row.height == height &&
        (row.keyHash == s.canonicalHash height && row.body.available)))

structure Evidence where
  checkpointComplete : Bool
  replay : Replay
  live : Engine
  txindex : Option Engine
  ledger : Option Engine
  images : List Engine
  blockFiles : Option (List BlockFile)
  copiedBlockFiles : Option (List BlockImage)
  authenticatedBlock : List Nat → Option (Nat × List BlockInput)
  storedLength : BlockRecord → Nat
  bodyDigest : List Nat → Nat
  bindingDigest : List (Nat × Nat × Option (Nat × Nat)) → Nat
  undoDigest : List UndoV3 → Nat
  coinDigest : List (Nat × List Nat) → Nat
  routeVerified : Plan → Bool
  scratchRemoved : Bool
  filesSynced : Bool
  tempSynced : Bool
  renamed : Bool
  directorySynced : Bool
  reportFlushed : Bool

def Evidence.engines (e : Evidence) : List (Scope × Engine) :=
  [(.live, e.live)] ++ e.txindex.toList.map (fun db => (.txindex, db)) ++
    e.ledger.toList.map (fun db => (.ledger, db)) ++ e.images.map (fun db => (.image, db))

structure Expected where
  rows : Nat
  valid : Bool
  digest : Nat

def Evidence.expected (e : Evidence) (p : Plan) (s : Scope × Engine) (f : Family) : Expected :=
  let copy : Expected := ⟨f.sourceRows, true, f.sourceDigest⟩
  let rebind := fun (rows : List Binding) (boundary : Boundary) =>
    if p.rewriteBlocks && s.1.chainstate then
      (⟨rows.length, rows.all (Binding.valid (e.blockFiles.getD []) e.storedLength boundary),
        e.bindingDigest (rows.map Binding.destination)⟩ : Expected)
    else copy
  match f.column with
  | .blockBodies => rebind s.2.positions .position
  | .utxoMeta => rebind s.2.metadata (if s.1 = .image then .imageExtent else .liveExtent)
  | .undoData =>
    if p.recodeUndoFrom ≠ 0 ∧ (s.1 ≠ .ledger ∨ p.recodeUndoFrom = 1) then
      ⟨s.2.undo.length, s.2.undo.all (LegacyUndo.valid p.recodeUndoFrom s.1
          (e.blockFiles.getD []) e.authenticatedBlock),
        e.undoDigest (s.2.undo.map (LegacyUndo.encodeV3 s.1))⟩
    else copy
  | .coins =>
    if p.rewriteCoins && s.1.chainstate then
      ⟨s.2.coins.length, s.2.coins.all (fun c => c.embeddedTxid == c.key),
        e.coinDigest (s.2.coins.map fun c => (c.key, c.outputs))⟩
    else copy
  | _ => copy

def Family.matchesCopy (expected : Expected) (f : Family) : Bool :=
  f.targetRows == f.sourceRows && f.sourceRows == expected.rows &&
    expected.valid && f.targetDigest == expected.digest

def Family.Correct (expected : Expected) (f : Family) : Prop :=
  f.targetRows = f.sourceRows ∧ f.sourceRows = expected.rows ∧
    expected.valid = true ∧ f.targetDigest = expected.digest

-- RCV-09, RCV-10
theorem Family.matchesCopy_iff (w : Expected) (f : Family) :
    f.matchesCopy w = true ↔ f.Correct w := by
  simp [Family.matchesCopy, Family.Correct, and_assoc]

def Evidence.verify (e : Evidence) (p : Plan) : Bool :=
  (p.images != .replay || (e.checkpointComplete && e.replay.covers e.live.undo)) &&
    (e.blockFiles.isSome &&
      (p.rewriteBlocks == false || (e.blockFiles.getD []).all (fun b =>
        b.readBack == b.records.map some &&
        b.targetDigest == e.bodyDigest (b.records.flatMap BlockRecord.body))) &&
      (p.rewriteBlocks || e.copiedBlockFiles == some ((e.blockFiles.getD []).map BlockFile.toBlockImage))) &&
    e.engines.all (fun s => s.2.families.map Family.column == Column.all &&
      s.2.families.all (fun f => f.matchesCopy (e.expected p s f))) && e.routeVerified p

def Verified (e : Evidence) (p : Plan) : Prop :=
  (p.images = .replay → e.checkpointComplete = true ∧ e.replay.covers e.live.undo = true) ∧
    e.routeVerified p = true ∧
    (e.blockFiles.isSome = true ∧
      (p.rewriteBlocks = true → ∀ b ∈ e.blockFiles.getD [], b.readBack = b.records.map some ∧
        b.targetDigest = e.bodyDigest (b.records.flatMap BlockRecord.body)) ∧
      (p.rewriteBlocks = false →
        e.copiedBlockFiles = some ((e.blockFiles.getD []).map BlockFile.toBlockImage))) ∧
    ∀ s ∈ e.engines, s.2.families.map Family.column = Column.all ∧
      ∀ f ∈ s.2.families, f.Correct (e.expected p s f)

-- RCV-09, RCV-10
theorem verify_iff (e : Evidence) (p : Plan) : e.verify p = true ↔ Verified e p := by
  simp only [Evidence.verify, Verified, List.all_eq_true, Family.matchesCopy_iff,
    Bool.and_eq_true, Bool.or_eq_true, bne_iff_ne, beq_iff_eq]
  grind

-- RCV-09, RCV-10
theorem verified_covers_every_column (e : Evidence) (p : Plan) (h : Verified e p)
    (s : Scope × Engine) (hs : s ∈ e.engines) (c : Column) :
    c ∈ s.2.families.map Family.column := by
  rw [(h.2.2.2 s hs).1]
  cases c <;> decide

-- RCV-09, RCV-10
theorem verified_present_txindex (e : Evidence) (p : Plan) (h : Verified e p)
    (db : Engine) (present : e.txindex = some db) :
    db.families.map Family.column = Column.all := by
  exact (h.2.2.2 (.txindex, db) (by simp [Evidence.engines, present])).1

-- RCV-09, RCV-10
theorem compact_inputs_match_block (e : Evidence) (version : Nat) (s : Scope) (r : LegacyUndo)
    (chainstate : s.chainstate = true) (number index : Nat) (inputs : List BlockInput)
    (present : r.body = .present number index inputs)
    (valid : r.valid version s (e.blockFiles.getD []) e.authenticatedBlock = true) :
    ∃ b, BlockFile.recordAt (e.blockFiles.getD []) number index = some b ∧
      b.height = r.height ∧ b.hash = r.keyHash ∧
      e.authenticatedBlock b.body = some (r.keyHash, inputs) ∧ r.covers inputs = true := by
  simp only [LegacyUndo.valid, Bool.and_eq_true] at valid
  have body := valid.2
  cases found : BlockFile.recordAt (e.blockFiles.getD []) number index with
  | none => simp [chainstate, present, found] at body
  | some b =>
    refine ⟨b, rfl, ?_⟩
    simpa [chainstate, present, found, and_assoc] using body

-- RCV-09, RCV-10
theorem compact_external_inputs_restored (e : Evidence) (version : Nat) (s : Scope) (r : LegacyUndo)
    (chainstate : s.chainstate = true) (number index : Nat) (inputs : List BlockInput)
    (present : r.body = .present number index inputs)
    (valid : r.valid version s (e.blockFiles.getD []) e.authenticatedBlock = true) :
    (inputs.map BlockInput.outpoint).Nodup ∧
      (r.encodeV3 s).inputCoins = inputs.map r.inputCoin ∧
      ∀ key, BlockInput.external key ∈ inputs → (r.inputCoin (.external key)).isSome = true := by
  obtain ⟨_, _, _, _, _, covered⟩ :=
    compact_inputs_match_block e version s r chainstate number index inputs present valid
  simp only [LegacyUndo.covers, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at covered
  refine ⟨covered.1, ?_, fun key mem => covered.2 (.external key) mem⟩
  simp [LegacyUndo.encodeV3, present, chainstate]

-- RCV-09, RCV-10
theorem verified_undo_recode (e : Evidence) (p : Plan) (h : Verified e p)
    (rewrite : p.recodeUndoFrom ≠ 0) (f : Family) (member : f ∈ e.live.families)
    (kind : f.column = .undoData) :
    f.sourceRows = e.live.undo.length ∧
      (∀ row ∈ e.live.undo,
        row.valid p.recodeUndoFrom .live (e.blockFiles.getD []) e.authenticatedBlock = true) ∧
      f.targetDigest = e.undoDigest (e.live.undo.map (LegacyUndo.encodeV3 .live)) := by
  have ok := (h.2.2.2 (.live, e.live) (by simp [Evidence.engines])).2 f member
  simpa [Evidence.expected, kind, rewrite] using ok.2

-- RCV-09, RCV-10
theorem verified_replay_suffix (e : Evidence) (h : Verified e ⟨9, true, 1, false, .replay⟩)
    (height : Nat) (above : e.replay.checkpointHeight < height)
    (through : height ≤ e.replay.headHeight) :
    ∃ row ∈ e.live.undo, row.height = height ∧ row.keyHash = e.replay.canonicalHash height ∧
      row.valid 1 .live (e.blockFiles.getD []) e.authenticatedBlock = true ∧
      ∃ number index inputs, row.body = .present number index inputs := by
  have covered := (h.1 rfl).2
  simp only [Replay.covers, Bool.and_eq_true, List.all_eq_true, List.mem_range,
    List.any_eq_true, beq_iff_eq] at covered
  have found := covered.2 (height - e.replay.checkpointHeight - 1) (by omega)
  rw [show e.replay.checkpointHeight + (height - e.replay.checkpointHeight - 1) + 1 = height
    by omega] at found
  obtain ⟨row, member, atHeight, canonical, available⟩ := found
  have column := verified_covers_every_column e _ h (.live, e.live)
    (by simp [Evidence.engines]) .undoData
  obtain ⟨f, inLive, kind⟩ := List.mem_map.mp column
  have valid := (verified_undo_recode e _ h (by decide) f inLive kind).2.1 row member
  refine ⟨row, member, atHeight, canonical, valid, ?_⟩
  cases body : row.body with
  | missing | invalid => simp [body, UndoBody.available] at available
  | present number index inputs => exact ⟨number, index, inputs, rfl⟩

-- RCV-09, RCV-10
theorem verified_head_rebind (e : Evidence) (p : Plan) (h : Verified e p)
    (rewrite : p.rewriteBlocks = true) (f : Family) (member : f ∈ e.live.families)
    (kind : f.column = .utxoMeta) :
    f.sourceRows = e.live.metadata.length ∧
      (∀ row ∈ e.live.metadata,
        row.valid (e.blockFiles.getD []) e.storedLength .liveExtent = true) ∧
      f.targetDigest = e.bindingDigest (e.live.metadata.map Binding.destination) := by
  have ok := (h.2.2.2 (.live, e.live) (by simp [Evidence.engines])).2 f member
  simpa [Evidence.expected, kind, rewrite, Scope.chainstate] using ok.2

-- RCV-09, RCV-10
theorem verified_block_readback (e : Evidence) (p : Plan) (h : Verified e p)
    (rewrite : p.rewriteBlocks = true) (b : BlockFile) (member : b ∈ e.blockFiles.getD []) :
    none ∉ b.readBack ∧ b.targetDigest = e.bodyDigest (b.records.flatMap BlockRecord.body) := by
  obtain ⟨readBack, digest⟩ := h.2.2.1.2.1 rewrite b member
  exact ⟨by simp [readBack], digest⟩

-- RCV-09, RCV-10
theorem verified_block_copy (e : Evidence) (p : Plan) (h : Verified e p)
    (copy : p.rewriteBlocks = false) :
    ∃ files, e.blockFiles = some files ∧ e.copiedBlockFiles = some (files.map BlockFile.toBlockImage) := by
  obtain ⟨present, _, copied⟩ := h.2.2.1
  cases found : e.blockFiles with
  | none => simp [found] at present
  | some files => exact ⟨files, rfl, by simpa [found] using copied copy⟩

-- RCV-09, RCV-10
theorem legacy_undo_requires_complete_distinct_entries :
    let row : LegacyUndo := ⟨5, 8, 1, 8, [(2, 31), (3, 41)], some [1, 4], true, 0, .missing⟩
    let valid := LegacyUndo.valid 1 .live [] (fun _ => none)
    valid row = true ∧ (row.encodeV3 .live).extras = [(2, 31), (3, 41)] ∧
      valid { row with restores := [(2, 31), (2, 41)] } = false ∧
      valid { row with removes := some [1, 2] } = false ∧
      valid { row with removes := some [4, 4] } = false ∧
      valid { row with removes := none } = false ∧
      valid { row with entriesParsed := false } = false ∧
      valid { row with trailingBytes := 1 } = false := by
  decide

-- RCV-09, RCV-10
theorem undo_recode_preserves_extras :
    let file : BlockFile := ⟨⟨0, [7], [⟨5, 8, [7]⟩]⟩, [some ⟨5, 8, [7]⟩], 7⟩
    let inputs : List BlockInput := [.sameBlock 1, .external 3]
    let auth := fun bytes : List Nat => if bytes == [7] then some (8, inputs) else none
    let row : LegacyUndo := ⟨5, 8, 2, 8, [(2, 31), (3, 41)], none, true, 0, .present 0 0 inputs⟩
    let valid := LegacyUndo.valid 2 .live [file] auth
    row.valid 1 .live [file] auth = false ∧ valid row = true ∧
      valid { row with removes := some [] } = false ∧
      valid { row with trailingBytes := 1 } = false ∧
      valid { row with height := 6 } = false ∧
      valid { row with body := .present 0 0 [.external 3, .sameBlock 1] } = false ∧
      valid { row with body := .present 0 0 [.sameBlock 1, .sameBlock 3] } = false ∧
      valid { row with body := .present 0 1 inputs } = false ∧
      valid { row with restores := [(2, 31)] } = false ∧
      row.valid 2 .image [file] (fun _ => none) = false ∧
      row.valid 2 .live [file] (fun _ => some (9, inputs)) = false ∧
      (row.encodeV3 .live).inputCoins = [none, some 41] ∧
      (row.encodeV3 .live).extras = [(2, 31)] ∧
      (row.encodeV3 .txindex).extras = [(2, 31), (3, 41)] := by
  decide

-- RCV-09, RCV-10
theorem undo_recode_follows_authenticated_input_order :
    let file : BlockFile := ⟨⟨0, [7], [⟨5, 8, [7]⟩]⟩, [some ⟨5, 8, [7]⟩], 7⟩
    let inputs : List BlockInput := [.external 3, .sameBlock 1, .external 2]
    let auth := fun _ : List Nat => some (8, inputs)
    let row : LegacyUndo := ⟨5, 8, 1, 8, [(2, 31), (3, 41)], some [], true, 0, .present 0 0 inputs⟩
    let duplicate : List BlockInput := [.external 3, .external 3]
    row.valid 1 .image [file] auth = true ∧
      (row.encodeV3 .image).inputCoins = [some 41, none, some 31] ∧
      (row.encodeV3 .image).extras = [] ∧
      LegacyUndo.valid 1 .image [file] auth { row with restores := [(3, 41)] } = false ∧
      LegacyUndo.valid 1 .live [file] (fun _ => some (8, duplicate))
        { row with body := .present 0 0 duplicate } = false := by
  decide

-- RCV-09, RCV-10
theorem stale_extent_refused :
    let file : BlockFile := ⟨⟨0, [7], [⟨1, 2, [7]⟩]⟩, [some ⟨1, 2, [7]⟩], 0⟩
    let head : Binding := ⟨0, 0, .location 0 45, some (0, 45)⟩
    let rebound : Binding := { head with target := some (0, 53) }
    head.valid [file] (fun _ => 5) .liveExtent = false ∧
      head.valid [file] (fun _ => 5) .imageExtent = false ∧
      rebound.valid [file] (fun _ => 5) .liveExtent = true ∧
      head.valid [] (fun _ => 5) .liveExtent = false ∧
      head.valid [] (fun _ => 5) .imageExtent = true := by
  decide

inductive Phase where
  | start
  | refused
  | opened
  | copy (plan : Plan)
  | verified (plan : Plan)
  | ready (target : Nat)
  | temp (target : Nat)
  | visible (target : Nat)
  | synced (target : Nat)
  | success (target : Nat)
  | aborted
  | uncertain (target : Nat)
  | reportFailed (target : Nat)

def admission : Request → Phase
  | .node m fresh =>
    if m = .canonical 9 then .opened
    else if m = .absent ∧ fresh = true then .ready 9 else .refused
  | .convert m empty roots =>
    if empty = true ∧ roots = .disjoint then
      match route m.epoch with
      | some p => .copy p
      | none => .refused
    else .refused

-- RCV-09
theorem node_refusal (m : Marker) (fresh : Bool) :
    admission (.node m fresh) = .refused ↔
      m ≠ .canonical 9 ∧ (m ≠ .absent ∨ fresh = false) := by
  simp only [admission]
  split <;> grind

-- RCV-09
theorem converter_refusal (m : Marker) (empty : Bool) (roots : Roots) :
    admission (.convert m empty roots) = .refused ↔
      empty = false ∨ roots ≠ .disjoint ∨ m.epoch < 2 ∨ 9 < m.epoch := by
  have unsupported : route m.epoch = none ↔ m.epoch < 2 ∨ 9 < m.epoch := by
    unfold route
    split <;> grind
  simp only [admission]
  grind

def Request.needsReport : Request → Bool
  | .node .. => false
  | .convert .. => true

def step (r : Request) (e : Evidence) : Phase → Phase
  | .start => admission r
  | .copy p => if e.verify p then .verified p else .aborted
  | .verified p => if e.scratchRemoved && e.filesSynced then .ready p.target else .aborted
  | .ready t => if e.tempSynced then .temp t else .aborted
  | .temp t => if e.renamed then .visible t else .aborted
  | .visible t => if e.directorySynced then .synced t else .uncertain t
  | .synced t => if r.needsReport && !e.reportFlushed then .reportFailed t else .success t
  | terminal => terminal

def run (r : Request) (e : Evidence) : Nat → Phase
  | 0 => .start
  | n + 1 => step r e (run r e n)

-- RCV-09
theorem refusal_stops_before_copy (r : Request) (e : Evidence) (h : admission r = .refused)
    (n : Nat) : run r e (n + 1) = .refused := by
  induction n with
  | zero => exact h
  | succ _ ih => rw [run, ih]; rfl

-- RCV-09
theorem retired_nodes_refused (epoch : Nat) (retired : epoch < 9) (fresh : Bool)
    (e : Evidence) (n : Nat) :
    run (.node (.canonical epoch) fresh) e (n + 1) = .refused := by
  apply refusal_stops_before_copy
  rw [node_refusal]
  grind

def Eligible (r : Request) (p : Plan) : Prop :=
  ∃ m, r = .convert m true .disjoint ∧ route m.epoch = some p

def Prepared (r : Request) (e : Evidence) (t : Nat) : Prop :=
  (r = .node .absent true ∧ t = 9) ∨
    ∃ p, Eligible r p ∧ Verified e p ∧ e.scratchRemoved = true ∧ e.filesSynced = true ∧ p.target = t

def Published (r : Request) (e : Evidence) (t : Nat) : Prop :=
  Prepared r e t ∧ e.tempSynced = true ∧ e.renamed = true

-- RCV-09, RCV-10
theorem epoch8_publication (m : Marker) (empty : Bool) (roots : Roots) (e : Evidence) (t : Nat)
    (epoch : m.epoch = 8) (h : Published (.convert m empty roots) e t) :
    empty = true ∧ roots = .disjoint ∧ t = 9 ∧
      Verified e ⟨9, false, 0, true, .convert⟩ := by
  rcases h.1 with ⟨bad, _⟩ | ⟨p, ⟨source, req, hr⟩, hv, _, _, ht⟩
  · cases bad
  · cases req
    rw [epoch] at hr
    simp [route] at hr
    subst p
    exact ⟨rfl, rfl, ht.symm, hv⟩

def invariant (r : Request) (e : Evidence) : Phase → Prop
  | .start | .refused | .aborted => True
  | .opened => ∃ fresh, r = .node (.canonical 9) fresh
  | .copy p => Eligible r p
  | .verified p => Eligible r p ∧ Verified e p
  | .ready t => Prepared r e t
  | .temp t => Prepared r e t ∧ e.tempSynced = true
  | .visible t => Published r e t
  | .uncertain t => Published r e t ∧ e.directorySynced = false
  | .synced t => Published r e t ∧ e.directorySynced = true
  | .reportFailed t => Published r e t ∧ e.directorySynced = true ∧
      r.needsReport = true ∧ e.reportFlushed = false
  | .success t => Published r e t ∧ e.directorySynced = true ∧
      (r.needsReport = true → e.reportFlushed = true)

-- RCV-09
theorem admission_safe (r : Request) (e : Evidence) : invariant r e (admission r) := by
  cases r with
  | node m fresh =>
    simp only [admission]
    split
    · exact ⟨fresh, by grind⟩
    · split
      · exact Or.inl ⟨by grind, rfl⟩
      · trivial
  | convert m empty roots =>
    simp only [admission]
    split
    · split
      · exact ⟨m, by grind, by assumption⟩
      · trivial
    · trivial

-- RCV-09, RCV-10
theorem invariant_step (r : Request) (e : Evidence) (s : Phase) (h : invariant r e s) :
    invariant r e (step r e s) := by
  cases s with
  | start => exact admission_safe r e
  | copy p =>
    simp only [step]
    split
    · exact ⟨h, (verify_iff e p).mp (by assumption)⟩
    · trivial
  | verified p =>
    simp only [step, Bool.and_eq_true]
    split
    · rename_i ready
      exact Or.inr ⟨p, h.1, h.2, ready.1, ready.2, rfl⟩
    · trivial
  | ready t =>
    simp only [step]
    split
    · exact ⟨h, by assumption⟩
    · trivial
  | temp t =>
    simp only [step]
    split
    · exact ⟨h.1, h.2, by assumption⟩
    · trivial
  | visible t =>
    simp only [step]
    split <;> exact ⟨h, by grind⟩
  | synced t =>
    simp only [step, Bool.and_eq_true]
    split <;> exact ⟨h.1, h.2, by grind⟩
  | _ => exact h

-- RCV-09, RCV-10
theorem trace_invariant (r : Request) (e : Evidence) (n : Nat) : invariant r e (run r e n) := by
  induction n with
  | zero => trivial
  | succ n ih => exact invariant_step r e (run r e n) ih

-- RCV-09, RCV-10
theorem success_requires_sync (r : Request) (e : Evidence) (n t : Nat)
    (h : run r e n = .success t) :
    Published r e t ∧ e.directorySynced = true ∧ (r.needsReport = true → e.reportFlushed = true) := by
  have safe := trace_invariant r e n
  rw [h] at safe
  exact safe

-- RCV-09, RCV-10
theorem conversion_completes (m : Marker) (p : Plan) (e : Evidence)
    (hr : route m.epoch = some p) (hv : Verified e p)
    (hio : e.scratchRemoved = true ∧ e.filesSynced = true ∧ e.tempSynced = true ∧
      e.renamed = true ∧ e.directorySynced = true ∧ e.reportFlushed = true) :
    run (.convert m true .disjoint) e 7 = .success p.target := by
  obtain ⟨hs, hf, ht, hrn, hd, hw⟩ := hio
  simp [run, step, admission, hr, (verify_iff e p).mpr hv, hs, hf, ht, hrn, hd, hw]

private def liveEngine (undo : List LegacyUndo) : Engine :=
  let families := Column.all.map fun c =>
    let rows := if c == .undoData then undo.length else 0
    (⟨c, rows, rows, 0, 0⟩ : Family)
  ⟨families, [], undo, [], []⟩

private def emptyConversion (base : Evidence) : Evidence :=
  { base with
    live := liveEngine []
    txindex := none
    ledger := none
    images := []
    blockFiles := some []
    copiedBlockFiles := some []
    coinDigest := fun _ => 0
    undoDigest := fun _ => 0
    bindingDigest := fun _ => 0
    routeVerified := fun _ => true
    scratchRemoved := true
    filesSynced := true
    tempSynced := true
    renamed := true
    directorySynced := true
    reportFlushed := true }

-- RCV-09, RCV-10
theorem conversion_without_txindex (base : Evidence) :
    let e := emptyConversion base
    let complete := e.live
    let incomplete := { complete with families := [] }
    let request := Request.convert (.canonical 9) true .disjoint
    run request e 7 = .success 9 ∧
      run request { e with txindex := some complete } 7 = .success 9 ∧
      run request { e with txindex := some incomplete } 7 = .aborted ∧
      run request { e with live := incomplete } 7 = .aborted := by
  exact ⟨rfl, rfl, rfl, rfl⟩

-- RCV-09, RCV-10
theorem copied_blocks_require_exact_evidence (base : Evidence) :
    let image : BlockImage := ⟨1, [7, 9], [⟨5, 8, [7]⟩]⟩
    let file : BlockFile := ⟨image, [], 0⟩
    let e := { emptyConversion base with blockFiles := some [file], copiedBlockFiles := some [image] }
    let convert := fun epoch evidence => run (.convert (.canonical epoch) true .disjoint) evidence 7
    convert 7 e = .success 9 ∧ convert 8 e = .success 9 ∧ convert 9 e = .success 9 ∧
      convert 7 { e with blockFiles := none, copiedBlockFiles := some [] } = .aborted ∧
      convert 8 { e with copiedBlockFiles := none } = .aborted ∧
      convert 9 { e with copiedBlockFiles := some [] } = .aborted ∧
      convert 7 { e with copiedBlockFiles := some [{ image with bytes := [7, 8] }] } = .aborted ∧
      convert 8 { e with copiedBlockFiles := some [{ image with number := 2 }] } = .aborted ∧
      convert 9 { e with copiedBlockFiles := some [{ image with records := [] }] } = .aborted := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

-- RCV-09, RCV-10
theorem replay_requires_only_the_canonical_suffix (base : Evidence) :
    let block : BlockRecord := ⟨5, 8, [7]⟩
    let file : BlockFile := ⟨⟨0, [7], [block]⟩, [some block], 7⟩
    let inputs : List BlockInput := [.sameBlock 1, .external 3]
    let row : LegacyUndo := ⟨5, 8, 1, 8, [(3, 41)], some [], true, 0, .present 0 0 inputs⟩
    let stale := { row with keyHash := 9, embeddedHash := 9, body := .missing }
    let e := { emptyConversion base with
      checkpointComplete := true
      replay := ⟨4, 5, fun _ => 8⟩
      live := liveEngine [row, stale]
      blockFiles := some [file]
      authenticatedBlock := fun _ => some (8, inputs)
      bodyDigest := fun _ => 7 }
    let convert := fun evidence => run (.convert (.canonical 3) true .disjoint) evidence 7
    convert e = .success 9 ∧
      convert { e with live := liveEngine [{ row with body := .missing }] } = .aborted ∧
      convert { e with live := liveEngine [] } = .aborted ∧
      convert { e with replay := ⟨4, 5, fun _ => 9⟩ } = .aborted ∧
      convert { e with live := liveEngine [{ row with restores := [] }] } = .aborted ∧
      convert { e with replay := ⟨3, 5, fun _ => 8⟩ } = .aborted ∧
      convert { e with replay := ⟨6, 5, fun _ => 8⟩ } = .aborted ∧
      convert { e with
        replay := ⟨5, 5, fun _ => 8⟩
        live := liveEngine [{ row with body := .missing }] } = .success 9 := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end Storage.SchemaEpoch9
