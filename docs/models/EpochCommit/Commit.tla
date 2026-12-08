\* RCV-03, CMT-03, SYNC-05
---------------------------- MODULE Commit ----------------------------
(***************************************************************************)
(* Epoch commit over a write-back coin view.                               *)
(*                                                                         *)
(* The apply owner connects blocks into the coin view as dirty records,    *)
(* then closes the epoch: sync the block files, write one atomic batch     *)
(* that holds the dirty records and the head, mark the records clean, and  *)
(* publish. hist[h] is the coin state after block h under write-through,   *)
(* the oracle. A crash drops every non-durable variable and forgets the    *)
(* synced block-file height above the head. Disconnect needs a closed      *)
(* epoch, restores the coin state of the parent, and lowers the synced     *)
(* height with the head. Each key holds one output; the Rust model         *)
(* coins_model.rs covers partial spends. Design model only.                *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
  \* @type: Int;
  MaxHeight

Keys == {"k1", "k2"}
Vals == {"a", "b"}
None == "none"
Recs == Vals \cup {None}
Heights == 0..MaxHeight
Phases == {"open", "synced", "written", "flipped"}
Ops == {"keep", "create", "spend", "overwrite"}

Empty == [k \in Keys |-> None]
Absent == [st |-> "absent", rec |-> None, fresh |-> FALSE]
Entries == [st: {"absent", "clean", "dirty"}, rec: Recs, fresh: BOOLEAN]
Idle == [key |-> "idle", rec |-> None, stale |-> FALSE]
Fills == [key: Keys \cup {"idle"}, rec: Recs, stale: BOOLEAN]

VARIABLES
  \* @type: Int -> (Str -> Str);
  hist,
  \* @type: Int;
  tip,
  \* @type: Int;
  head,
  \* @type: Int;
  pub,
  \* @type: Int;
  bodySynced,
  \* @type: Str;
  pc,
  \* @type: Str -> Str;
  engine,
  \* @type: Str -> {st: Str, rec: Str, fresh: Bool};
  view,
  \* @type: {key: Str, rec: Str, stale: Bool};
  fill

vars == << hist, tip, head, pub, bodySynced, pc, engine, view, fill >>

Read(k) == IF view[k].st = "absent" THEN engine[k] ELSE view[k].rec

PublicRead(k) == IF view[k].st = "clean" THEN view[k].rec ELSE engine[k]

Valid(op, k) ==
  \/ op[k] \in {"keep", "overwrite"}
  \/ op[k] = "create" /\ Read(k) = None
  \/ op[k] = "spend" /\ Read(k) # None

After(op, val, k) ==
  CASE op[k] = "keep" -> Read(k)
    [] op[k] = "spend" -> None
    [] OTHER -> val[k]

(* The entry written for one key. A creation is fresh only when the key
   has no view entry and no engine row. A BIP30 overwrite is never fresh.
   Spending a fresh entry removes it and leaves no row. Spending any other
   entry leaves a dirty tombstone that the batch deletes. *)
Written(op, val, k) ==
  CASE op[k] = "keep" -> view[k]
    [] op[k] = "spend" /\ view[k].st = "dirty" /\ view[k].fresh -> Absent
    [] op[k] = "spend" -> [st |-> "dirty", rec |-> None, fresh |-> FALSE]
    [] op[k] = "overwrite" -> [st |-> "dirty", rec |-> val[k], fresh |-> FALSE]
    [] OTHER ->
         [st |-> "dirty", rec |-> val[k],
          fresh |-> view[k].st = "absent" /\ engine[k] = None]

Init ==
  /\ hist = [h \in Heights |-> Empty]
  /\ tip = 0
  /\ head = 0
  /\ pub = 0
  /\ bodySynced = 0
  /\ pc = "open"
  /\ engine = Empty
  /\ view = [k \in Keys |-> Absent]
  /\ fill = Idle

Connect ==
  /\ pc = "open"
  /\ tip < MaxHeight
  /\ \E op \in [Keys -> Ops], val \in [Keys -> Vals]:
       /\ \A k \in Keys: Valid(op, k)
       /\ hist' = [hist EXCEPT ![tip + 1] = [k \in Keys |-> After(op, val, k)]]
       /\ view' = [k \in Keys |-> Written(op, val, k)]
  /\ tip' = tip + 1
  /\ UNCHANGED << head, pub, bodySynced, pc, engine, fill >>

SyncBlockFiles ==
  /\ pc = "open"
  /\ tip > head
  /\ pc' = "synced"
  /\ bodySynced' = IF bodySynced < tip THEN tip ELSE bodySynced
  /\ UNCHANGED << hist, tip, head, pub, engine, view, fill >>

WriteBatch ==
  /\ pc = "synced"
  /\ engine' = [k \in Keys |-> IF view[k].st = "dirty" THEN view[k].rec ELSE engine[k]]
  /\ head' = tip
  /\ pc' = "written"
  /\ fill' = IF fill.key = "idle" THEN fill ELSE [fill EXCEPT !.stale = TRUE]
  /\ UNCHANGED << hist, tip, pub, bodySynced, view >>

(* The flip to clean clears every fresh flag and drops every tombstone. *)
FlipClean ==
  /\ pc = "written"
  /\ view' = [k \in Keys |->
                IF view[k].st # "dirty" THEN view[k]
                ELSE IF view[k].rec = None THEN Absent
                ELSE [st |-> "clean", rec |-> view[k].rec, fresh |-> FALSE]]
  /\ pc' = "flipped"
  /\ UNCHANGED << hist, tip, head, pub, bodySynced, engine, fill >>

Publish ==
  /\ pc = "flipped"
  /\ pub' = head
  /\ pc' = "open"
  /\ UNCHANGED << hist, tip, head, bodySynced, engine, view, fill >>

Crash ==
  /\ hist' = [h \in Heights |-> IF h <= head THEN hist[h] ELSE Empty]
  /\ tip' = head
  /\ pub' = head
  /\ bodySynced' = head
  /\ pc' = "open"
  /\ view' = [k \in Keys |-> Absent]
  /\ fill' = Idle
  /\ UNCHANGED << head, engine >>

(* Disconnect runs only from a closed epoch and commits one durable batch
   before publication. The action abstracts that batch atomically. Crash
   points inside the batch belong to Crash plus recovery, not to the phase
   order. This action is outside the CMT-03 and RCV-03 phase claims. *)
Disconnect ==
  /\ pc = "open"
  /\ tip = head
  /\ head > 0
  /\ engine' = hist[head - 1]
  /\ view' = [k \in Keys |-> IF hist[head - 1][k] = engine[k] THEN view[k] ELSE Absent]
  /\ hist' = [hist EXCEPT ![head] = Empty]
  /\ head' = head - 1
  /\ tip' = head - 1
  /\ pub' = head - 1
  /\ bodySynced' = head - 1
  /\ fill' = IF fill.key = "idle" THEN fill ELSE [fill EXCEPT !.stale = TRUE]
  /\ UNCHANGED << pc >>

Evict ==
  /\ \E k \in Keys:
       /\ view[k].st = "clean"
       /\ view' = [view EXCEPT ![k] = Absent]
  /\ UNCHANGED << hist, tip, head, pub, bodySynced, pc, engine, fill >>

FillRead ==
  /\ fill.key = "idle"
  /\ \E k \in Keys:
       /\ view[k].st = "absent"
       /\ engine[k] # None
       /\ fill' = [key |-> k, rec |-> engine[k], stale |-> FALSE]
  /\ UNCHANGED << hist, tip, head, pub, bodySynced, pc, engine, view >>

FillInstall ==
  /\ fill.key # "idle"
  /\ view' = IF view[fill.key].st = "absent" /\ ~fill.stale
              THEN [view EXCEPT ![fill.key] = [st |-> "clean", rec |-> fill.rec, fresh |-> FALSE]]
              ELSE view
  /\ fill' = Idle
  /\ UNCHANGED << hist, tip, head, pub, bodySynced, pc, engine >>

Next ==
  \/ Connect
  \/ SyncBlockFiles
  \/ WriteBatch
  \/ FlipClean
  \/ Publish
  \/ Crash
  \/ Disconnect
  \/ Evict
  \/ FillRead
  \/ FillInstall

TypeOK ==
  /\ hist \in [Heights -> [Keys -> Recs]]
  /\ tip \in Heights
  /\ head \in Heights
  /\ pub \in Heights
  /\ bodySynced \in Heights
  /\ pc \in Phases
  /\ engine \in [Keys -> Recs]
  /\ view \in [Keys -> Entries]
  /\ fill \in Fills

Safety ==
  /\ pub <= head
  /\ head <= tip
  /\ engine = hist[head]
  /\ head <= bodySynced
  /\ \A k \in Keys: Read(k) = hist[tip][k]
  /\ \A k \in Keys: PublicRead(k) = hist[head][k]
  /\ \A k \in Keys: view[k].st = "clean" => view[k].rec # None /\ view[k].rec = engine[k]
  /\ \A k \in Keys: view[k].st = "dirty" /\ view[k].fresh => view[k].rec # None
  /\ \A k \in Keys: view[k].st # "dirty" => ~view[k].fresh
  /\ pc \in {"open", "synced"} =>
       \A k \in Keys: view[k].st = "dirty" /\ view[k].fresh => engine[k] = None
  /\ pc \in {"open", "synced"} => head = pub
  /\ pc \in {"written", "flipped"} => head = tip
  /\ tip = head /\ pc = "open" => \A k \in Keys: view[k].st # "dirty"
  /\ \A h \in Heights: h > tip => hist[h] = Empty

EnWrite == pc = "synced"
EnFlip == pc = "written"
EnPublish == pc = "flipped"

FairWrite == ((<>[] EnWrite) => ([]<> <<WriteBatch>>_vars))
FairFlip == ((<>[] EnFlip) => ([]<> <<FlipClean>>_vars))
FairPublish == ((<>[] EnPublish) => ([]<> <<Publish>>_vars))

ConditionalProgress ==
  (FairWrite /\ FairFlip /\ FairPublish)
  =>
  ([] ((pc = "synced") => <> (pc = "open" /\ pub = head)))

=============================================================================
