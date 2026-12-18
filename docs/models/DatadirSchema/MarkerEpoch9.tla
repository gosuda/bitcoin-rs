\* RCV-09, RCV-10
----------------------------- MODULE MarkerEpoch9 -----------------------------
EXTENDS Naturals

\* Reserve 0..10 for numeric epochs, including the first future epoch.
Absent == 11
Malformed == 12
Noncanonical8 == 13
Noncanonical9 == 14
Markers == (0..10) \cup {Absent, Malformed, Noncanonical8, Noncanonical9}
NodeRoots == {"fresh", "used"}
ConverterRoots == {"disjoint", "occupied", "same", "underSource", "underTarget"}
CoinFaults == {"coinKey", "coinValue", "coinImage"}
Faults == CoinFaults \cup {"none", "checkpoint", "count", "digest", "route", "scratch",
                            "files", "temp", "rename", "directory", "report"}
Requests == [marker : Markers, roots : NodeRoots \cup ConverterRoots, fault : Faults]
Terminal == {"refused", "opened", "aborted", "uncertain", "reportFailed", "success"}
Phases == Terminal \cup {"start", "recode", "copy", "verified", "ready", "temp", "visible", "synced"}

\* Before file sync, the converter can hold the coin and copy receipts.
\* Only a fresh node can sync the marker without a file receipt.
ReceiptSets ==
    {{}, {"coins"}, {"verified"}, {"coins", "verified"}} \cup
    {base \cup markerSync :
        base \in {{}, {"verified", "files"}, {"coins", "verified", "files"}},
        markerSync \in {{}, {"temp"}, {"temp", "directory"}}}

VARIABLES request, phase, receipts, published
vars == <<request, phase, receipts, published>>

Node == request.roots \in NodeRoots
Existing == Node /\ request.marker = 9
Fresh == request.roots = "fresh" /\ request.marker = Absent
Epoch == CASE request.marker = Noncanonical8 -> 8
           [] request.marker = Noncanonical9 -> 9
           [] OTHER -> request.marker
MissingCheckpoint == request.roots = "disjoint" /\ Epoch = 3 /\ request.fault = "checkpoint"

Plan(target, blocks, undo, coins, images) ==
    [target |-> target, rewriteBlocks |-> blocks, recodeFrom |-> undo,
     recodeCoins |-> coins, images |-> images]
\* Epoch 3 rebuilds coins by replay. Only epochs 4..8 have legacy engine coin rows.
Route == CASE Epoch = 2 -> Plan(3, FALSE, 0, FALSE, "copy")
           [] Epoch = 3 -> Plan(9, TRUE, 1, FALSE, "replay")
           [] Epoch \in {4, 5} -> Plan(9, TRUE, 1, TRUE, "convert")
           [] Epoch = 6 -> Plan(9, TRUE, 2, TRUE, "convert")
           [] Epoch = 7 -> Plan(9, FALSE, 2, TRUE, "convert")
           [] Epoch = 8 -> Plan(9, FALSE, 0, TRUE, "convert")
           [] Epoch = 9 -> Plan(9, FALSE, 0, FALSE, "convert")
           [] OTHER -> Plan(0, FALSE, 0, FALSE, "none")

Init == /\ request \in Requests
        /\ phase = "start"
        /\ receipts = {}
        /\ published = 0

Admit ==
    /\ phase = "start"
    /\ phase' = CASE Existing -> "opened"
                  [] Fresh -> "ready"
                  [] MissingCheckpoint -> "aborted"
                  [] request.roots = "disjoint" /\ Route.target # 0 /\ ~MissingCheckpoint ->
                     IF Route.recodeCoins THEN "recode" ELSE "copy"
                  [] OTHER -> "refused"
    /\ UNCHANGED <<request, receipts, published>>

\* Check the legacy txid against the key before dropping it. The receipt
\* covers the projected values in the live store and all checkpoint images.
RecodeCoins ==
    /\ phase = "recode"
    /\ \/ /\ request.fault \notin CoinFaults
          /\ phase' = "copy"
          /\ receipts' = receipts \cup {"coins"}
       \/ /\ request.fault \in CoinFaults
          /\ phase' = "aborted"
          /\ UNCHANGED receipts
    /\ UNCHANGED <<request, published>>

CheckCopy ==
    /\ phase = "copy"
    /\ \/ /\ request.fault \notin {"count", "digest", "route"}
          /\ phase' = "verified"
          /\ receipts' = receipts \cup {"verified"}
       \/ /\ request.fault \in {"count", "digest", "route"}
          /\ phase' = "aborted"
          /\ UNCHANGED receipts
    /\ UNCHANGED <<request, published>>

Prepare ==
    /\ phase = "verified"
    /\ \/ /\ request.fault \notin {"scratch", "files"}
          /\ phase' = "ready"
          /\ receipts' = receipts \cup {"files"}
       \/ /\ request.fault \in {"scratch", "files"}
          /\ phase' = "aborted"
          /\ UNCHANGED receipts
    /\ UNCHANGED <<request, published>>

SyncTemp ==
    /\ phase = "ready"
    /\ \/ /\ request.fault # "temp"
          /\ phase' = "temp"
          /\ receipts' = receipts \cup {"temp"}
       \/ /\ request.fault = "temp"
          /\ phase' = "aborted"
          /\ UNCHANGED receipts
    /\ UNCHANGED <<request, published>>

Rename ==
    /\ phase = "temp"
    /\ \/ /\ request.fault # "rename"
          /\ phase' = "visible"
          /\ published' = IF Node THEN 9 ELSE Route.target
       \/ /\ request.fault = "rename"
          /\ phase' = "aborted"
          /\ UNCHANGED published
    /\ UNCHANGED <<request, receipts>>

SyncDirectory ==
    /\ phase = "visible"
    /\ \/ /\ request.fault # "directory"
          /\ phase' = IF Node THEN "success" ELSE "synced"
          /\ receipts' = receipts \cup {"directory"}
       \/ /\ request.fault = "directory"
          /\ phase' = "uncertain"
          /\ UNCHANGED receipts
    /\ UNCHANGED <<request, published>>

Report ==
    /\ phase = "synced"
    /\ phase' = IF request.fault = "report" THEN "reportFailed" ELSE "success"
    /\ UNCHANGED <<request, receipts, published>>

Next == Admit \/ RecodeCoins \/ CheckCopy \/ Prepare \/ SyncTemp \/ Rename
        \/ SyncDirectory \/ Report
        \/ (phase \in Terminal /\ UNCHANGED vars)

TypeOK == /\ request \in Requests
          /\ phase \in Phases
          /\ receipts \in ReceiptSets
          /\ published \in {0, 3, 9}

CanConvert == request.roots = "disjoint" /\ Epoch \in 2..9
RouteSound ==
    /\ Route.target = (IF Epoch = 2 THEN 3 ELSE 9)
    /\ Route.rewriteBlocks = (Epoch \in 3..6)
    /\ Route.recodeFrom = (IF Epoch \in 3..5 THEN 1 ELSE IF Epoch \in 6..7 THEN 2 ELSE 0)
    /\ Route.recodeCoins = (Epoch \in 4..8)
    /\ Route.images = (IF Epoch = 2 THEN "copy" ELSE IF Epoch = 3 THEN "replay" ELSE "convert")

Admission ==
    /\ phase # "start" =>
        /\ (phase = "opened") <=> Existing
        /\ (phase = "refused") <=> ~(Existing \/ Fresh \/ CanConvert)
    /\ phase \in {"start", "refused", "opened"} => receipts = {}
    /\ phase \in {"copy", "verified", "synced", "reportFailed"} => CanConvert
    /\ request.marker = 10 => phase \in {"start", "refused"}
    /\ phase = "recode" => (CanConvert /\ Epoch \in 4..8)
    /\ phase = "copy" /\ Epoch \in 4..8 => "coins" \in receipts
    /\ MissingCheckpoint => phase \in {"start", "aborted"}
    /\ CanConvert => RouteSound

Publication ==
    /\ (published # 0) <=> (phase \in {"visible", "uncertain", "synced", "reportFailed", "success"})
    /\ "coins" \in receipts =>
        /\ CanConvert /\ Epoch \in 4..8
        /\ request.fault \notin CoinFaults
    /\ "verified" \in receipts =>
        /\ CanConvert /\ request.fault \notin {"count", "digest", "route"}
        /\ ("coins" \in receipts) <=> (Epoch \in 4..8)
    /\ "files" \in receipts => ("verified" \in receipts /\ request.fault \notin {"scratch", "files"})
    /\ "temp" \in receipts => (request.fault # "temp" /\ (Fresh \/ "files" \in receipts))
    /\ published # 0 =>
        /\ "temp" \in receipts
        /\ request.fault # "rename"
        /\ published = (IF CanConvert /\ Epoch = 2 THEN 3 ELSE 9)
    /\ ("directory" \in receipts) <=> (phase \in {"synced", "reportFailed", "success"})
    /\ phase = "uncertain" => request.fault = "directory"
    /\ "directory" \in receipts => request.fault # "directory"
    /\ phase = "reportFailed" => request.fault = "report"
    /\ phase = "success" /\ ~Node => request.fault # "report"

Safety == Admission /\ Publication

ConditionalProgress ==
    /\ [][UNCHANGED request]_vars
    /\ WF_vars(Next) =>
        /\ <>(phase \in Terminal)
        /\ ((Fresh /\ request.fault \notin {"temp", "rename", "directory"})
            \/ (CanConvert /\ ~MissingCheckpoint /\
                (request.fault \in {"none", "checkpoint"} \/
                 (Epoch \notin 4..8 /\ request.fault \in CoinFaults))))
           => <>(phase = "success")
=============================================================================
