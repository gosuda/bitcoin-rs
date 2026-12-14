\* RCV-09, RCV-10
----------------------------- MODULE MarkerEpoch8 -----------------------------
EXTENDS Naturals

Absent == 10
Malformed == 11
Noncanonical8 == 12
NodeRoots == {"fresh", "used"}
ConverterRoots == {"disjoint", "occupied", "same", "underSource", "underTarget"}
Faults == {"none", "checkpoint", "count", "digest", "route", "scratch", "files", "temp",
           "rename", "directory", "report"}
Requests == [marker : 0..12, roots : NodeRoots \cup ConverterRoots, fault : Faults]
Terminal == {"refused", "opened", "aborted", "uncertain", "reportFailed", "success"}
Phases == Terminal \cup {"start", "copy", "verified", "ready", "temp", "visible", "synced"}

VARIABLES request, phase, receipts, published
vars == <<request, phase, receipts, published>>

Node == request.roots \in NodeRoots
Existing == Node /\ request.marker = 8
Fresh == request.roots = "fresh" /\ request.marker = Absent
Epoch == IF request.marker = Noncanonical8 THEN 8 ELSE request.marker
MissingCheckpoint == request.roots = "disjoint" /\ Epoch = 3 /\ request.fault = "checkpoint"

Plan(target, blocks, undo, images) ==
    [target |-> target, rewriteBlocks |-> blocks, recodeFrom |-> undo, images |-> images]
Route == CASE Epoch = 2 -> Plan(3, FALSE, 0, "copy")
           [] Epoch = 3 -> Plan(8, TRUE, 1, "replay")
           [] Epoch \in {4, 5} -> Plan(8, TRUE, 1, "convert")
           [] Epoch = 6 -> Plan(8, TRUE, 2, "convert")
           [] Epoch = 7 -> Plan(8, FALSE, 2, "convert")
           [] Epoch = 8 -> Plan(8, FALSE, 0, "convert")
           [] OTHER -> Plan(0, FALSE, 0, "none")

Init == /\ request \in Requests
        /\ phase = "start"
        /\ receipts = {}
        /\ published = 0

Admit ==
    /\ phase = "start"
    /\ phase' = CASE Existing -> "opened"
                  [] Fresh -> "ready"
                  [] MissingCheckpoint -> "aborted"
                  [] request.roots = "disjoint" /\ Route.target # 0 /\ ~MissingCheckpoint -> "copy"
                  [] OTHER -> "refused"
    /\ UNCHANGED <<request, receipts, published>>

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
          /\ published' = IF Node THEN 8 ELSE Route.target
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

Next == Admit \/ CheckCopy \/ Prepare \/ SyncTemp \/ Rename \/ SyncDirectory \/ Report
        \/ (phase \in Terminal /\ UNCHANGED vars)

TypeOK == /\ request \in Requests
          /\ phase \in Phases
          /\ receipts \in SUBSET {"verified", "files", "temp", "directory"}
          /\ published \in {0, 3, 8}

CanConvert == request.roots = "disjoint" /\ Epoch \in 2..8
RouteSound ==
    /\ Route.target = (IF Epoch = 2 THEN 3 ELSE 8)
    /\ Route.rewriteBlocks = (Epoch \in 3..6)
    /\ Route.recodeFrom = (IF Epoch \in 3..5 THEN 1 ELSE IF Epoch \in 6..7 THEN 2 ELSE 0)
    /\ Route.images = (IF Epoch = 2 THEN "copy" ELSE IF Epoch = 3 THEN "replay" ELSE "convert")

Admission ==
    /\ phase # "start" =>
        /\ (phase = "opened") <=> Existing
        /\ (phase = "refused") <=> ~(Existing \/ Fresh \/ CanConvert)
    /\ phase \in {"start", "refused", "opened"} => receipts = {}
    /\ phase \in {"copy", "verified", "synced", "reportFailed"} => CanConvert
    /\ MissingCheckpoint => phase \in {"start", "aborted"}
    /\ CanConvert => RouteSound

Publication ==
    /\ (published # 0) <=> (phase \in {"visible", "uncertain", "synced", "reportFailed", "success"})
    /\ "verified" \in receipts => (CanConvert /\ request.fault \notin {"count", "digest", "route"})
    /\ "files" \in receipts => ("verified" \in receipts /\ request.fault \notin {"scratch", "files"})
    /\ "temp" \in receipts => (request.fault # "temp" /\ (Fresh \/ "files" \in receipts))
    /\ published # 0 =>
        /\ "temp" \in receipts
        /\ request.fault # "rename"
        /\ published = (IF CanConvert /\ Epoch = 2 THEN 3 ELSE 8)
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
            \/ (CanConvert /\ ~MissingCheckpoint /\ request.fault \in {"none", "checkpoint"}))
           => <>(phase = "success")
=============================================================================
