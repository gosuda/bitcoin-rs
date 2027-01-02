\* RCV-09, RCV-10
----------------------------- MODULE Marker -----------------------------
EXTENDS Naturals

\* Reserve 0..10 for numeric schema versions, including retired epochs 2..8,
\* previous version 9, current version 1, and future version 10.
Absent == 11
Malformed == 12
Noncanonical1 == 13
Noncanonical9 == 14
Markers == (0..10) \cup {Absent, Malformed, Noncanonical1, Noncanonical9}
NodeRoots == {"fresh", "used"}
ConverterRoots == {"disjoint", "occupied", "same", "underSource", "underTarget"}
HeadFaults == {"headDecode", "headTail", "headImage"}
Faults == HeadFaults \cup {"none", "count", "digest", "route", "scratch",
                            "files", "temp", "rename", "directory", "report"}
Requests == [marker : Markers, roots : NodeRoots \cup ConverterRoots, fault : Faults]
Terminal == {"refused", "opened", "aborted", "uncertain", "reportFailed", "success"}
Phases == Terminal \cup {"start", "compactHead", "copy", "verified", "ready", "temp", "visible", "synced"}

\* Before file sync, the converter can hold the head-compaction and copy receipts.
\* Only a fresh node can sync the marker without a file receipt.
ReceiptSets ==
    {{}, {"head"}, {"verified"}, {"head", "verified"}} \cup
    {base \cup markerSync :
        base \in {{}, {"verified", "files"}, {"head", "verified", "files"}},
        markerSync \in {{}, {"temp"}, {"temp", "directory"}}}

VARIABLES request, phase, receipts, published
vars == <<request, phase, receipts, published>>

Node == request.roots \in NodeRoots
Existing == Node /\ request.marker = 1
Fresh == request.roots = "fresh" /\ request.marker = Absent
Schema == CASE request.marker = Noncanonical1 -> 1
            [] request.marker = Noncanonical9 -> 9
            [] OTHER -> request.marker

Route == CASE Schema = 9 -> [target |-> 1, compactHead |-> TRUE]
           [] Schema = 1 -> [target |-> 1, compactHead |-> FALSE]
           [] OTHER -> [target |-> 0, compactHead |-> FALSE]

Init == /\ request \in Requests
        /\ phase = "start"
        /\ receipts = {}
        /\ published = 0

Admit ==
    /\ phase = "start"
    /\ phase' = CASE Existing -> "opened"
                  [] Fresh -> "ready"
                  [] request.roots = "disjoint" /\ Route.target = 1 ->
                     IF Route.compactHead THEN "compactHead" ELSE "copy"
                  [] OTHER -> "refused"
    /\ UNCHANGED <<request, receipts, published>>

\* Verify the zeroed 243-byte reserved tail of DurableHead v4 before writing v5
\* across the live store and every checkpoint image.
CompactHead ==
    /\ phase = "compactHead"
    /\ \/ /\ request.fault \notin HeadFaults
          /\ phase' = "copy"
          /\ receipts' = receipts \cup {"head"}
       \/ /\ request.fault \in HeadFaults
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
          /\ published' = 1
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

Next == Admit \/ CompactHead \/ CheckCopy \/ Prepare \/ SyncTemp \/ Rename
        \/ SyncDirectory \/ Report
        \/ (phase \in Terminal /\ UNCHANGED vars)

TypeOK == /\ request \in Requests
          /\ phase \in Phases
          /\ receipts \in ReceiptSets
          /\ published \in {0, 1}

CanConvert == request.roots = "disjoint" /\ Schema \in {1, 9}
RouteSound ==
    /\ Route.target = 1
    /\ Route.compactHead = (Schema = 9)

Admission ==
    /\ phase # "start" =>
        /\ (phase = "opened") <=> Existing
        /\ (phase = "refused") <=> ~(Existing \/ Fresh \/ CanConvert)
    /\ phase \in {"start", "refused", "opened"} => receipts = {}
    /\ phase \in {"copy", "verified", "synced", "reportFailed"} => CanConvert
    /\ request.marker \in ((2..8) \cup {0, 10}) => phase \in {"start", "refused"}
    /\ (Node /\ request.marker \in {9, Noncanonical1, Noncanonical9}) => phase \in {"start", "refused"}
    /\ phase = "compactHead" => (CanConvert /\ Schema = 9)
    /\ (phase = "copy" /\ Schema = 9) => "head" \in receipts
    /\ CanConvert => RouteSound

Publication ==
    /\ (published # 0) <=> (phase \in {"visible", "uncertain", "synced", "reportFailed", "success"})
    /\ "head" \in receipts =>
        /\ CanConvert /\ Schema = 9
        /\ request.fault \notin HeadFaults
    /\ "verified" \in receipts =>
        /\ CanConvert /\ request.fault \notin {"count", "digest", "route"}
        /\ ("head" \in receipts) <=> (Schema = 9)
    /\ "files" \in receipts => ("verified" \in receipts /\ request.fault \notin {"scratch", "files"})
    /\ "temp" \in receipts => (request.fault # "temp" /\ (Fresh \/ "files" \in receipts))
    /\ published # 0 =>
        /\ "temp" \in receipts
        /\ request.fault # "rename"
        /\ published = 1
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
            \/ (CanConvert /\
                (request.fault = "none" \/
                 (Schema = 1 /\ request.fault \in HeadFaults))))
           => <>(phase = "success")
=============================================================================
