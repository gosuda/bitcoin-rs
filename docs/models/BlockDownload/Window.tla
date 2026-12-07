------------------------------ MODULE Window ------------------------------
(***************************************************************************)
(* Target design of the IBD block download window: a reserved head pool,   *)
(* release only on proof, a bounded head rescue (hedge, conviction, idle   *)
(* release, backstop) and a bound on a received head that apply never     *)
(* takes. Design model only: the shipped scheduler does not implement it. *)
(*                                                                         *)
(* Heights 1..N have the states W (wanted), F (in flight), R (received)    *)
(* and T (taken by apply). The head is the lowest height not taken.        *)
(* Peers: Good serves its oldest request within GoodLat ticks; Dead        *)
(* accepts requests and never answers; Trickle sends bytes and never       *)
(* completes a body; Liar answers each request with notfound or a mutated  *)
(* body. Apply may wedge the received head at most MaxWedges times. Time   *)
(* advances only by Tick, and Tick waits while any timer of this node is  *)
(* due, so each rescue fires at its deadline.                              *)
(*                                                                         *)
(* HeadProgress assumes weak fairness of Tick, Plan, Deliver, Answer,      *)
(* Hedge, ApplyBound, Take, IdleRelease, Convict and BackstopRelease. It   *)
(* is carried by the timed backstop: it still holds with hedge,           *)
(* conviction and idle release removed, so it shows that the window never *)
(* livelocks, not how fast the rescue rules act. OnTime restates the      *)
(* guards of Plan, Convict and ApplyBound as deadlines; it catches a rule *)
(* whose guard drifts from its deadline, not a slow rule.                  *)
(*                                                                         *)
(* Abstractions against the Rust reference model: conviction applies to   *)
(* every holder of the head, not only the oldest; the stall timeout does  *)
(* not double or decay; there are no strikes, rate ranking, compact       *)
(* requests or receive lane.                                               *)
(***************************************************************************)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS N, Big, C, MaxW, Est, Depth, Horizon, GoodLat, Idle, Stall,
          TApply, Backstop, MaxWedges

H == 1..N
Size == [h \in H |-> IF h \in Big THEN MaxW ELSE Est]
P == {"Good", "Dead", "Trickle", "Liar"}

ASSUME /\ N \in Nat /\ N >= 1
       /\ Big \subseteq H
       /\ MaxW < C /\ Est \in 1..(C - MaxW)
       /\ Depth >= 1 /\ Horizon >= 1
       /\ GoodLat < Idle /\ GoodLat < Stall
       /\ Idle < Backstop /\ Stall < Backstop /\ TApply >= 1
       /\ MaxWedges \in Nat

VARIABLES front, st, res, q, conn, quiet, memo, memoSize, skips, handed,
          svc, hedges, aage, wedged, wedges, overdue

vars == << front, st, res, q, conn, quiet, memo, memoSize, skips, handed,
           svc, hedges, aage, wedged, wedges, overdue >>

Min(S) == CHOOSE x \in S : \A y \in S : x <= y
Cap(x, m) == IF x > m THEN m ELSE x
Rng(s) == {s[i] : i \in 1..Len(s)}
Holds(p, h) == h \in Rng(q[p])

RECURSIVE SumRes(_)
SumRes(S) == IF S = {} THEN 0
             ELSE LET h == CHOOSE x \in S : TRUE IN res[h] + SumRes(S \ {h})

HeadOpen == front <= N /\ st[front] \in {"W", "F"}
HeadInFlight == front <= N /\ st[front] = "F"
HeadReceived == front <= N /\ st[front] = "R"

PlannerUsed == SumRes({h \in H : h # front /\ st[h] \in {"F", "R"}})
PlannerFree == (C - MaxW) - PlannerUsed
Need(h) == IF memoSize[h] > 0 THEN memoSize[h] ELSE Est
Fundable(h) == h = front \/ Need(h) <= PlannerFree

AllMemoed(h) == \A p \in conn : <<p, h>> \in memo
Eligible(p, h) ==
  /\ p \in conn
  /\ Len(q[p]) < Depth
  /\ ~Holds(p, h)
  /\ (<<p, h>> \notin memo \/ AllMemoed(h))

InWindow == {h \in H : front <= h /\ h < front + Horizon}
Beyond == {h \in H : h >= front + Horizon}
Wanted == {h \in InWindow : st[h] = "W"}
PlanH == IF Wanted = {} THEN 0 ELSE Min(Wanted)

Spare == \E p \in conn : Len(q[p]) < Depth
StopCredit == PlanH # 0 /\ ~Fundable(PlanH)
StopHorizon == Wanted = {} /\ \E h \in Beyond : st[h] = "W"
Blocked == HeadOpen /\ Spare /\ (StopCredit \/ StopHorizon)
TailEnd == front <= N /\ \A h \in front..N : st[h] # "W"

Orphan(h, nq, nconn) == st[h] = "F" /\ \A p \in nconn : h \notin Rng(nq[p])
SettleSt(nq, nconn) ==
  [h \in H |-> IF Orphan(h, nq, nconn) THEN "W" ELSE st[h]]
SettleRes(nq, nconn) ==
  [h \in H |-> IF Orphan(h, nq, nconn) THEN 0 ELSE res[h]]

Drop(s, h) == SelectSeq(s, LAMBDA x : x # h)

Init ==
  /\ front = 1
  /\ st = [h \in H |-> "W"]
  /\ res = [h \in H |-> 0]
  /\ q = [p \in P |-> << >>]
  /\ conn = P
  /\ quiet = [p \in P |-> 0]
  /\ memo = {}
  /\ memoSize = [h \in H |-> 0]
  /\ skips = [h \in H |-> 0]
  /\ handed = [h \in H |-> 0]
  /\ svc = 0
  /\ hedges = 0
  /\ aage = 0
  /\ wedged = FALSE
  /\ wedges = 0
  /\ overdue = FALSE

Send(p, h) ==
  /\ q' = [q EXCEPT ![p] = Append(@, h)]
  /\ quiet' = IF q[p] = << >> THEN [quiet EXCEPT ![p] = 0] ELSE quiet

PlanDue == PlanH # 0 /\ Fundable(PlanH) /\ \E p \in P : Eligible(p, PlanH)

Plan ==
  LET h == PlanH IN
  /\ PlanDue
  /\ \E p \in P : Eligible(p, h) /\ Send(p, h)
  /\ st' = [st EXCEPT ![h] = "F"]
  /\ res' = [res EXCEPT ![h] = IF h = front THEN 0 ELSE Need(h)]
  /\ svc' = IF h = front THEN 0 ELSE svc
  /\ UNCHANGED << front, conn, memo, memoSize, skips, handed, hedges, aage,
                  wedged, wedges, overdue >>

Deliver ==
  LET p == "Good"
      h == Head(q[p])
      nq == [q EXCEPT ![p] = Tail(@)]
      live == st[h] = "F"
      admit == h = front \/ Size[h] <= res[h] + PlannerFree
  IN
  /\ q[p] # << >>
  /\ q' = nq
  /\ quiet' = [quiet EXCEPT ![p] = 0]
  /\ IF live /\ admit
       THEN /\ st' = [st EXCEPT ![h] = "R"]
            /\ res' = [res EXCEPT ![h] = IF h = front THEN 0 ELSE Size[h]]
            /\ aage' = IF h = front THEN 0 ELSE aage
            /\ UNCHANGED << memoSize, skips >>
       ELSE IF live
       THEN /\ st' = SettleSt(nq, conn)
            /\ res' = SettleRes(nq, conn)
            /\ memoSize' = [memoSize EXCEPT ![h] = Size[h]]
            /\ skips' = [skips EXCEPT ![h] = Cap(@ + 1, 2)]
            /\ UNCHANGED aage
       ELSE UNCHANGED << st, res, memoSize, skips, aage >>
  /\ UNCHANGED << front, conn, memo, handed, svc, hedges, wedged, wedges,
                  overdue >>

Answer ==
  LET p == "Liar"
      h == Head(q[p])
      nq == [q EXCEPT ![p] = Tail(@)]
  IN
  /\ p \in conn
  /\ q[p] # << >>
  /\ q' = nq
  /\ quiet' = [quiet EXCEPT ![p] = 0]
  /\ memo' = memo \cup {<<p, h>>}
  /\ st' = SettleSt(nq, conn)
  /\ res' = SettleRes(nq, conn)
  /\ UNCHANGED << front, conn, memoSize, skips, handed, svc, hedges, aage,
                  wedged, wedges, overdue >>

Disconnect(p, extra) ==
  LET nq == [q EXCEPT ![p] = << >>]
      nconn == conn \ {p}
  IN
  /\ conn' = nconn
  /\ q' = nq
  /\ memo' = memo \cup extra
  /\ st' = SettleSt(nq, nconn)
  /\ res' = SettleRes(nq, nconn)
  /\ UNCHANGED quiet

IdleDue(p) ==
  /\ p \in conn /\ p # "Trickle"
  /\ q[p] # << >>
  /\ quiet[p] >= Idle

IdleRelease(p) ==
  LET h == Head(q[p]) IN
  /\ IdleDue(p)
  /\ IF h = front /\ HeadInFlight
       THEN Disconnect(p, {<<p, h>>})
       ELSE LET nq == [q EXCEPT ![p] = Tail(@)] IN
            /\ q' = nq
            /\ quiet' = [quiet EXCEPT ![p] = 0]
            /\ memo' = memo \cup {<<p, h>>}
            /\ st' = SettleSt(nq, conn)
            /\ res' = SettleRes(nq, conn)
            /\ UNCHANGED conn
  /\ UNCHANGED << front, memoSize, skips, handed, svc, hedges, aage, wedged,
                  wedges, overdue >>

ConvictDue(p) ==
  /\ Blocked /\ HeadInFlight
  /\ p \in conn /\ Holds(p, front)
  /\ quiet[p] >= Stall

Convict(p) ==
  /\ ConvictDue(p)
  /\ Disconnect(p, {})
  /\ UNCHANGED << front, memoSize, skips, handed, svc, hedges, aage, wedged,
                  wedges, overdue >>

Alternates == {p \in P : Eligible(p, front)}

HedgeDue ==
  /\ HeadInFlight
  /\ svc >= Stall
  /\ hedges < 2
  /\ Blocked \/ TailEnd
  /\ Alternates # {}

Hedge ==
  /\ HedgeDue
  /\ \E p \in Alternates :
       /\ \A o \in Alternates : Len(q[p]) <= Len(q[o])
       /\ Send(p, front)
  /\ hedges' = hedges + 1
  /\ svc' = 0
  /\ UNCHANGED << front, st, res, conn, memo, memoSize, skips, handed, aage,
                  wedged, wedges, overdue >>

BackstopDue(p) == p \in conn /\ q[p] # << >> /\ quiet[p] >= Backstop

BackstopRelease(p) ==
  /\ BackstopDue(p)
  /\ Disconnect(p, {})
  /\ UNCHANGED << front, memoSize, skips, handed, svc, hedges, aage, wedged,
                  wedges, overdue >>

ApplyDue == HeadReceived /\ aage >= TApply

ApplyBound ==
  /\ ApplyDue
  /\ st' = [st EXCEPT ![front] = "W"]
  /\ wedged' = FALSE
  /\ aage' = 0
  /\ UNCHANGED << front, res, q, conn, quiet, memo, memoSize, skips, handed,
                  svc, hedges, wedges, overdue >>

Take ==
  /\ HeadReceived /\ ~wedged
  /\ st' = [st EXCEPT ![front] = "T"]
  /\ handed' = [handed EXCEPT ![front] = Cap(@ + 1, 2)]
  /\ front' = front + 1
  /\ svc' = 0
  /\ hedges' = 0
  /\ aage' = 0
  /\ UNCHANGED << res, q, conn, quiet, memo, memoSize, skips, wedged, wedges,
                  overdue >>

Wedge ==
  /\ HeadReceived /\ ~wedged /\ wedges < MaxWedges
  /\ wedged' = TRUE
  /\ wedges' = wedges + 1
  /\ UNCHANGED << front, st, res, q, conn, quiet, memo, memoSize, skips,
                  handed, svc, hedges, aage, overdue >>

GoodDue == q["Good"] # << >> /\ quiet["Good"] >= GoodLat
LiarDue == "Liar" \in conn /\ q["Liar"] # << >> /\ quiet["Liar"] >= GoodLat

Urgent ==
  \/ PlanDue \/ GoodDue \/ LiarDue \/ HedgeDue \/ ApplyDue
  \/ (HeadReceived /\ ~wedged)
  \/ \E p \in P : IdleDue(p) \/ ConvictDue(p) \/ BackstopDue(p)

HeadUnrequested == front <= N /\ st[front] = "W" /\ \E p \in P : Eligible(p, front)
StallerOverdue ==
  /\ Blocked /\ HeadInFlight
  /\ \E p \in conn : Holds(p, front) /\ quiet[p] >= Stall
Deadline == HeadUnrequested \/ StallerOverdue \/ ApplyDue

Tick ==
  /\ front <= N
  /\ ~Urgent
  /\ quiet' = [p \in P |-> IF p \in conn /\ q[p] # << >>
                             THEN Cap(quiet[p] + 1, Backstop) ELSE quiet[p]]
  /\ svc' = IF HeadInFlight THEN Cap(svc + 1, Stall) ELSE svc
  /\ aage' = IF HeadReceived THEN Cap(aage + 1, TApply) ELSE aage
  /\ overdue' = (overdue \/ Deadline)
  /\ UNCHANGED << front, st, res, q, conn, memo, memoSize, skips, handed,
                  hedges, wedged, wedges >>

Done == front > N /\ UNCHANGED vars

Next ==
  \/ Plan \/ Deliver \/ Answer \/ Hedge \/ ApplyBound \/ Take \/ Wedge \/ Tick
  \/ \E p \in P : IdleRelease(p) \/ Convict(p) \/ BackstopRelease(p)
  \/ Done

TypeOK ==
  /\ front \in 1..(N + 1)
  /\ st \in [H -> {"W", "F", "R", "T"}]
  /\ res \in [H -> 0..C]
  /\ q \in [P -> Seq(H)]
  /\ \A p \in P : Len(q[p]) <= Depth
  /\ conn \subseteq P
  /\ quiet \in [P -> 0..Backstop]
  /\ memo \subseteq (P \X H)
  /\ memoSize \in [H -> 0..MaxW]
  /\ skips \in [H -> 0..2]
  /\ handed \in [H -> 0..2]
  /\ svc \in 0..Stall
  /\ hedges \in 0..2
  /\ aage \in 0..TApply
  /\ wedged \in BOOLEAN
  /\ wedges \in 0..MaxWedges
  /\ overdue \in BOOLEAN

HandedOnce ==
  \A h \in H : /\ handed[h] <= 1
               /\ (handed[h] = 1) = (h < front)
               /\ (st[h] = "T") = (h < front)

HeadPoolReserved == PlannerUsed <= C - MaxW
ExactCharge == \A h \in H : (h # front /\ st[h] = "R") => res[h] = Size[h]
NoRepeatSkip == \A h \in H : skips[h] <= 1
GoodKept == "Good" \in conn
OnTime == ~overdue

Safety ==
  /\ HandedOnce /\ HeadPoolReserved /\ ExactCharge
  /\ NoRepeatSkip /\ GoodKept /\ OnTime

Fairness ==
  /\ WF_vars(Tick) /\ WF_vars(Plan) /\ WF_vars(Deliver) /\ WF_vars(Answer)
  /\ WF_vars(Hedge) /\ WF_vars(ApplyBound) /\ WF_vars(Take)
  /\ WF_vars(\E p \in P : IdleRelease(p))
  /\ WF_vars(\E p \in P : Convict(p))
  /\ WF_vars(\E p \in P : BackstopRelease(p))

HeadProgress == \A h \in H : [](front = h => <>(front > h))

ConditionalProgress == Fairness => HeadProgress

=============================================================================
