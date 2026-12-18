# Block download window model

## Purpose

This directory holds the target design model of the IBD block download
scheduler. It is a design model only. The shipped scheduler does not
implement it.

The model has two parts:

- The Rust reference model in `crates/node/src/p2p/download_model.rs`.
- The TLA+ window model in `Window.tla` with constants in `Window.cfg`.

## Rust reference model

The Rust model is sans-IO. Callers feed peer frames, peer answers, apply
outcomes and time. Callers read back the requests and disconnects it
decides.

Kani harnesses for the admission rule and the handoff step live in
`crates/node/src/p2p/download_model/proofs.rs`. Each property has one
positive harness and one `should_panic` negative control.

## TLA+ window model

Planner reservations and admissions use at most C - MaxW credit. The
remaining MaxW stays reserved for the head, which does not draw on
planner credit. A bounded head rescue (hedge, conviction, idle release,
backstop) moves a stuck head. A bound limits a received head that apply
never takes.

Heights 1..N have four states:

- W: wanted.
- F: in flight.
- R: received.
- T: taken by apply.

The head is the lowest height not taken.

Four peer types drive the model:

- Good serves its oldest request within GoodLat ticks.
- Dead accepts requests and never answers.
- Trickle is exempt from idle release and never completes a body.
- Liar answers each request with notfound or a mutated body.

Apply can wedge the received head at most MaxWedges times. Time advances
only by Tick. Tick waits while any timer of this node is due, so each
rescue fires at its deadline.

HeadProgress assumes weak fairness of Tick, Plan, Deliver, Answer, Hedge,
ApplyBound, Take, IdleRelease, Convict and BackstopRelease. The timed
backstop carries the property: it still holds with hedge, conviction and
idle release removed. The property shows that the window never livelocks.
It does not show how fast the rescue rules act. OnTime restates the guards
of Plan, Convict and ApplyBound as deadlines. It catches a rule whose
guard drifts from its deadline. It does not catch a slow rule.

The TLA+ model differs from the Rust reference model in four ways.
Conviction applies to each holder of the head, not only the oldest. The
stall timeout does not double or decay. The model has no strikes, no rate
ranking and no compact requests. The model has no receive lane.

## How to regenerate the evidence

Run `python3 scripts/check_models.py --timeout 180 --jobs 6` from the
repository root with the pinned toolchain. The contract
`docs/contracts/formal-verification.md` names the toolchain. When a
`.tla` or `.cfg` file changes, write the new sha256 values into the
Per-module checker table of that contract. Then run the checker again.
