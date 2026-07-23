# The open question: what does libosdp want to be?

Read this before architecting a rebuild. Everything in `flows.md` is written
to stay valid regardless of the answer, but the *shape* of the code that
implements those flows — how much of it is "ours" versus "libosdp's" — swings
hard on this one decision, and the current implementation made a specific
choice here that was never deliberately revisited.

## The choice

An OSDP control panel (CP) has to do two categorically different things:

1. **Speak the wire protocol.** Framing, checksums/CRC, sequence numbers,
   secure-channel crypto, retry/timeout mechanics, the poll cadence — the
   stuff that is genuinely "just OSDP" and gains nothing from being
   reimplemented per host.
2. **Decide what to do.** When to poll, how to react to a NAK, whether to
   treat a busy/no-reply as retry-worthy or fatal, how a multi-step exchange
   (mode-set, transparent session, secure-channel handshake) sequences its
   steps and recovers from a partial failure.

A library can position itself anywhere on the spectrum between "I only do
(1), you drive (2) explicitly" and "I own both, you just get told what
happened." **libosdp, as currently used in this project, sits firmly at the
second end**: the app calls `refresh()` on a timer and otherwise only reacts
— it does not choose when to poll, does not see individual retries, does not
choose secure-channel timing, and for the transparent-mode subsystem
specifically, does not get an event when a card leaves the field (only when
one arrives) and cannot force a liveness check.

That was never a decision *this* project made — it's an artifact of
libosdp's existing design that the current implementation adapted to. Two
concrete symptoms fell directly out of that:

- The mode-swap scheduler in `OSDP_STATE_MODEL.md` has an entire subsystem
  (the `TRS_LOCKED` liveness-probe loop, replaying the last APDU on a timer)
  that exists to compensate for libosdp never telling the app "the card
  left." **Unlike the rest of this document, this one is not actually
  library-dependent — verified against OSDP v2.1.5 Appendix E, the reader's
  spec version:** the wire protocol defines `osdp_PR01PRES` (card *arrived*,
  §E.2.2.2) with no corresponding "card left" reply anywhere in Appendix E.
  There is nothing for any library, however designed, to surface — a
  card-removed event would have to be inferred (timeout, failed liveness
  probe, explicit terminate/reconnect), not received. So `TRS_LOCKED`
  survives unchanged regardless of which libosdp fork/version this project
  builds against; it is not on the table for a rebuild to simplify away, and
  should not be revisited even if a future library trims elsewhere in this
  list. (v2.2 may define this differently — not yet checked, since the
  reader on hand speaks v2.1.5.)
- Every timing constant in the current engine (`NORMAL_DWELL_MS`,
  `PROBE_MS`, `APDU_TIMEOUT_MS`, `OPEN_CLOSE_TIMEOUT_MS`, ...) is an
  app-level guess layered *on top of* libosdp's own internal retry/timeout
  behavior, which the app can't see or tune directly. Two independent retry
  budgets stacked on each other is exactly the kind of thing that produced
  the real hardware failures chased earlier in this project's history (a
  library-internal retry storm colliding with an app-level timeout that
  fired mid-storm, with neither side aware of the other).

## Why this matters for a rebuild

If a rebuild keeps using libosdp as-is, inherit the current shape: an
event-driven adapter that translates library callbacks into the flows in
`flows.md`, with app-level timers standing in for everything the library
won't say. That's what the current implementation is, and it works, with
the caveat above about stacked retry budgets being a real, previously-hit
failure mode.

If a rebuild is willing to reconsider the dependency itself, the real
questions are:

- **Does a newer/different libosdp release expose more control** — an app
  hook for poll cadence, tunable retry budgets? If so, a large fraction of
  the app-level scheduling in `flows.md` becomes unnecessary, not just
  simpler. (Card-removed specifically is excluded from this list — see
  above; no library can expose an event the wire protocol doesn't send, at
  least not on v2.1.5.)
- **Is "just wants to own the wire" actually achievable at all** — i.e. is
  there a viable OSDP library (this one or another) that does *only* framing/
  crypto/sequencing and hands the app real control over CP-state decisions?
  If yes, the app owns the flows in `flows.md` far more literally and
  directly than today's callback-adapter shape, at the cost of taking on
  more protocol-correctness responsibility.
- **Is hand-rolling the wire protocol in scope at all?** Probably not worth
  seriously considering unless the answer to the above is "no viable
  library exists" — OSDP's framing/CRC/secure-channel/sequence-numbering is
  exactly the kind of code you don't want to own if you can avoid it. But if
  it ever comes up, note that this is the one part of the whole system
  where "reimplement it" is a real cost, unlike the ESPHome-glue/business-
  logic layers this project has been steadily pulling out of the wire-protocol
  layer.

## What to actually do with this

Before writing a line of the CP-facing code in a rebuild:

1. Pin down which OSDP library (this fork of libosdp, a newer upstream, or
   something else) you're actually building against, and read its CP state
   machine and command-queue code directly — don't assume it behaves like
   what's described here. This document is only reliable evidence about the
   `libosdp` submodule vendored in this repo as of this project's most recent
   work on it.
2. Answer, explicitly, in writing: does the library want to own the CP
   decision loop, or does it just want to own the wire? Write down the
   evidence (function signatures, what's configurable, what state is opaque
   to the app) the same way this document tried to.
3. Only then design the flows in `flows.md` concretely — they're written to
   describe *what* has to happen, not *who* (library vs. app) makes each
   decision, precisely so this step doesn't require rewriting them.
