# High-level flows

These describe *what* has to happen for `config-schema.md`'s behavior to hold,
not *how* (which C++ types, which library calls) — and deliberately not *who*
decides each step (the OSDP library vs. app-level code), since that split is
exactly the open question in `libosdp-question.md`. Where a flow's concrete
shape genuinely depends on that answer, it's flagged inline rather than
guessed at.

## 1. Link lifecycle

A reader (PD) is, at any moment, online or offline, and (if configured with a
secure channel key) secure or not. Both are level-triggered states a rebuild
observes transitions on — the config surface (`online`/`secure_channel`
binary sensors, PD identity text sensors) only cares about edges:

- **Offline → online**: publish `online = true`; fetch and publish PD
  identity (firmware/serial/vendor/model/version) — it's only meaningful
  once the link is up.
- **Online → offline**: publish `online = false`. Nothing else — no identity
  to clear, no re-fetch needed on the next online transition (assume it's
  static, re-fetch anyway if experience says otherwise).
- **Secure channel activated/deactivated**: publish `secure_channel`
  independently of online/offline — a link can flap secure state while
  staying online (e.g. a re-handshake).

*Depends on the library:* whether these are literal events handed to you, or
something you have to poll for and edge-detect yourself (as the current
implementation does — see `flows.md`'s sibling doc for why).

## 2. Ordinary (normal-mode) reader events

These are the reader's baseline function, independent of any smart-card
subsystem, and must work even when no `piv_configuration`/`fido_configuration`
is present:

- **Keypress**: one byte at a time, in order. No dedup, no state — every byte
  fires `on_keypress` exactly once, whether or not the tamper gate (below)
  suppresses it.
- **Card read (prox/Wiegand)**: raw bytes + format + bit length arrive as a
  single event. **Must be deduped**: a reader that's still seeing the same
  card on a later poll should not re-fire `on_read`/`on_success` for the same
  presentation. What "same presentation" means depends on what the library
  actually reports on a held card — options include re-reporting identical
  data on every poll (needs a data+time debounce window) or reporting once
  and staying silent until the card leaves (no debounce needed, but then you
  need another way to know the card left before re-arming). **Verify which
  one your library actually does before picking a dedup strategy** — the
  current implementation assumes "re-reports every poll" and debounces on a
  3-second window; this was not verified against every possible library/
  reader combination.
- **Status (tamper/power)**: a level-triggered report, not an edge — dedup
  bookkeeping (rising-edge detection for `on_tamper`, see §4) lives at the
  app layer regardless of whether the library gives you edges or levels.

## 3. Commands (LED, buzzer, ...)

Fire-and-forget from the config's point of view: `osdp.set_led`/`osdp.beep`
take effect with no completion callback exposed to YAML. Whatever queues them
underneath should not block the caller and should tolerate the reader being
offline (queue silently fails or is dropped — there is no error path exposed
to the user today). A rebuild could expose completion/failure if the
underlying transport supports it; today's config surface doesn't ask for it.

## 4. Tamper behavior

Fully library-independent — this is app business logic layered on top of
whatever raw tamper bit §2 reports, and should be preserved exactly:

- Track the raw bit's *edge* regardless of `behavior`: `on_tamper` fires only
  on the transition into tamper, never while already tampered, never on
  every report that repeats "still tampered."
- `behavior: none` — the visible tamper state *is* the raw bit; it clears
  itself the moment the raw bit clears.
- `behavior: latch` — the visible tamper state is sticky: once set by a
  rising edge, it stays set (regardless of what the raw bit does next) until
  an explicit clear action runs. The clear action resets the sticky flag
  (and, if the raw bit happens to still be tampered, presumably it'll just
  re-latch on the next report — that's a `behavior: latch` design choice
  worth re-confirming, not an accident to silently preserve).
- `behavior: lockout` — same latch semantics, **plus**: while latched, the
  reader stops surfacing keypress/card-read events (and, if present,
  smart-card events) to the rest of the config. It must **not** stop
  surfacing status/link-health events — those are exactly what lets you
  notice the reader is still there and that the tamper condition cleared.
  The clear action both un-latches and resumes normal event flow.

## 5. Mode-swap scheduling (only if PIV/FIDO configured)

**This is the flow most likely to change shape entirely** depending on
`libosdp-question.md`'s answer — read that first. What's fixed regardless of
the answer:

- A reader can only be in one mode at a time, and ordinary prox/keypad reads
  only happen in one of them (call it "normal") while smart-card exchanges
  only happen in the other ("transparent"). If a reader is configured with
  *both* `on_simple_card` and PIV/FIDO, the two modes have to time-share the
  same physical reader.
- If a reader has **no** normal-mode config at all, there's nothing to
  time-share with — it can simply live in transparent mode permanently.
- Swapping modes is not instantaneous and not free — don't swap on a fixed
  tight loop; dwell in normal mode for some real duration before dipping into
  transparent to check for a card, and don't yank a reader out of normal mode
  mid-read (track "was there a read recently" and hold off swapping while
  one might still be in progress).
- Once a smart card is found and its exchange finishes (success or failure),
  hold there and confirm the card has actually left before going back to
  scanning/swapping — otherwise a single tap can trigger repeated
  re-exchanges against the same still-present card. **How you confirm the
  card left is the part that depends entirely on what the library/reader
  actually tells you** (a native card-present/removed event if you have one;
  a liveness probe replaying the last exchange if you don't).
- `scan_interval` (config) governs whatever the "check for a card / is it
  still there" cadence is, whatever mechanism implements it.

`OSDP_STATE_MODEL.md` documents one concrete, working state machine built
under the "library only handles communication" assumption (see 
`libosdp-question.md`). Read it as *an* implementation of this section,
not as the only one — a library that surfaces poll cadence and card-removal
events directly would collapse several of its states into simpler event
handlers.

## 6. Credential exchange (PIV / FIDO)

Once a reader is in transparent mode and a smart card is present, the
exchange itself is genuinely protocol-level (ISO 7816 APDUs / CTAP2) and
fairly library-independent — any OSDP transparent-mode transport moves bytes
in some frame-size-limited chunks, and the exchange logic sits on top of
whatever chunking/reassembly that requires:

- **PIV**: SELECT the PIV applet → (if present) fire `on_detect` → read the
  certificate off slot 9E → parse it, pick a challenge shape from its key
  type/size → send a fresh random challenge via `GENERAL AUTHENTICATE` →
  verify the response proves possession of the private key → dispatch
  (`on_read`, then authorization against `authorized_certs`/`authorized_cas`,
  then `on_success`/`on_failure`). No PIV applet found → try FIDO if
  configured, else fail cleanly (not an error — most cards aren't PIV).
- **FIDO2**: SELECT the FIDO applet → (if present) fire `on_detect` → issue a
  usernameless `authenticatorGetAssertion` with a fresh challenge bound in →
  parse the CBOR response into (credential ID, user handle, authenticator
  data, signature) → dispatch (`on_read`, then — only if handles are
  enrolled — verify the signature and authorize, then `on_success`/
  `on_failure`).
- Both: a fresh random challenge every single tap is load-bearing, not
  incidental — reusing or predicting it breaks the entire possession proof.
  Whatever RNG source the platform provides, it needs to be a real one.
- Both: reader/card errors or malformed responses at any step abort the
  *exchange*, not the *session* — fall through to whatever "card gone" /
  liveness-hold logic §5 uses, don't tear down transparent mode itself over
  a single bad APDU.

## 7. The shared authorization pattern

Simple-card, PIV, and FIDO all follow the same shape — worth implementing
once and reusing, not three times:

1. `on_read` always fires first, unconditionally, once a credential is
   read/verified at the protocol level (verified, for PIV/FIDO — read, for
   simple cards, which have no possession proof at all).
2. If no allow-list is configured for that credential type, stop there —
   relay-only, no `on_success`/`on_failure` ever fires.
3. If an allow-list *is* configured: match the credential against it. For
   PIV (`authorized_certs`/`authorized_cas`) and FIDO (`handles`), a match
   fires that entry's own `on_success` trigger (if any), before the global
   `on_success` -- simple-card's `cards` allow-list instead uses `on_read`
   for its per-entry trigger, since a simple card has no possession proof to
   distinguish "read" from "authorized" the way PIV/FIDO do. No match (or a
   match that fails whatever additional validation that credential type
   defines — cert validity window, EKU, FIDO signature) → global
   `on_failure`.

`on_success`/`on_failure` are therefore never "did the crypto/protocol
succeed" — that's `on_read` reaching step 1 at all vs. the exchange aborting
before it. They're "did *this specific config's allow-list* accept it,"
which is a meaningfully different question worth keeping distinct in a
rebuild's naming/documentation, not just in behavior.
