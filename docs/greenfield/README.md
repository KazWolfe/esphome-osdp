# Greenfield rebuild kit

This directory is a failsafe: enough to rebuild the ESPHome `osdp` component
from scratch — same YAML surface, same high-level behavior — without needing
to read or preserve any of the current C++. Written for a future agent (or
you) who has none of this session's context.

Read in this order:

1. **[config-schema.md](config-schema.md)** — the full YAML config surface
   (what a user writes), independent of how it's implemented.
2. **[flows.md](flows.md)** — the high-level runtime behavior each config
   knob is supposed to produce: mode-swap scheduling, event dispatch, tamper
   handling, PIV/FIDO credential flow.
3. **[libosdp-question.md](libosdp-question.md)** — read this **before**
   architecting anything. It's the open question the current implementation
   is built on an assumption about, and a rebuild should re-decide it
   deliberately rather than inherit the assumption by default.
4. **[AGENT_NOTES.md](AGENT_NOTES.md)** — not protocol content: environment
   gotchas, ESPHome build mechanics, and where the real test leverage is.
   Read before touching tooling, the build, or claiming something works.

What's *not* here on purpose: no C++ types, no file layout, no libosdp API
call sequences. Those are implementation, not contract — a greenfield rebuild
should derive them fresh rather than copy them, especially since the
libosdp-question.md decision could invalidate a lot of the current shape.

The current (non-greenfield) implementation, if you want prior art rather
than a clean slate: `components/osdp/` (ESPHome glue) +
`engine/osdp_engine/` (host-independent OSDP/TRS/PIV/FIDO logic). See
[OSDP_STATE_MODEL.md](../../OSDP_STATE_MODEL.md) for the mode-swap scheduler
this design settled on, and [HF_ARCHITECTURE.md](../../HF_ARCHITECTURE.md)
for the PIV/FIDO/GPG credential-trust design rationale (both still accurate,
not superseded by this document).
