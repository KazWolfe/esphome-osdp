# Project Goals

This project aims to create an OSDP Control Panel for use in smart homes and
low-security environments using ESPHome. It leverages the "libosdp" library to
communicate with one (or more) Peripheral Devices to create a full-fledged 
(albeit simple) PACS solution.

This project has a few key goals, in priority:

1. Create a simple and pleasant OSDP-based access control panel for ESPHome.
2. Implement the ideals described in `config-schema.md` as closely as possible.
3. Be conservative with flash and RAM usage to target ESP32s.
   1. Among other things, don't compile/ship FIDO or PIV code unless it has
      been requested.
4. Be as reasonably secure as possible given what we're building (we aren't
   going to expect true security, but we shouldn't have silly bugs).

To this end:

* We should be able to test on both an actual computer and an ESPHome chip.
  Having to upload and flash firmware every time kills productivity, especially
  if we're exploring the OSDP spec.
* Components should be well-partitioned. Entire subsystems should be toggleable
  at compile time (do we support FIDO/PIV? is transparent mode even included?).
* The code should be clean and maintainable to both humans and LLMs. With the
  former, we want C code that even intermediate-level developers can pick up.

Many things still aren't known, because there are many readers out there across
all different versions of OSDP. My own readers are all spec version 2.1.5, but
that doesn't mean we shouldn't be able to support readers running 2.2.2 or
newer. While we're ultimately constrained by what libosdp does, we want to
support as wide of a software stack as possible. 

## Success Criteria

At minimum, this project should be able to provide:

* The ability to trigger ESPHome Automations in response to security events.
  * Security events are things like card scans, keypresses, etc.
* The ability to authenticate credentials using PIV and FIDO.
  * Simple validation can take place on-device, but there must be hooks to
    allow for more advanced behavior.
* Hooks at many points in the app's lifecycle to allow novel use cases.
  * For example, close garage doors when pressing the # key.
* A good surface for extensibility. If we want to add MFA to PIV, that should
  be doable without breaking existing users.
* The ability to run the core loop via a console command for debugging and test
  purposes.
* The ability to adapt to various spec versions gracefully. Features should be
  used if they exist, but alternatives should be provided.
  * The ability to adapt to reader quirks is also important. We're developing
    against one specific reader with its own quirks. We don't want to assume
    those quirks will live elsewhere too.
* The system should be fault-tolerant. If a reader is knocked offline or is
  causing problems, it should not disrupt the application or cause undefined
  behavior. Systems should aim to recover quickly and self-heal where 
  possible.

## Security Model

The security model is simple here: this should be *secure enough* to make it
justifiable for someone to install on their home. Residential applications
don't have security as a general priority, and often for good reason. Nobody
is going to tamper with a reader when they can break a window. This doesn't
mean, however, that security can be ignored.

Target a security level equal to leading residential smart lock brands. This
should be a convenience that is *by itself* secure. Someone shouldn't be able
to wave a random card or pry off a reader and short wires to open a door.

This means we still have an obligation to do things correctly. When 
implementing PIV, we need to be sure our certificate logic is correct and
standardized. We need to make sure we're not taking validation shortcuts. 
Platform features like SCBK must be usable and encouraged. Tamper detection
needs to be implemented. For the things we do, we need to do them right.

In short: our job isn't to make sure people don't break into something, it's
to make sure *we* are not the weak link. 
