# Kest Engineering Principles

**Optimize for agentic development velocity.**

Kest's compounding multiplier is how fast coding agents and humans can
understand, modify, verify, and ship correct OS code. Every architectural,
tooling, and cleanup choice serves that multiplier.

1. **Delete before optimizing.** Remove code, drivers, architectures, configs,
   and docs that Kest does not actively build, boot, and test. FreeBSD 15.2
   stays in Git history as a reference; keep only compatibility that serves
   active code and tests, and remove dead layers without hesitation.
2. **Never allow false passes.** Every build, install, boot, and test must
   prove the edited code actually ran and exited cleanly. A failed build must
   never overwrite a verified system image or advance build stamps.
3. **Fast loops, strong oracles.** Drive edit-to-verified-test latency toward
   seconds. Keep kernel invariants, lock checks, and fast-fail panic oracles
   (`INVARIANTS`, `WITNESS`, `KDB_UNATTENDED`) enabled by default in
   development builds, and prefer static/compiler checks over runtime surprises.
4. **Radical clarity.** Give each rule one home. Keep files small, interfaces
   explicit, and documentation short and current. Delete stale docs and dead
   branches immediately.
5. **Stay bootable.** Transform aggressively, but land changes in clean,
   always-bootable, mechanically verified steps.
6. **Measure what matters.** Claims about build speed, agent velocity, or OS
   performance must include the exact commands, revisions, and measured results.
