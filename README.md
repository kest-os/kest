# Kest

**Kest is a clean, fast, modern operating system.** The system core, desktop, security
model, and settings are built together as one coherent whole — nothing is there without a
reason.

Kest is built for **high-velocity agentic development**: a tiny, crystal-clear Rust
codebase with strict boundaries, sub-second builds, deterministic simulation tests, visual
and audio checks, and continuous head-to-head benchmarks against Linux. That is the only
place for AI: **Kest itself is a pure operating system and has no AI features.**

## Status

Kest is at **Day 0** (clean-slate architecture).

- **Architecture:** Clean-slate OS from PID 1 to pixels in strict, low-dependency Rust,
  running above a thin, replaceable Linux kernel engine today (for immediate real laptop
  hardware and full Linux app compatibility) and designed to swap in Kest's own
  clean-slate kernel in the long term.
- **Target hardware:** `x86_64` KVM virtual machines (for fast daily development) and the
  **Dell Latitude 5420** (Intel Tiger Lake, Iris Xe graphics, Intel Wi-Fi 6, SOF audio,
  Precision touchpad, S0ix sleep) as the first bare-metal laptop.
- **Application compatibility:** Standard Linux `x86_64` apps (Firefox, Chrome, VS Code,
  compilers, developer tools) run natively with GPU acceleration inside Kest capability
  sandboxes, decoupled from the base OS image.

## Read Next

- [ARCHITECTURE.md](ARCHITECTURE.md) — How Kest fits together, every subsystem, and the
  long-term path from a Linux kernel engine to Kest's own kernel.
- [ROADMAP.md](ROADMAP.md) — The exact order of milestones and what proves each one done.
- [AGENTS.md](AGENTS.md) — The engineering laws and workflow for agents building Kest.
- [docs/FACTORY.md](docs/FACTORY.md) — How building, testing, visual checking, and
  benchmarking against Linux work.
