# `kest-<name>` Contract

## 1. Responsibility
<!-- One sentence defining the single clear job of this crate. -->
<One-sentence responsibility.>

## 2. Public Interface & Invariants
<!-- Public types, traits, functions, and invariants callers and tests rely on. -->
- Public API: `<types / functions>`
- Invariant 1: `<testable guarantee>`
- Invariant 2: `<testable guarantee>`

## 3. Allowed Dependencies & PAL Traits Used
<!-- Internal Kest crates, external crates (minimal), and kest-pal traits. -->
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none
- PAL traits: `<Process | Sandbox | AsyncIO | Ipc | Display | Input | Storage | Power | Net>`

## 4. Explicit Non-Goals
<!-- What this crate intentionally does NOT do. -->
- <Non-goal 1>
- <Non-goal 2>

## 5. LOC Budget
<!-- Enforced as a hard ratchet by `./kest check` over non-blank lines in all non-test crate `.rs` files. -->
LOC budget: 1500
