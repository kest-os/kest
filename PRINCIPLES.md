# Kest engineering principles

**Make the next correct change easier.**

Kest is a general-purpose operating system. We start with FreeBSD. A person or an agent new to the tree should be able to find where a behavior is decided, understand why, and run a test that would catch a mistake.

**Simplify the reader’s job.** What can the next reader safely forget after this change? Hiding a special case behind a flag that every caller must understand just moves the work.

**Give each rule one home.** Keep decisions close to the state they depend on. Share logic when callers must agree for the same reason.

**Document the promise.** The manual tells users what to expect. Explain surprising constraints beside the code. Capture edge cases in tests. Change them together when the promise changes.

**Make verification easy.** Give reviewers one command that exercises the changed code. For a fix, show the test failing before and passing after. For a refactor, run the same checks on both revisions and investigate any difference.

**Measure what people wait for.** Include the time from an edit to a test result. For speed claims, repeat the same workload on the same machine. Report the command, revisions and variation across runs. Include the case most likely to get slower.

## Should we share one helper for counting unread bytes in a pipe?

Write `abc`, close the last writer and read `a`. Two bytes remain. The reader must still get `bc` before a read returns zero. Repeat with the writer left open. After reading all three bytes, the count is zero, but the next blocking read waits for more data or for the writer to close.

Share the count if callers agree on what to count and which lock protects it. Keep the end-of-file decision separate. Run both cases on the original and modified kernels. Compare latency for small writes and throughput for large transfers.

A wide diff makes future FreeBSD fixes harder to review and merge. If sharing the count requires rewriting unrelated code, keep the regression test and drop the rewrite.

## First milestone

From a clean checkout, build and boot the kernel, make a small change, boot the rebuilt kernel and run a focused test that proves the edit reached the running system.
