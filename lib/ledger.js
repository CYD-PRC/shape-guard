/**
 * The Shape Guard ledger — an adapter, not an implementation.
 *
 * The implementation moved to `@cyd-prc/dsh-audit-chain` in 0.1.7: one chain,
 * one writer, one grader, one contract. This file used to be a copy of that
 * logic (extracted from entropy-guard's `AuditLog`, then fork-aware grading,
 * the lock and the torn-tail rule accreted here) — and the drift between copies
 * is what shipped S3 into two published packages and let the lock cross over
 * only after a measured fork incident. Keeping this module as a pure re-export
 * means no importer moves, and there is nothing left here to drift.
 *
 * What the shared package provides: `ChainLog` (locked appends with a fresh
 * tail and torn-tail termination), `verifyChain` (the eight-clause grading
 * contract), and the byte format (`encodeEntry` / `auditReplacer` /
 * `hashEntry`), plus `chainStem` / `resolveChainDir` so "same chain" stays
 * literally the same file.
 *
 * @module dsh-shape-guard/ledger
 */

export {
  ChainLog as ShapeLedger,
  verifyChain,
  encodeEntry,
  auditReplacer,
  hashEntry,
  chainStem,
  resolveChainDir,
  LOCK_TIMEOUT_MS,
  LOCK_BACKOFF_MS,
} from '@cyd-prc/dsh-audit-chain';

export { LOCK_TIMEOUT_MS as _lockTimeoutMs } from '@cyd-prc/dsh-audit-chain';
