# HoneyCrypt Security Review Summary

This summary records the source-review findings from the HoneyCrypt audit. The full scope, evidence limits, residual risks, and prioritized recommendations are in [SECURITY_AUDIT.md](./SECURITY_AUDIT.md).

| ID | Severity | Category | Affected code | Finding | Deniability impact |
|---|---|---|---|---|---|
| HC-01 | Medium | Deniability | `rust/honeycrypt-core/src/service.rs:482-488, 595-630`; `stable1.2.py:1564-1575, 1669-1695` | Carrier mode appends an encrypted container and fixed footer instead of embedding data in the carrier format. Comparing with a known original exposes the appended region. | Yes — identifies appended HoneyCrypt data, but not which password is real. |
| HC-02 | Medium | Forensic artifact | `rust/honeycrypt-core/src/crypto.rs:328-390`; `stable1.2.py:858-906` | Random overwrite, zero overwrite, rename, and unlink cannot guarantee erasure on SSD/NVMe, journals, snapshots, backups, and other copy-on-write or cached storage. | Potentially — remnants or records may expose source handling or a wipe attempt. |
| HC-03 | Medium | Logic | `stable1.2.py:2785-2790, 2874-2877`; `rust/honeycrypt-gui/src/main.rs:1449-1453` | GUI paths can display successful wiping without checking/aggregating the wipe result. | No direct signal; users can rely on a false erasure result. |
| HC-04 | Low | Logic | `rust/honeycrypt-cli/src/main.rs:145-153`; `stable1.2.py:3049-3055` | CLI reports a completed self-destruct as an invalid-password/corruption failure. | No direct disclosure; makes the destructive action ambiguous. |

## Highest-priority actions

1. Qualify or redesign carrier mode for a threat model that includes access to the original carrier.
2. Ensure GUI wipe status reflects actual per-file results.
3. Document deletion as best-effort and accurately distinguish failure from success.
4. Report successful self-destruct separately from authentication failure.
5. Test real/decoy work and timing, forensic cleanup under crashes, Windows artifact generation, and memory handling; these properties were not established in the source review.

The full audit explicitly lists the format, timing, memory, OS artifact, binary, and dependency checks that could not be verified and the residual risks outside application control.
