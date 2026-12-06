# Project closure: final state and known limits

The bench is retired: the boards will not be connected to the PC again for this project, so nothing below will be
tested further. This page records what was and was not done, so a reader does not take a planned item for a result.

## Final state (26 November 2026)

- Gateway, STM32H573I-DK (board 2), NXP FRDM-RW612 and the ZynqMP board were all ADMITTED under a signed policy (v15).
  The last full regression (14 of 14 passed) ran on 26 November 2026.
- Nothing was written to eFUSEs, BBRAM, lock bits or the JTAG-disable setting on any board.

## Soak

- The 24-hour soak ran on 23 and 24 November 2026 and passed: [`../evidence/soak-20261123/`](../evidence/soak-20261123/),
  method in [`soak-and-watchdogs.md`](soak-and-watchdogs.md).
- **It ran before the last ZynqMP boot-image and policy changes. No soak was run on the final images, and none will
  be.** The 14-day run was never done either. The pass is evidence for the earlier configuration only.

## Known limits (not fixed, not going to be)

- The ZynqMP is not a closed device. Its protections are partial: for example the guard on secure memory lasts only until
  the next reset, the hand-off page between boot stages is not authenticated, and masters in the programmable logic on
  coherent ports were not examined in full. [`threat-model.md`](threat-model.md), section 5, is the list to quote.
- OP-TEE's random generator is software: see [`zynqmp-key-design.md`](zynqmp-key-design.md).
- Endpoints in their development state can be re-flashed by anyone with the debugger (limitation 1 in the threat model).

## Notes for anyone who revives the bench

- On the bench PC, `fleet.py enroll-endorsed` prints "audit log could NOT be written (tpm2_pytss missing)" under the
  system Python. Enrolment itself succeeds; the audit log needs the TPM Python bindings.
- Any change of a measured image needs a policy re-sign, and the gateway refuses a lower policy version, so a rollback
  is a forward re-sign.
- Network settings of the retired endpoints are not recorded here.
