# What Aegis changes on each board, and how to undo it

## PolarFire SoC Discovery Kit (gateway)

| Change | Undo |
|---|---|
| `/root/aegis/` (aegisd, sysserv tool, common, liboqs.so.9, liboqs test binaries in `oqs/`) | `rm -rf /root/aegis` |
| `/var/lib/aegis/` (identity.json, identity.sk, fleet-state.json, credentials/) | `rm -rf /var/lib/aegis` |
| systemd units aegisd.service and aegis-fleet.service (enabled, start at boot) | `/root/aegis/gateway/systemd/install.sh remove`, then reboot |
| `mpfs-generic-service` module loaded | **reboot only. Never rmmod it** (see phase1-notes.md) |
| Fabric reprogrammed 2026-11-16 with the identical pfdaq v0.5.1 job to recover from the hang | nothing to undo: same job, digests unchanged |
| Fabric now AEGIS dv101 = pfdaq v0.5.1 + aegis_pqc in APB slot 14 (`build/libero/AEGIS_dv101.job`, digest dbd6625d...b229) | program `images/pfdaq-v051/PFDAQ_v0_5_1.job` (pfdaq repo) |
| Kernel: Aegis build with nf_tables/bridge/VLAN/USB Ethernet (boot partition fitImage; modules in /usr/lib/modules) | `/root/aegis/kernel-netfilter/rollback.sh`, reboot (old kernel kept as fitImage.pre-aegis, proven one as fitImage.good) |
| `/root/aegis/oqs-fabric/`, `/root/aegis/pqc_selftest`, `/root/aegis/stub_probe` | `rm -rf` them |
| Journal kept on the SD card (17 November 2026): `aegis-journal-link.service` links `/var/volatile/log/journal` to `/var/lib/journal` before the flush, `/etc/systemd/journald.conf.d/aegis.conf` (persistent, 50 MB). Checked: after a reboot the previous boot's fleet lines are readable. Note: `logger` on this image writes to busybox `syslogd`, not to the journal; use `systemd-cat` | `systemctl disable aegis-journal-link`; remove the unit, the drop-in and `/var/lib/journal`; reboot |
| Fabric design 102 (accelerator v2), `build/libero/AEGIS_dv102.job`; gateway re-enrolled on the PC (old record kept) | program `AEGIS_dv101.job`; restore the enrolment record |
| Policy: two STM32 entries (prover 0.5.0, KMAC heartbeats), backups `/root/aegis-backup-fleet-*.json` | copy a backup back to `gateway/policy/fleet.json`; restart `aegis-fleet` |
| 18 November 2026: `fleet.py` and `common/psa_token.py` with the plain-claims kinds (aegis-linux, aegis-device); policy entry `frdm-rw612` and its key `keys/frdm-rw612.mldsa65.pub`. Backup `/root/aegis-backup-20261118-004725/` (gateway clock) | copy the three files back from the backup; restart `aegis-fleet` |
| 18 November 2026, later: `fleet.py` with profile `aegis-rw612-tfm-v1` ("trustzone") and profile pinning; the `frdm-rw612` entry pins that profile and allows SPE and NSPE. Backup `/root/aegis-backup-20261118-063344/` (gateway clock) | copy `fleet.py` and `fleet.json` back from the backup; restart `aegis-fleet` |
| 18 November 2026, after the security review: `fleet.py` names the ML-KEM key in credentials (`kem_ek_sha3_256`) and `enroll-pq` keeps existing pins; `frdm-rw612` references updated for the reviewed firmware; STM32 board 2's session moved to `/root/aegis-backup-session-20261118-073735/` to re-provision it in the new format. Backup `/root/aegis-backup-20261118-073649/` | copy the files back; restart `aegis-fleet` |
| 18 November 2026: policy entry `zynqmp-te0808` (kind aegis-linux, BOOT/KERNEL/PROVER allowed) and its key `keys/zynqmp-te0808.mldsa65.pub` (enrolled with `enroll-pq`; the other pins kept). Backup `gateway/policy/fleet.json.bak-20261118-192548` | copy the backup back; remove the key file |
| 18 November 2026, later: `fleet.py` with the kind `aegis-tee` (OP-TEE profiles); the entry `zynqmp-te0808` moved to that kind, pinned to the `-devhuk` profile, key `keys/zynqmp-te0807-tee.mldsa65.pub`. Backup `/root/aegis-backup-20261118-231911/` | copy the backup back; restart `aegis-fleet` |
| 19 November 2026: the entry `zynqmp-te0808` pins the PUF-bound key (`keys/zynqmp-te0807-puf.mldsa65.pub`), the profile `aegis-zynqmp-optee-v1` and the seven boot measurements. Backup `/root/aegis-backup-20261119-073010/`. The same night the gateway hung silently for about 7 hours (journal ends at 22:56 UTC without an error; earlier only "mpfs_rtc: timed out uploading time to rtc"); a power cycle recovered it; cause unknown | copy the backup back |
| 19 November 2026: `/etc/systemd/system.conf.d/aegis-watchdog.conf`: RuntimeWatchdogSec=20s, RebootWatchdogSec=25s (the hardware watchdog, mpfs_wdt, 28 s, nowayout; systemd had it off). Tested: with systemd letting go of it for one boot, the gateway reset itself after 25 s and came back with its services | delete the file; `systemctl daemon-reexec` (the watchdog then keeps running once opened: nowayout) |
| 19 November 2026: `/etc/sysctl.d/90-aegis-lockup.conf`: softlockup_panic=1, panic_on_oops=1, panic=10 (a lock-up becomes a panic that prints its reason on the kernel console, ttyS1, and reboots after 10 s). The bench PC records that console with `tools/console_logger.py` (the FlashPro5's second UART), so the next hang leaves its last kernel lines. The same PC runs `tools/bench_watch.py` (read-only SSH every 2 minutes), which logs when the gateway, aegis-fleet or an expected endpoint goes quiet and when it is back | delete the file, reboot |

Nothing written to eNVM, keys, locks or the SD card's boot and payload partitions.

## STM32H573I-DK

Backup: `backups/stm32h573/20261116-135718-cubeprog-UR/` (all 2 MB of flash read under reset in both
security views, merged image, all option bytes). The board held a TF-M v2.3.0 BL2 + secure image
(Zephyr's TF-M, commit 47b9f07b9) and a non-secure test app.

| Change | Undo |
|---|---|
| Secure slot 0x0C038000 replaced by TF-M v2.3.0 + the Aegis PQ partition (`artifacts/tfm-s-v2.3.0-aegis-pq.hex`, security counter 1, same as before) | `endpoints/stm32h573/restore_from_backup.sh` |
| Non-secure slot 0x08088000 replaced by the Aegis prover (`endpoints/stm32h573/artifacts/`) | same script |
| Board 2, 18 November 2026: secure slot 0x0C038000 replaced by the build with the KEM_INIT fix and the encapsulation-key check (`~/aegis-tools/tfm-aegis-build-kemfix`, SPE `3cacd9d0...`, version 2.3.0, same signer and security counter, veneers unchanged); gateway policy for `stm32h573-dk-2` updated (backup `fleet.json.bak-stm32-kemfix` on the gateway); `evidence/stm32-kemfix/` | `STM32_SN=<board 2> endpoints/stm32h573/restore_from_backup.sh backups/stm32h573/20261118-100835-board2-before-kemfix` (its secure slot is the previous build), then the old SPE back in the policy |
| Board 2, 18 November 2026: the non-secure slot temporarily held probe images (`probe.sh`: one word read each, and the SAES/DHUK test), then the normal prover again (`artifacts/prover-ns-0.5.0-mac.hex`, NSPE `34637a4e...`); secure slot, option bytes and counters untouched | nothing left to undo |
| Board 1, 19 November 2026: secure slot upgraded to the KEM_INIT-fix image by `upgrade_secure.sh` (SPE `a5997cc3...` to `3cacd9d0...`, same version and signer; the old value removed from the policy after the board was admitted on the new one). Backup `backups/stm32h573/20261119-075159-stm32h573-dk-before-upgrade/` | `restore_from_backup.sh` with that backup; restore the policy backup `fleet.json.bak-20261119-075159` |
| Both boards, 19 November 2026, later: secure slot `...-kemfix-sstack` (SPE `e68ad797...`, same version and signer) and non-secure prover 0.6.0 (NSPE `1f4110fd...`): the heartbeat status carries `sstack=used/size`, under the MAC. Backups `backups/stm32h573/20261119-100138-stm32h573-dk-2-before-upgrade/`, `20261119-100612-stm32h573-dk-before-upgrade/`; policy backups `fleet.json.bak-20261119-100340`, `-100824` | `restore_from_backup.sh` with those backups; restore the policy backups |
| Both boards, 19 November 2026, afternoon: secure slot `...-kemfix-sstack-expiry` (SPE `02549860...`): the partition makes the RTC (LSI, binary mode) secure and privileged and ends a session after the credential's lifetime plus a sixteenth (`docs/endpoint-expiry.md`). After a rollback the RTC stays secure until a power cycle. Backups `backups/stm32h573/20261119-110741-stm32h573-dk-2-before-upgrade/`, `20261119-111126-stm32h573-dk-before-upgrade/` | `restore_from_backup.sh` with those backups; restore the policy backups |

To replace the secure image of a board, with backup, policy and checks: `endpoints/stm32h573/upgrade_secure.sh <endpoint>
<ST-LINK serial> <signed .hex>` (tested on board 2 up to the write, and its gateway steps against the live gateway). For
board 1 (done on 19 November 2026), the image with the KEM_INIT fix is `endpoints/stm32h573/artifacts/tfm-s-v2.3.0-aegis-pq-hb-hedged-kmac-kemfix.hex`
(like every image there, kept on the bench PC, not in git; its checksum is in `artifacts/SHA256SUMS`; `build_tfm.sh`
rebuilds it).

Not touched: BL2, option bytes (product state Open, TrustZone on, WRP on BL2), NV counters, OTP.
Restore tested 2026-11-16: both slots read back byte-identical to the backup and the old firmware booted;
then the Aegis images were written again.

## Arduino Uno R3

| Change | Undo |
|---|---|
| Flash: legacy-sensor sketch (`endpoints/arduino-uno/legacy_sensor`) | `avrdude -p atmega328p -c arduino -P <port> -b 115200 -U flash:w:backups/arduino-uno/<time>/flash-before-aegis.hex:i` (avrdude from ~/.arduino15) |

## NXP FRDM-RW612

| Change | Undo |
|---|---|
| Flash (external, 64 MB): Aegis prover 0.1.0 (`endpoints/rw612/artifacts/aegis-rw612-prover-0.1.0.bin` at 0x08000000) in place of the factory Wi-Fi demo. The first 16 MB were saved before (`~/aegis-tools/nxp-backup/frdm-rw612-flash-16M.bin`, sha256 103769ad...; data only in 0x08000000-0x08070000, 0x08400000-0x08490000 and 0x085e0000-0x08630000) | write the backup back with J-Link: `loadbin frdm-rw612-flash-16M.bin 0x08000000` |
| Flash, since 18 November 2026: TF-M (NXP v2.1.4) with the Aegis partition, 0x08000400-0x0809FFFF, and the non-secure prover, 0x080A0000-0x0839FFFF, each written whole by `endpoints/rw612/tfm/flash.sh`. TF-M writes its storage at run time: PS 0x083A0000, ITS 0x083C0000, emulated OTP 0x083E0000-0x083E3FFF (flash, not fuses: `OCOTP_NV_COUNTERS_RAM_EMULATION=1`) | the Zephyr prover back: halt under reset, `loadbin aegis-rw612-prover-0.1.0.bin 0x08000000`; the TF-M areas can stay or be erased |
| 19 November 2026: TF-M 0.2.2 (SPE `1b38ab1a...`, NSPE unchanged): the Aegis partition takes the secure SysTick (on the function clock, `clk=ref`) to end a session after the credential's lifetime (`docs/endpoint-expiry.md`); the old SPE removed from the policy after admission. Flashed with `flash.sh` with `DISPLAY` unset (with a display, J-Link's GUI helper waited on a dialog) | `flash.sh` with the `prover-021` images; restore the policy backup `fleet.json.bak-20261119-111445` |

No fuse, OTP word or key was written: the prover only reads ELS key properties and uses slot 0 for CKDF into a
temporary slot it deletes again.

## Trenz TE0807 (XCZU4EG) on a TEBF0808 carrier

| Change | Undo |
|---|---|
| 18 November 2026: the microSD card erased (on the owner's request) and written by `endpoints/zynqmp/make_sd.sh`: the boot files the card came with (BOOT.BIN, image.ub) and a Debian 12 arm64 root file system from `setup_rootfs.sh`. The card's earlier image is kept as a full copy on the PC, outside the repository | write the copy back with `dd` |
| On that card, after the first boot: `/etc/network/interfaces` for `end0`, autologin on `ttyPS0`, persistent journal (now in `setup_rootfs.sh`); haveged installed | write the card again |
| Later that day: the card's BOOT.BIN replaced by ours (`evidence/zynqmp/boot-chain.txt`, sha256 `ddab49f0...`), the card's one kept as `boot-2019.bin`; `boot.scr` added; the prover also measures boot.scr. Gateway policy: the new BOOT and KERNEL values allowed, the 2019 ones removed (backups `fleet.json.bak-20261118-203634`, `-204528`). JTAG boots into RAM set BOOT_MODE_USER (volatile) | copy `boot-2019.bin` over BOOT.BIN, delete boot.scr; restore the policy backup |
| Later: BOOT.BIN with the accelerator's bitstream (`0f999af3...`; the previous one kept as `boot-2025.2-nopl.bin`); policy BOOT value replaced; `/root/pqc_selftest` on the board | copy `boot-2025.2-nopl.bin` over BOOT.BIN; restore the policy backup |
| Later: our kernel (Image, `zynqmp-te0807-aegis.dtb`; modules in `/usr/lib/modules/6.12.0-...`) and a boot.scr that boots it (the previous one kept as `boot-k419.scr`); policy KERNEL value replaced | copy `boot-k419.scr` over boot.scr; restore the policy backup |
| Later: phase A: BOOT.BIN with TF-A (SPD=opteed) and OP-TEE with the Aegis TA (`aab8d7b9...`; the previous one kept as `boot-2025.2-pqc.bin`), a device tree reserving OP-TEE's memory (the previous one kept as `zynqmp-te0807-aegis-noreserve.dtb`), `/usr/local/sbin/aegis_tee_bridge` and its service enabled, the Linux prover disabled | copy the kept files back; `systemctl disable aegis-tee-bridge; systemctl enable aegis-linux-prover` |
| 19 November 2026, phase B: the PUF registered in boot-header mode (JTAG; nothing written: the eFUSE cache is identical before and after); BOOT.BIN encrypted and boot-header-authenticated (`e5ebdf6c...`, the previous one kept as `boot-2025.2-optee.bin`). The red key, PSK and SSK are on the Windows build PC only | copy `boot-2025.2-optee.bin` over BOOT.BIN (card in a reader if the secure boot fails: JTAG is off after it) |

Nothing written to eFUSEs, BBRAM, the QSPI flash or the U-Boot environment (U-Boot `setenv` only in RAM, never
`saveenv`; our U-Boot has no environment at all). The TE0790 adapters' EEPROMs were never touched.

## Gateway (PolarFire SoC Discovery Kit): 24h soak

| Change | Undo |
|---|---|
| 23 November 2026: credential lifetime shortened to 600 s for the soak via a new drop-in `/etc/systemd/system/aegis-fleet.service.d/soak-lifetime.conf` (the previous drop-in `signed-policy.conf` kept as `/root/aegis-backup-signed-policy-20261122-235700.conf` on the gateway) | `rm /etc/systemd/system/aegis-fleet.service.d/soak-lifetime.conf && systemctl daemon-reload && systemctl restart aegis-fleet`; sessions renew back to 3600 s within ~5 min |

## Gateway (PolarFire SoC Discovery Kit): 24h soak restore

| Change | Undo |
|---|---|
| 24 November 2026, 07:28 UTC: soak finished (PASS, see evidence/soak-20261123/report.md); credential-lifetime drop-in removed (`soak-lifetime.conf`, backed up on the gateway as `/root/aegis-backup-soak-lifetime-20261124.conf`), `systemctl daemon-reload && systemctl restart aegis-fleet`; `signed-policy.conf` untouched (sha256 identical before/after). All three endpoints re-admitted with no verdict gap, sessions re-issued at the normal 3600 s lifetime by ~07:33 UTC | re-apply the same drop-in (see the 23 Nov soak-start entry above) if another soak is needed |
