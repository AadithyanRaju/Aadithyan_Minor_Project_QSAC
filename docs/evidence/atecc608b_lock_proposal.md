# ATECC608B: current settings and lock proposal

Read on 31 December 2026 with read-only commands; two passes gave identical bytes. Nothing was written to the chip. The serial number is left out.

**State:** revision 0x6003. LockConfig = 0x55 and LockValue = 0x55, so the configuration zone and the data zone are both unlocked. No individual slot is locked (SlotLocked = FF FF).

## Proposal

Lock the **configuration zone only**, with the settings it has now. Write no setting first. Leave the data zone and every slot unlocked.

The handshake never uses a key slot. `GenKey` (mode 0x04, key 0xFFFF) puts the private key in volatile TempKey, and `ECDH` (mode 0x0D) uses it once. The settings it depends on are:

| Setting | Byte | Now, and proposed | Effect |
|---|---|---|---|
| I2C address | 16 | C0 | 7-bit address 0x60, as the driver expects |
| ChipMode | 19 | 00 | fastest ECC clock, 1.3 s watchdog |
| ChipOptions | 90-91 | 00 00 | ECDH result may be returned in clear; no IO protection key; no self-test on wake |
| UseLock, VolatileKeyPermission | 68, 69 | 00 00 | off |
| SecureBoot | 70-71 | 00 00 | off |

ChipOptions 00 00 is what lets the secret cross I2C in clear. The paper already lists this as a limitation.

## Slot settings that would become permanent

Values are the bytes in chip order (low byte first).

| Slot | SlotConfig | KeyConfig | Use |
|---|---|---|---|
| 0 | 83 20 | 33 00 | P-256 private key; signing; GenKey allowed; no ECDH |
| 1 | 87 20 | 33 00 | P-256 private key; signing and ECDH; GenKey allowed (the enrolment code's identity slot) |
| 2 | 8F 20 | 33 00 | P-256 private key; signing and ECDH; GenKey allowed |
| 3 | C4 8F | 1C 00 | not a private-key slot |
| 4 | 8F 8F | 1C 00 | not a private-key slot |
| 5 | 8F 8F | 1C 00 | not a private-key slot |
| 6 | 9F 8F | 1C 00 | not a private-key slot |
| 7 | AF 8F | 1C 00 | not a private-key slot |
| 8-14 | 00 00 | 3C 00 | general data, individually lockable |
| 15 | AF 8F | 1C 00 | not a private-key slot |

After the lock, only slots 0 to 2 can ever hold P-256 private keys. If the project will need more, this must be decided before locking.

## What the lock does

- **Permanent.** No command unlocks the zone. All settings above, including the slot roles, are fixed for the life of the chip.
- **Random numbers.** Before this lock the chip returns the fixed pattern FF FF 00 00. After it, the generator returns random data, so each session should get a fresh key pair.
- **Data zone.** Locking it is not proposed. TempKey `GenKey` and `ECDH` already run with both zones unlocked, so they should not need it. The documents I could read do not state this outright. If a command fails after the first lock, stop and ask again. Leaving it open means slot contents are not protected, which does not affect this handshake because it stores nothing there.
- **Command.** `Lock` (0x17), mode 0x00, with a CRC over all 128 configuration bytes. The chip refuses the lock if any byte differs from the ones listed here.

## Checks and repeats after locking

1. Read the lock bytes back.
2. Confirm that 20 random reads and 20 TempKey public keys are all different.
3. Repeat the secure-element run, the session study, the in-handshake timing, the energy runs and the valid/invalid cases, then regenerate the tables.

## Sources

- Microchip ATECC608A-TNGTLS data sheet, DS40002112B: configuration bytes, ChipOptions bits, TempKey `GenKey` and `ECDH` modes. It describes the pre-configured 608A part, not this exact chip.
- cryptoauthlib `calib_lock.c`: lock modes, the CRC check, and that the data zone can only be locked after the configuration zone.
- Tock OS `atecc508a.rs`: locking is permanent; fixed random pattern before locking.
- Meaning of the SlotConfig and KeyConfig bits: read from the ATECC508A layout, which I know but could not check against a full ATECC608B data sheet.

## Time needed

The repeats took about 80 minutes of board time on 31 December: secure-element run 3, P-256 run 2, session study 22, in-handshake timing 20, energy 19 plus 3, valid/invalid cases 11.
