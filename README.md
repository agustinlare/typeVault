# TypeVault

A tiny password vault for the [Flipper Zero](https://flipperzero.one). Pick an entry on the
device and it types the password into whatever computer the Flipper is plugged into, as a USB
keyboard (like Bad USB). Built and tested on [Momentum](https://github.com/Next-Flip/Momentum-Firmware) `mntm-012`.

## How it works

- **Vault:** `/ext/apps_data/typevault/vault.tv` on the SD card, AES-256-CBC.
- **Key:** derived from your PIN and then run through this Flipper's unique hardware key. The vault
  only opens on this device and with this PIN, so copying the SD card is not enough.
- **Adding entries:** the PC tool `tools/typevault.py` builds an `import.tvi` file (encrypted with a
  key from your PIN). The app imports it on the next launch, re-encrypts it with the chip key and
  wipes the import file. The chip key never leaves the Flipper, so the PC cannot write the vault directly.
- **Typing:** the Flipper switches to a USB HID keyboard, types the password, presses Enter and goes
  back to normal USB mode. Layouts `US` and `ES` are supported per entry.

## Install

Requires [ufbt](https://github.com/flipperdevices/flipperzero-ufbt) and the Momentum SDK:

```bash
ufbt update --index-url=https://up.momentum-fw.dev/firmware/directory.json -c release
ufbt launch        # builds, copies to /ext/apps/USB/ and starts it (Flipper connected over USB)
```

## Add passwords

The PC tool uses only the Python standard library.

```bash
# a password you already have (asked without echo)
python3 tools/typevault.py Gmail --layout us

# a random one (printed once)
python3 tools/typevault.py Router --gen --length 24 --layout es
```

Run it once per entry with the same PIN; each run adds to `import.tvi`. Then copy the file to
`/ext/apps_data/typevault/import.tvi` on the Flipper (qFlipper or the CLI), open TypeVault and enter
the PIN. Delete `import.tvi` from your computer afterwards: it is only protected by the PIN.

Limits: 32 entries, names up to 23 characters, passwords up to 63 printable ASCII characters.
On the `ES` layout `^` and `` ` `` are rejected (dead keys). The `ES` table follows Windows/Linux
Spanish keyboards; macOS Spanish uses other combinations for `@ # [ ] { } \ | ~`.

## Security notes

- The PIN is stretched with 20,000 rounds of SHA-256 (no memory-hard KDF is available on the
  device). Use a long PIN, at least 6 characters and preferably more. The chip key stops offline
  guessing of the vault, but the temporary `import.tvi` depends on the PIN alone.
- There is no retry limit on wrong PINs.
- Decrypted entries stay in RAM while the app is open. The password goes out in clear over USB.
- Deleting a file on an SD card does not guarantee the data is gone; `import.tvi` is overwritten
  with zeros first, but wear levelling may keep old blocks.
- Not audited. Use at your own risk and only on computers you own or are allowed to type into.

## Not done yet

- Editing or deleting entries on the device (re-generate the import file instead).
- `ES` layout not verified on a real Windows/Linux machine.

## Files

| File | Purpose |
|---|---|
| `typevault.c` | UI: PIN prompt, entry list, USB typing |
| `vault.c` / `vault.h` | Crypto, vault and import file formats (documented at the top of `vault.c`) |
| `keymap.h` | ASCII to HID key tables for `US` and `ES` |
| `tools/typevault.py` | PC tool that builds `import.tvi` |

## License

MIT, see [LICENSE](LICENSE).
