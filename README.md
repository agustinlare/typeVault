# TypeVault

A tiny password vault for the [Flipper Zero](https://flipperzero.one). Pick an entry on the
device and it types the password into whatever computer the Flipper is plugged into, as a USB
keyboard (like Bad USB). Built and tested on [Momentum](https://github.com/Next-Flip/Momentum-Firmware) `mntm-012`.

## How it works

- **Vault:** `/ext/apps_data/typevault/vault.tv` on the SD card, AES-256-CBC.
- **Key:** derived from this Flipper's unique hardware key. The vault only opens on this device, so
  copying the SD card is not enough. There is no PIN: anyone who can run apps on the unlocked Flipper
  can open it (see security notes).
- **Adding entries:** the PC tool `tools/typevault.py` builds an `import.tvi` file (obfuscated, not
  protected: it holds your passwords in a form anyone can decode). The app imports it on the next launch, re-encrypts it with the chip key and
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

Run it once per entry; each run adds to `import.tvi`. Then copy the file to
`/ext/apps_data/typevault/import.tvi` on the Flipper (qFlipper or the CLI) and open TypeVault, which
imports it. Each entry is a button with the first 4 letters of its name (12 per screen); the full
name of the selected one is shown on top. To reorder, hold OK on a
button, move it with the arrows, then press OK to save or Back to cancel. Delete `import.tvi` from your computer afterwards: it is not protected by anything.

Limits: 32 entries, names up to 23 characters, passwords up to 63 printable ASCII characters.
On the `ES` layout `^` and `` ` `` are rejected (dead keys). The `ES` table follows Windows/Linux
Spanish keyboards; macOS Spanish uses other combinations for `@ # [ ] { } \ | ~`.

## Security notes

- **No PIN.** The chip key stops someone who only copies the SD card, but any app running on the
  Flipper can use that key, and anyone holding the unlocked Flipper can type your passwords.
  Consider the Flipper's own lock PIN (Settings) as the only barrier.
- `import.tvi` can be decoded by anyone who reads it; it lives on the SD only until imported.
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
| `typevault.c` | UI: entry button grid, USB typing |
| `vault.c` / `vault.h` | Crypto, vault and import file formats (documented at the top of `vault.c`) |
| `keymap.h` | ASCII to HID key tables for `US` and `ES` |
| `tools/typevault.py` | PC tool that builds `import.tvi` |

## License

MIT, see [LICENSE](LICENSE).
