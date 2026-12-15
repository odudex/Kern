# Wallet backup and recovery

> **Testnet only for this walkthrough.** Kern is unaudited research firmware. Secure boot is not enabled by default. Use a disposable testnet wallet and never enter a production wallet's recovery material while following this guide.

## Create and back up a test wallet

1. From the start screen, select **New Mnemonic**, then follow one of the on-device paths: **From Dice Rolls**, **From Words**, or **From Camera**. If you already have a disposable mnemonic, use **Load Mnemonic** instead.
2. With the key loaded, open wallet settings (the settings button at the top right of the home screen) and confirm **Network** is **Testnet**. Do not apply a passphrase yet.
3. On the home screen, open **Back Up** and choose a backup method:

| Option | What it saves or displays |
| --- | --- |
| **Words** | The BIP39 words in order. Write them down privately and keep the copy offline. |
| **QR Code** | The **Plaintext**, **SeedQR**, and **Compact SeedQR** choices are unencrypted copies of the seed. **Encrypted** wraps the seed in KEF and requires an encryption key to reopen it. |
| **Save to Flash** | A KEF-encrypted mnemonic file on the device's internal flash. It is lost with the device or when its flash is wiped, so it is not an independent backup. |
| **Save to SD** | A KEF-encrypted mnemonic file under `kern/mnemonics/` on the card. Keep the card and the encryption key separately, and retain a second independent offline copy. |

When you save an encrypted backup, Kern asks **Use fingerprint … as backup ID?**. The suggested ID is the fingerprint of the key loaded at that moment. Because no passphrase is applied yet, it matches the fingerprint Kern shows when the backup is loaded later. The backup ID is stored unencrypted in the file header and, for flash and SD, in the file name. If you would rather not reveal the fingerprint, decline the suggestion and enter a custom ID. Record the ID you used.

4. If your test wallet uses a BIP39 passphrase, apply it now from wallet settings → **Passphrase**. The fingerprint shown on the home screen changes to the passphrase wallet's fingerprint.
5. Record the final fingerprint and a testnet receive address for the account and address type you use. You will compare against these after restoring.

Do not photograph unencrypted words or seed QR codes, scan them with an internet-connected phone, or upload them. Treat the KEF encryption key, the wallet's optional BIP39 passphrase, and the device PIN as separate secrets. The backup contains the mnemonic, not the passphrase. Record the passphrase separately if you use one; a different or missing passphrase produces a valid but different wallet.

## What erases a flash backup

Mnemonic and descriptor backups saved to flash stay on the device until one of these erases them:

- **PIN Wipe Threshold** (Settings → Security → PIN Settings → **Wipe Threshold**): after that many wrong PIN attempts, the device wipes all stored data, flash backups included.
- **Wipe Flash** at the bottom of the storage browser, shown when you load **From Flash**.
- `esptool --chip esp32p4 erase-flash` from a computer.

A normal reflash or an SD card firmware update keeps stored data (see the note under "Flashing Pre-releases" in the [README](../README.md#flashing-pre-releases)). Practice restoring from an independent copy before relying on any flash backup, and never erase the only device that holds one.

## Restore and verify

Keep the original backup and practice with a spare device or a disposable session.

1. From the start screen, open **Load Mnemonic** and select the source:
   - **From Manual Input**: choose **12 Words** or **24 Words** and enter the words in order. **Input as Numbers** is also available for a backup recorded as word numbers.
   - **From QR Code**: scan the seed QR with Kern's camera. An encrypted QR prompts for the KEF encryption key.
   - **From Flash** or **From SD Card**: select the backup by its ID and enter its KEF encryption key. For **From SD Card**, insert the card before opening the menu.
2. Check the fingerprint:
   - With **From Manual Input**, the **Mnemonic** screen lists the words and the fingerprint. Review both, then press **Load**.
   - With **From QR Code**, **From Flash**, or **From SD Card**, there is no review screen. Kern shows the fingerprint for about one second and then loads the key on its own. Watch for it and compare it with the backup ID if you used the suggested one.

   In both cases this is the fingerprint of the mnemonic **without** a BIP39 passphrase.
3. If the original wallet used a passphrase, apply exactly the same one from wallet settings → **Passphrase**. Confirm **Network** is **Testnet**.
4. Compare the final fingerprint and the previously recorded receive address, using the same account, address type or descriptor, and address index. If they differ, check the mnemonic, passphrase, network, and wallet configuration before using the restored wallet. A successful decryption or a matching fingerprint alone is not a complete recovery check.

## Back up the wallet descriptor

A mnemonic restores the signer's key, not a multisig or miniscript policy. Without the descriptor (the cosigners' public keys, the threshold and the derivation paths) you cannot rebuild the wallet, even with every mnemonic. This is where multisig and miniscript recovery most often fails.

When you load a descriptor and choose **Register**, Kern writes a BIP138 backup of it to the device's flash only. Like **Save to Flash** for a mnemonic, it is lost with the device or a wipe. Make an independent copy as well.

### Save a descriptor

1. Load the key (and passphrase, if used) that belongs to the wallet.
2. Open wallet settings → **Descriptors** → **Session Descriptors** and select the descriptor.
3. Choose **Save to SD Card**, then pick a format:
   - **Encrypted (BIP138)**: opens only on a Kern with a key from that descriptor loaded. No separate password to keep.
   - **Encrypted with custom key (KEF)**: opens with an encryption key you choose. Keep the key separately from the card.
   - **Plaintext**: an unencrypted descriptor. It reveals the wallet's public keys and so its whole transaction history, but most coordinators can import it.
4. Confirm or change the suggested backup ID. The file is written under `kern/descriptors/` on the card.

**Export QR Code** in the same menu shows the descriptor as a QR code, which you can scan into a coordinator or keep as a printed copy. Keep at least one copy of the descriptor that does not depend on a Kern device, such as a plaintext copy or the coordinator's own wallet backup, in more than one place.

### Load a descriptor back

1. Load the key, and apply the same passphrase if the wallet uses one. Descriptors registered on this device for that key reload from flash automatically.
2. Otherwise, open wallet settings → **Descriptors** → **Load Descriptor** (or **Load Other Descriptor**) and choose **From QR Code**, **From Flash**, or **From SD Card**.
   - A BIP138 file opens with the loaded key. If the key is not part of the descriptor, Kern reports that the backup is not addressed to the loaded key.
   - A KEF file prompts for its encryption key.
3. Review the descriptor details Kern shows, then choose **Keep for this session only** or **Register** to also store it on this device's flash.
4. Compare a known receive address for that policy with the one you recorded. Confirm that enough of the other cosigners are still available to sign before treating recovery as complete. A descriptor backup never contains the other cosigners' private keys.
