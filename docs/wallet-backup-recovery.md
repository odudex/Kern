# Wallet backup and recovery

> **Testnet only for this walkthrough.** Kern is unaudited research firmware.
> Secure boot is not enabled by default. Use a disposable testnet wallet and
> never enter a production wallet's recovery material while following this guide.

## Create and back up a test wallet

1. From the start screen, select **New Mnemonic**, then follow one of the
   on-device paths: **From Dice Rolls**, **From Words**, or **From Camera**.
   If you already have a disposable mnemonic, use **Load Mnemonic** instead.
2. With the key loaded, open the wallet settings and set **Network** to
   **Testnet**. If your test wallet uses a BIP39 **Passphrase**, apply it here.
   Record the resulting fingerprint and a testnet receive address for the
   account and address type you use. Use these only for the offline recovery
   check below.
3. On the home screen, open **Back Up** and choose a backup method:

| Option | What it saves or displays |
| --- | --- |
| **Words** | The BIP39 words in order. Write them down privately and keep the copy offline. |
| **QR Code** | The **Plaintext**, **SeedQR**, and **Compact SeedQR** choices are unencrypted copies of the seed. **Encrypted** wraps the seed in Kern's KEF format and requires an encryption key to reopen it. |
| **Save to Flash** | An encrypted KEF mnemonic file on the device's internal storage. This is not an independent backup if the device is lost or its storage is erased. |
| **Save to SD** | An encrypted KEF mnemonic file under `kern/mnemonics/` on the card. Record the backup ID shown when it saves, keep the card and encryption key separately, and retain a second independent offline copy. |

Do not photograph unencrypted words or seed QR codes, scan them with an
internet-connected phone, or upload them. Treat the KEF encryption key, the
wallet's optional BIP39 passphrase, and the device PIN as separate. The backup
contains the mnemonic, not the wallet passphrase. Record the passphrase
separately if you use one; a different or missing passphrase can produce a valid
but different wallet.

## Restore and verify

Keep the original backup and practice with a spare device or a disposable
session. Do not factory-reset the only device that can read a flash backup.

1. From the start screen, open **Load Mnemonic** and select the source:
   - **From Manual Input**: choose **12 Words** or **24 Words** and enter
     the words in order. **Input as Numbers** is also available for a
     backup recorded as word numbers.
   - **From QR Code**: scan the seed QR with Kern's camera. An encrypted
     QR prompts for the KEF encryption key.
   - **From Flash** or **From SD Card**: select the encrypted backup by ID and
     enter its KEF encryption key on the signer. For **From SD Card**, insert
     the card containing the file before opening the menu.
2. Review the mnemonic confirmation screen. The fingerprint at this stage is
   for the mnemonic **without** a BIP39 passphrase. If the original wallet
   used a passphrase, apply exactly the same one in wallet settings after the
   mnemonic loads. Confirm **Network** is **Testnet**.
3. Compare the final fingerprint and the previously recorded receive address
   using the same account, address type or descriptor, and address index.
   If they differ, check the mnemonic, passphrase, network, and wallet
   configuration before using the restored wallet. A successful decryption or
   a matching fingerprint on its own is not a complete recovery check.

## Keep the wallet policy too

A mnemonic restores the signer's key, not the full multisig or miniscript
policy. Retain the wallet descriptor or equivalent coordinator configuration
separately, including the cosigners, threshold and derivation information.
Kern's registered descriptor backups use BIP138 on flash or SD; they are
distinct from KEF mnemonic backups and are opened with a key present in that
descriptor. Neither type of file gives a single signer the other cosigners'
private keys. After restoring the appropriate key, restore or reload the
descriptor and compare a known receive address using that policy. Verify that
the required cosigners remain available before treating recovery as complete.
