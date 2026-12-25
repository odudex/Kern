<p align="center">
  <img src="branding/kern_logo_with_text_dark_bg.png" alt="Kern" width="400">
</p>

<p align="center">
  <a href="https://odudex.github.io/Kern/"><b>Website</b></a> ·
  <a href="https://odudex.github.io/Kern/flash/"><b>Web Flasher</b></a> ·
  <a href="https://t.me/kern_custody"><b>Telegram</b></a> ·
  <a href="ROADMAP.md"><b>Roadmap</b></a>
</p>

Kern is a research and development project exploring what new hardware can do for Bitcoin self-custody. It takes the form of an air-gapped signing device on the ESP32-P4: the chip has no radio, so keys are generated and used on hardware that physically cannot reach a network. Transactions cross the air gap as QR codes or over an SD card.

The goal is to raise the bar for what a self-custody signer can be: in reliability, security and user experience. Kern explores new silicon, new interfaces, and new backup and signing workflows, implements them, tests them and documents them in the open, so that what works here can be picked up by any project. Kern is a research platform and intends to stay one; it is not on a path to becoming a product.

It signs PSBTs for single-sig, multisig and miniscript policies on both native segwit and taproot, built on [libwally](https://github.com/ElementsProject/libwally-core/), the same core library used by Blockstream Jade.

<p align="center">
  <a href="https://odudex.github.io/Kern/#screens"><img src="https://odudex.github.io/Kern/screens/wave_5/psbt-review.png" alt="Transaction review on the 5-inch board: a flow diagram from inputs to outputs, then the self-transfer, change, spends and fee" width="300"></a>
  <br>
  <sub>A testnet transaction under review, rendered by the simulator from the current <code>master</code>. <a href="https://odudex.github.io/Kern/#screens">More screenshots</a></sub>
</p>

> **Warning:** Kern is a research and development project, built for experimentation and testnet use. It has not been audited and secure boot is not enabled by default; builds are unvetted development snapshots. Any mainnet use is entirely at your own risk. The project makes no security guarantees.

## Hardware

Kern supports five Waveshare ESP32-P4 boards, one Elecrow CrowPanel board, one Guition board, and the display-less Waveshare ESP32-P4-Pico paired with a Waveshare DSI display:

| Board | Display | Touch | Camera |
|-------|---------|-------|--------|
| [ESP32-P4-WiFi6-Touch-LCD-4B](https://www.waveshare.com/esp32-p4-wifi6-touch-lcd-4b.htm) (`wave_4b`) | 720x720 MIPI DSI | GT911 | sold separately, OV5647 with autofocus recommended |
| [ESP32-P4-WiFi6-Touch-LCD-3.5](https://www.waveshare.com/esp32-p4-wifi6-touch-lcd-3.5.htm) (`wave_35`) | 320x480 SPI | FT5x06 | OV5647, included |
| [ESP32-P4-WiFi6-Touch-LCD-5](https://www.waveshare.com/esp32-p4-wifi6-touch-lcd-5.htm) (`wave_5`) | 720x1280 MIPI DSI | GT911 | OV5647, included |
| [ESP32-P4-WiFi6-Touch-LCD-4.3](https://www.waveshare.com/esp32-p4-wifi6-touch-lcd-4.3.htm) (`wave_43`) | 480x800 MIPI DSI | GT911 | OV5647, included |
| [ESP32-P4-WiFi6-Touch-LCD-7B](https://www.waveshare.com/esp32-p4-wifi6-touch-lcd-7b.htm) (`wave_7b`) | 1024x600 MIPI DSI | GT911 | OV5647, sold separately |
| [CrowPanel Advanced 10.1" ESP32-P4](https://github.com/Elecrow-RD/CrowPanel-Advanced-10.1inch-ESP32-P4-HMI-AI-Display-1024x600-IPS-Touch-Screen) and 7" siblings (`crowpanel`) | 1024x600 MIPI DSI | GT911 | SC2336, included |
| [ESP32-P4-Pico](https://www.waveshare.com/esp32-p4-pico.htm) (`p4_pico`) with a [5-DSI-TOUCH-A](https://www.waveshare.com/wiki/5-DSI-TOUCH-A) | 720x1280 MIPI DSI, sold separately | GT911, on the display | sold separately, OV5647 |
| [Guition JC4880P443C_I_W](https://github.com/guitionofficial/P4-series) (`guition_43`) | 480x800 MIPI DSI | GT911 | OV02C10, included |

ESP32-P4 does not contain radio (WiFi, BLE), but the Touch-LCD, CrowPanel and Guition boards have a radio in a secondary chip (ESP32-C6 mini). The ESP32-P4-Pico has no radio chip at all; it is the first radio-less target. It drives Waveshare's 5-DSI-TOUCH-A, the same HX8394 panel as the ESP32-P4-WiFi6-Touch-LCD-5, over the 22-pin cable included with the display; the display also needs 5 V from the Pico's header.

A MIPI CSI camera module is required for all boards. Kern ships drivers for the OV5647 and SC2336 sensors and probes for whichever one is attached at boot, so either sensor works on any board. The 4B is the one board sold without a camera: pair it with an OV5647 module carrying a DW9714 voice coil motor, which is the only combination that gets autofocus. The Guition board is the exception to the shared drivers: its OV02C10 has a driver of its own, and its image carries only that one. Its camera ships facing the front and has to be turned to face the back; Kern flips the picture to match.

### Enclosures

3D-printable enclosures for several of these boards live in their own repository, [P4Enclosures](https://github.com/odudex/P4Enclosures), with one folder per board named after its Kern target. The FreeCAD designs that used to be in this repository's `enclosures/` folder are kept there under `FreeCAD_legacy/`.

## Prerequisites

Kern targets [ESP-IDF v6.1.1](https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32p4/get-started/index.html). Install it for the `esp32p4` target:

```bash
git clone --depth 1 --recurse-submodules --shallow-submodules -b v6.1.1 https://github.com/espressif/esp-idf.git ~/esp/esp-idf
~/esp/esp-idf/install.sh esp32p4
. ~/esp/esp-idf/export.sh
```

For formatting, host tests, and the desktop simulator, Nix users can enter the development shell:

```bash
nix develop
```

The Nix shell intentionally provides host tools only. Firmware builds still require the separate ESP-IDF v6.1.1 installation above; `just build` uses an existing `IDF_PATH` or falls back to `~/esp/esp-idf`.

## Build

### Cloning the Repository

This project uses git submodules. You have two options:

#### Option 1: Clone with submodules (Recommended)

When cloning the project for the first time, make sure to clone it recursively to include all submodules:

```bash
git clone --recursive https://github.com/odudex/Kern.git
```

#### Option 2: Initialize submodules after cloning

If you've already cloned the repository without the `--recursive` flag, you can initialize and update the submodules with:

```bash
git submodule update --init --recursive
```

### Building the Project

Build with [just](https://github.com/casey/just) (recommended) or `idf.py` directly. All `just` commands accept a board parameter, one of `wave_4b` (default), `wave_35`, `wave_5`, `wave_43`, `crowpanel`, `wave_7b`, `p4_pico`, or `guition_43`:

```bash
just build              # Build for wave_4b (default)
just build wave_35      # Build for wave_35
just build wave_5       # Build for wave_5
just build wave_43      # Build for wave_43
just build p4_pico      # Build for the ESP32-P4-Pico + 5-DSI-TOUCH-A
just build guition_43   # Build for the Guition JC4880P443C_I_W
just build crowpanel    # Build for CrowPanel 7" / 10.1"
just build wave_7b      # Build for wave_7b
just flash wave_5       # Flash for wave_5
just monitor            # Serial monitor
just clean              # Wipe all build_<board> dirs + sdkconfig
```

ESP32-P4 chip revision v3.x needs its own image: ESP-IDF builds for either v0.x/v1.x or v3.x silicon, never both. Append `_v3` to any board (`just build wave_43_v3`, `just flash wave_43_v3`) to build with the `sdkconfig.rev3` overlay into `build_<board>_v3/`. The web flasher reads the chip revision on connect and picks the matching build.

Published releases are built by `scripts/release.sh`, which runs `just build-secure <board>` for every board, into `build_secure_<board>/`. That adds two overlays: `sdkconfig.release` (WARN-level logs, a silent reboot on panic instead of a register and stack dump, silent assertions) and `sdkconfig.secure` (a bootloader that verifies the app, the Secure Boot menu, anti-rollback). The release zip carries the frozen bootloader from `kern_secure_boot/bootloaders/`, not the one that build produces. `just build-release <board>` applies only the release overlay and keeps a plain bootloader, to reproduce release logging and panic behaviour on a development board; `just build` is the development configuration.

Or using `idf.py` directly:

```bash
# wave_4b
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.wave_4b' build

# wave_35
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.wave_35' build

# wave_5
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.wave_5' build

# wave_43
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.wave_43' build

# p4_pico
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.p4_pico' build

# guition_43
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.guition_43' build

# crowpanel (7" / 10.1")
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.crowpanel' build

# wave_7b
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.defaults.wave_7b' build
```

> **Note:** `just` builds each board into its own `build_<board>/` directory, so switching boards needs no clean. The raw `idf.py` commands above share the default `build/` directory and `sdkconfig`: run `idf.py fullclean && rm sdkconfig` when switching boards that way.

> **Note:** The first build auto-generates `dev_signing_key.pem` (gitignored) and every build is signed with it. This is required to boot: the firmware refuses to run unsigned images. This key is a per-clone development key that carries no trust and never leaves your machine. Official releases are signed offline with the project's release key instead, so a self-built device only accepts SD-card updates built from the same clone; flash releases over USB.

### Desktop Simulator

The simulator renders the full LVGL UI in an SDL2 window, matching each board's resolution:

```bash
just sim                # Run simulator as wave_4b (720x720) with webcam (V4L2)
just sim wave_35        # Run simulator as wave_35 (320x480)
just sim wave_5         # Run simulator as wave_5 (720x1280)
just sim wave_43        # Run simulator as wave_43 (480x800)
just sim p4_pico        # Run simulator as p4_pico (720x1280)
just sim guition_43     # Run simulator as guition_43 (480x800)
just sim crowpanel      # Run simulator as crowpanel (1024x600)
just sim wave_7b        # Run simulator as wave_7b (1024x600)
just sim-build wave_35  # Build only
just sim-clean          # Remove simulator build artifacts
just sim-reset          # Wipe simulator data (factory reset)
just sim-qr IMG         # Run with a QR image
just sim-no-cam         # Run without camera
just sim-screenshots    # Render UI screenshots into site/screens
```

Switching simulator boards also requires `just sim-clean` first. See [simulator/README.md](simulator/README.md) for details.

### Web Emulator

The same interface can run in a desktop browser. Build it with the Emscripten SDK, then serve `web_emulator/`:

```bash
./web_emulator/build.sh
python3 web_emulator/serve.py
```

Open http://127.0.0.1:8080/ . `web_emulator/generated/` is produced by the build and is not committed. The `/data` folder is stored in the browser. Preloaded Parameters chooses the panel resolution. ASCII files can be edited beside the picture. A `.nvs` file opens as a table of keys. The browser camera is forwarded to Kern while a scan or camera screen is open. See [web_emulator/README.md](web_emulator/README.md). This mode is for development. Do not type a real seed into it.

### Full Clean

After updating ESP-IDF or switching branches with significant build changes, do a full clean to avoid stale artifacts:

```bash
idf.py fullclean
rm sdkconfig
idf.py set-target esp32p4
idf.py build
```

### Build Options

#### Enable/disable Auto-focus

To enable camera auto-focus, enable camera focus motor on menuconfig:

```
CONFIG_CAM_MOTOR_DW9714=y
CONFIG_CAMERA_OV5647_ENABLE_MOTOR_BY_GPIO0=y
```

## Web Flasher

The easiest way to flash Kern is the browser-based flasher, which requires no local toolchain. It works in **Google Chrome** or **Microsoft Edge** (version 89+) via the Web Serial API.

**Live flasher:** https://odudex.github.io/Kern/flash/

The flasher offers two modes:
- **Latest CI Build**: fetches firmware built by the most recent `master` push directly from the site and flashes it to the selected board.
- **Custom ZIP Bundle**: accepts a `firmware-<board>.zip` artifact downloaded from the [Actions tab](../../actions) to flash any PR or older build.

> **Warning:** CI builds are unvetted development snapshots from a research project. Secure boot is not enabled. Flash them for experimentation and testnet use; any mainnet use is entirely at your own risk.

> **Note:** The project site and flasher are deployed automatically on every successful push to `master`, from `site/` in this repository. To enable it for your fork, go to **Settings → Pages** and set the source to **GitHub Actions**. To preview the site locally, run `just site` and open http://localhost:8000. Web Serial works on localhost, so you can flash a real board from the local copy.

## Flashing CI Build Artifacts

Every pull request and push to `master` produces a firmware artifact for each supported board via the **Test All Builds** workflow. These builds are useful for testing unreleased changes without setting up a local toolchain.

### Requirements

- Python 3
- USB cable connected to the board

### Steps

1. Open the **Actions** tab of the repository on GitHub and select the workflow run you want.

2. Scroll to the **Artifacts** section at the bottom of the run summary and download the zip for your board (e.g. `firmware-wave_4b`).

3. Unzip the package:

   ```bash
   unzip firmware-wave_4b.zip -d firmware-wave_4b
   cd firmware-wave_4b
   ```

   The zip contains, among other files:
   - `bootloader.bin`: bootloader
   - `partition-table.bin`: partition table
   - `ota_data_initial.bin`: OTA data partition
   - `kern.bin`: application firmware
   - `flasher_args.json` / `flash_args`: pre-computed flash offsets

4. Create a Python virtual environment and install esptool:

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install esptool
   ```

5. Flash using the pre-computed offsets from `flash_args`:

   ```bash
   esptool --chip esp32p4 --baud 460800 write-flash $(cat flash_args)
   ```

   > **Note:** Artifacts built before September 2026 ship a `flash_args` that still points at the `bootloader/` and `partition_table/` build subdirectories, which the flat zip does not contain. For those, pass the offsets explicitly:
   >
   > ```bash
   > esptool --chip esp32p4 --baud 460800 write-flash --flash-mode dio --flash-freq 80m --flash-size keep 0x2000 bootloader.bin 0x10000 partition-table.bin 0x1e000 ota_data_initial.bin 0x20000 kern.bin
   > ```

## Flashing Pre-releases

Pre-release firmware is provided **for research and testing purposes only**. Any mainnet use is entirely at your own risk.

### Supported Devices

| Device | Board | Display |
|--------|-------|---------|
| `wave_4b` | Waveshare ESP32-P4-WiFi6-Touch-LCD-4B | 720x720 MIPI DSI |
| `wave_35` | Waveshare ESP32-P4-WiFi6-Touch-LCD-3.5 | 320x480 SPI |
| `wave_5` | Waveshare ESP32-P4-WiFi6-Touch-LCD-5 | 720x1280 MIPI DSI |
| `wave_43` | Waveshare ESP32-P4-WiFi6-Touch-LCD-4.3 | 480x800 MIPI DSI |
| `crowpanel` | CrowPanel Advanced 7" / 10.1" ESP32-P4 | 1024x600 MIPI DSI |
| `wave_7b` | Waveshare ESP32-P4-WiFi6-Touch-LCD-7B | 1024x600 MIPI DSI |
| `p4_pico` | Waveshare ESP32-P4-Pico + 5-DSI-TOUCH-A | 720x1280 MIPI DSI |
| `guition_43` | Guition JC4880P443C_I_W | 480x800 MIPI DSI |

### Requirements

- Python 3
- USB cable connected to the board

### Steps

1. Download the zip for your device from the [Releases](https://github.com/odudex/Kern/releases) page (e.g. `kern-wave_4b-v0.0.3.zip`). Boards with ESP32-P4 chip revision v3.x need the `_v3` zip (e.g. `kern-wave_4b_v3-v0.0.3.zip`); esptool prints the revision when it connects, as in `Chip type: ESP32-P4 (revision v3.2)`. Download `SHA256SUMS` and its signature from the same release and [verify the zip](#verifying-a-release) before flashing.

2. Unzip the package:

```bash
unzip kern-wave_4b-v0.0.3.zip
```

The zip contains:
- `bootloader.bin`: bootloader
- `partition-table.bin`: partition table
- `firmware-signed.bin`: application firmware (signed; also the file for SD-card updates)
- `kern-v0.0.3.hex`: single-file image (all of the above, Intel HEX)

3. Create a Python virtual environment and install esptool:

```bash
python3 -m venv venv
source venv/bin/activate
pip install esptool
```

4. Flash the single-file image:

```bash
esptool --chip esp32p4 --baud 460800 write-flash 0x0 kern-v0.0.3.hex
```

> **Note:** The `.hex` image is sparse: it writes only the regions it contains, so the NVS partition (PIN, settings) and stored data survive reflashing. For a factory-clean install, erase everything first: `esptool --chip esp32p4 erase-flash`, then flash the image.

### Verifying a Release

Each release carries `SHA256SUMS`, the checksums of its zips, and `SHA256SUMS.asc`, a GPG signature over that file (`SHA256SUMS.sig` in releases up to v0.0.21). The signing key is published at https://github.com/odudex.gpg, with the fingerprint:

```
CD48 298A 386C E34F 3A9F  EE3E B9AA 47C3 E81D D14C
```

Next to the zip and the two checksum files, run:

```bash
curl -fsSL https://github.com/odudex.gpg | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

`gpg --verify` must report a good signature and print the fingerprint above; its warning that the key is not certified is expected for a key you have not signed yourself. `sha256sum` must report `OK` for the zip you downloaded. The same key signs `kern_secure_boot/SHA256SUMS`, which covers the secure boot public keys and the frozen bootloaders.

### Updating via SD card

A device already running signed firmware updates without any computer: copy `firmware-signed.bin` from the zip (the `_v3` zip on v3.x chips) onto a SD card, insert it, and go to **Settings → Firmware Update**. The device verifies the signature and the chip revision before installing and keeps the previous firmware as an automatic fallback.

## Community

Development chat, testing reports and questions happen in the Telegram group: [t.me/kern_custody](https://t.me/kern_custody).

Bug reports and pull requests are welcome on [GitHub](https://github.com/odudex/Kern/issues).

## References

Kern is strongly inspired by [Krux](https://github.com/selfcustody/krux), sharing similar but simplified UI elements and flow.

[Blockstream Jade](https://github.com/Blockstream/Jade) was a strong inspiration for the decision to use C language for efficient use of the hardware. Additionally, Kern uses the same core library Jade does, [libwally](https://github.com/ElementsProject/libwally-core/), is shared with Jade.

The simplicity and UI polish of [SeedSigner](https://github.com/SeedSigner/seedsigner) and the security focus of the pioneering [Specter-DIY](https://github.com/cryptoadvance/specter-diy) were also strong inspirations.

## [Roadmap](ROADMAP.md)

## [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
