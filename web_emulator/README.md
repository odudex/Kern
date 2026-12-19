# Kern Web Emulator

The page in this directory runs the Kern interface in a desktop browser. It is a development emulator. Do not type a real seed into it.

## Build

Install the [Emscripten SDK](https://emscripten.org/docs/getting_started/downloads.html), then from the repository root:

```bash
./web_emulator/build.sh
```

That builds every distinct panel resolution in `boards.json`. Pass a board name to build only that size:

```bash
./web_emulator/build.sh wave_43
```

The default resolution is 720×720. The script writes `web_emulator/generated/<width>x<height>/kern.js` and `kern.wasm`. Those files are generated and are not committed. The HTML, JavaScript, and licenses in this directory are committed.

`web_emulator/build/` holds the CMake tree, including the fetched Mbed TLS and LVGL sources.

## Run

```bash
python3 web_emulator/serve.py
```

Open http://127.0.0.1:8080/ . The server sends the cross-origin headers the WebAssembly threads need. A plain `python3 -m http.server` is not enough.

After changing C sources, run `./web_emulator/build.sh` again and reload the page.

Preloaded Parameters chooses the resolution. Save and Reload stores that choice in this browser and starts the matching build.

## Storage

The Data panel browses `/data`. SD card files are in `/data/sdcard`, flash files are in `/data/spiffs`, and settings are in `/data/nvs`. Those three folders cannot be deleted. Files added beside the picture, and files Kern writes, stay in this browser. Factory Reset empties `/data`, recreates the default folders, and reloads the emulator. An ASCII file opens in the editor under the list. A `.nvs` file opens as a table of key, type, and value. Blob values are shown as hex. Save Changes writes the file and reloads the emulator so Kern reads the new namespace. Cancel discards the table edits. Any other binary file downloads.

When Kern opens Scan or another camera screen, the page asks for the browser camera and forwards those frames to the emulated device.
