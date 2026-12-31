# nucula

Nucula is the firmware for [Nucula Board](https://github.com/zeugmaster/nucula-board).
It runs on the ESP32-C3 and provides a Cashu wallet, NFC, and a USB serial console.

## Build and flash

Use ESP-IDF 5.5.1 with its environment activated.

For normal setup, open [nucula.dev/setup](https://nucula.dev/setup) in desktop
Chrome or Edge, connect a USB-C data cable, and select the Espressif USB serial
port. The site installs firmware, saves Wi-Fi credentials over USB, and provides
the same serial console. Save Wi-Fi settings and restart; the page reconnects automatically to check
the network connection. Use a 2.4 GHz personal or open network.

Public firmware builds contain no compiled-in credentials. `main/wifi_config.h`
is no longer included. Wi-Fi settings saved by older firmware's Wi-Fi driver are
migrated automatically; subsequent settings are stored in the `web_wifi` NVS
namespace and applied at the next boot. Wallet storage is separate. On an NVS
initialization error, the firmware preserves storage and stops wallet startup
instead of automatically erasing it.

For firmware development:

```sh
git submodule update --init --recursive
```

```sh
idf.py build
idf.py -p /dev/cu.usbmodem101 flash monitor
```

Replace the port as needed. Exit the monitor with `Ctrl+]`.
Use `help` to list console commands and `status` to check the device.
Do not erase flash on a device holding funds: NVS stores the wallet seed and proofs.

## Rev-B hardware and keyset v3

This firmware targets Nucula v2 Rev B (ESP32-C3-MINI-1-H4X, 4 MB), with the
SSD1309 display enabled and DIO flash mode. The shared I²C bus uses GPIO4/5;
NFC IRQ/VEN use GPIO6/7; display power/reset use GPIO3/10. The keyboard may be
absent. Preserve the existing partition table and wallet NVS when updating.

The NFC task reserves its 24 KiB stack at startup. For an existing `sdkconfig`,
match the Wi-Fi settings in `sdkconfig.defaults` before rebuilding. Set
`CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=6` and disable `CONFIG_ESP_WIFI_IRAM_OPT`
and `CONFIG_ESP_WIFI_RX_IRAM_OPT`. This trades peak Wi-Fi throughput for RAM.

With the USB console disconnected and no reader nearby, run
`python scripts/test-nfc.py PORT` in the ESP-IDF environment on an idle Rev B.
It starts and cancels 1 sat requests and checks that a second request is rejected.

Keyset v3 supports BLS verification and NutRoot signatures for mint, receive,
swap and melt, alongside legacy keysets. Interrupted transactions retain a
recovery journal; `recover` retries recovery and `stickup <mint_idx>` exports
one mint. See [keyset v3 compatibility and validation](docs/keyset-v3.md) for
protocol scope, recovery limits and reproducible tests.

Do not flash this display-enabled build onto the original Rev-A display wiring.
The earlier headless image is recorded in [docs/rev-a-firmware.json](docs/rev-a-firmware.json).

## USB setup protocol

`web_setup.cpp` implements protocol 1 on the existing USB serial console.
Requests are one line, for example `web {"id":"1","op":"info"}`. Replies are
JSON prefixed with `@NUCULA `, with the same `id` and an `ok` boolean. Operations:

- `info`: board, protocol, firmware version, storage availability, configured
  network name, Wi-Fi connection/IP and whether a restart is required. No password.
- `wifi.set`: `ssid_hex` and `password_hex`, lowercase hex encoding of UTF-8 bytes.
  SSID: 1–32 bytes; password: 8–63 bytes or empty for an open network. Control
  characters are rejected. A successful reply means settings are committed to NVS,
  not that the network connection has succeeded. Restart to apply them.
- `reboot`: acknowledge, then restart after allowing the USB response to drain.

Console echo stops at the `web ` prefix, before any credentials arrive. The
command buffer is cleared after processing. Anyone with physical USB console
access can configure the board and use its wallet commands, as before.

Pushing a version tag builds and packages a draft GitHub Release. See
[the release guide](docs/releases.md) for publication and local packaging.
The website only performs application updates on a matching storage layout; a
first installation requires blank partition-table and NVS regions. Never publish
an older local firmware binary containing compiled Wi-Fi credentials.

## Terminal mode (Bluetooth)

In terminal mode the board is the NFC reader of a macadamia Point of Sale on an
iPad. The iPad sends the payment request, the customer taps the board, and
macadamia redeems the token. Wi-Fi and the wallet do not run in this mode, because
RAM cannot hold them next to Bluetooth; stored funds stay untouched.

The mode and the pairing are controlled from the console and survive power loss:

- `ble pair`: allow pairing for 2 minutes, switching to terminal mode if needed.
  In macadamia open Point of Sale, tap the terminal button, then Pair Terminal, and
  enter the code shown on the display and console. Keep the console open meanwhile:
  reopening the USB port can restart the board and close the window.
- `ble on` / `ble off`: switch between terminal and wallet mode; restarts.
- `ble status`, `ble forget` (delete the pairing, for example to use another iPad).
- `ble outbox`: print payments the iPad has not collected, to recover them by hand.

A tapped token is saved to flash before the payer's phone sees success, and is
deleted only after the iPad confirms that it is stored. The messages are listed in
`main/ble.hpp`. `CONFIG_NUCULA_TEST_TAP` simulates taps for hardware tests; never
release a build with it.

## Automated releases

See [the firmware release guide](docs/releases.md) for tag-driven builds, draft
releases, hardware acceptance, and publication to the website’s version picker.
