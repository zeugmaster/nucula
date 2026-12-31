#pragma once

#include <string>

// Terminal mode: nucula as the NFC reader of a macadamia till, over Bluetooth.
//
// The mode is chosen at boot because RAM cannot hold Wi-Fi, the wallet and
// Bluetooth together. In terminal mode neither Wi-Fi nor the wallet store
// runs, so nothing here may touch wallet_store_*; funds stay in NVS.
//
// Wire format (both directions): 16-bit big-endian length, then one JSON
// object. The till writes to RX and nucula notifies on TX. Both need an
// authenticated, bonded link.
//   till -> nucula: hello, charge{sale,label,request}, finish{sale,paid}, ack{id}
//   nucula -> till: hello{v,version,nfc,sale}, state{sale,state}, token{id,sale,token}
// `id` is the hex SHA-256 of the token.

// Saved mode, read from NVS once per boot.
bool ble_terminal_mode();

// Start Bluetooth and the terminal worker. Call only in terminal mode.
bool ble_start();

// The `ble` console command, available in both modes.
void ble_register_command();

// Home screen of terminal mode.
void ble_show_home();

// Persist a tapped token until the till acknowledges it. False means it is
// NOT stored, and the payer must be told so.
bool ble_outbox_store(const std::string &sale, const std::string &token);

// Tell the till how the tap is going ("waiting", "active", "received", "error").
void ble_notify_nfc(const char *state);
