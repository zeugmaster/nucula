#pragma once

#include <cstdint>
#include <string>
#include "driver/i2c_master.h"

enum class NfcState {
    off,
    idle,
    waiting,
    active,
    redeeming,
    success,
    error,
};

// Bring up the PN7160 on the shared I2C bus. Returns false when the chip is
// absent or unresponsive; NFC commands are disabled then.
bool        nfc_init(i2c_master_bus_handle_t bus);
// Start a NUT-18 payment request for `amount` of `unit` (nullptr/"" means
// the wallet's default unit). Optional mint_url pins the request to a mint.
bool        nfc_request_start(int amount, const char *unit, const char *mint_url);
// Terminal mode: present the till's own payment request and hand the token to
// the outbox instead of redeeming it. Runs until stopped or paid.
bool        nfc_terminal_start(const std::string &sale, const std::string &label,
                               const std::string &request);
#if CONFIG_NUCULA_TEST_TAP
// Hardware tests: treat `token` as if a phone had just written it.
void        nfc_test_tap(const std::string &token);
#endif
// False if cancellation is still pending. The worker keeps the request slot until done.
bool        nfc_request_stop();
NfcState    nfc_state();
const char *nfc_status_str();

