#include "nfc.hpp"
#include "console.h"
#include "task_config.h"
#include "ndef.hpp"
#include "cashu.hpp"
#include "cashu_json.hpp"
#include "cashu_cbor.hpp"
#include "keyset.hpp"
#include "wallet.hpp"
#include "wallet_store.hpp"
#include "unit.hpp"
#include "ui.h"
#include "wifi.h"
#include "ble.hpp"
#include "http.h"

#include <cstring>
#include <string>
#include <atomic>
#include <esp_log.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#include "nci.h"

#define TAG "nfc"

#define PAYMENT_TIMEOUT_MS 120000

static nci_context_t s_nci;
static std::atomic<NfcState> s_state{NfcState::off};
static std::atomic<bool> s_stop_flag{false};
// One slot shared by the console and keypad. NCI uses task notifications for IRQs.
static SemaphoreHandle_t s_idle;
static SemaphoreHandle_t s_request_ready;

// -------------------------------------------------------------------------
// Token redemption
// -------------------------------------------------------------------------

// Returns:
//   1  on online success (swapped immediately)
//   0  on offline success (stashed for later drain)
//  -1  on failure
// `expected_unit` is what our NUT-18 request asked for — a different unit
// is accepted (receive() enforces internal consistency) but logged.
// `desc`/`desc_len` receive the formatted received amount for the display.
static int redeem_or_stash_token(const std::string &token_str,
                                 const char *expected_unit,
                                 char *desc, size_t desc_len)
{
    // Hold the store for the whole redeem/stash: the wallet pointer must
    // stay valid across the swap, and stickup/mint-remove must not
    // interleave with an in-flight redemption.
    wallet_store_guard guard;

    cashu::Token token;
    if (!cashu::deserialize_token(token_str.c_str(), token)) {
        ESP_LOGE(TAG, "token decode failed");
        return -1;
    }

    long long input_total = cashu::proofs_sum(token.proofs);
    char amt[32];
    cashu::format_amount(amt, sizeof(amt), input_total, token.unit.c_str());
    ESP_LOGI(TAG, "token: %s, %d proofs from %s",
             amt, (int)token.proofs.size(), token.mint.c_str());
    if (desc && desc_len)
        snprintf(desc, desc_len, "%s", amt);

    if (expected_unit && expected_unit[0] && token.unit != expected_unit)
        ESP_LOGW(TAG, "payer sent %s, request asked for %s — accepting",
                 token.unit.c_str(), expected_unit);

    if (!wifi_is_connected()) {
        // Offline: only accept a token from a mint we already hold keysets
        // for. Verifying the proofs requires that mint's public keys (DLEQ
        // for secp, the pairing check for v3); without them a forged token
        // is indistinguishable from real ecash, and there is no online swap
        // to fall back on. Refuse — and do NOT create a new mint slot for an
        // unknown mint.
        cashu::Wallet *w = wallet_store_find(token.mint.c_str());
        if (!w || w->keysets().empty()) {
            ESP_LOGE(TAG, "offline: refusing token from unknown mint %s "
                          "(no keysets, cannot verify proofs)",
                     token.mint.c_str());
            return -1;
        }
        // Verify at TAP time, not just at drain: v3 proofs verify fully
        // offline against the cached keys (secp proofs verify a forwarded
        // DLEQ if present), so a forged token is rejected here instead of
        // being displayed as received and silently failing later.
        std::vector<cashu::Proof> inputs = token.proofs;
        for (auto &p : inputs) {
            bool amb = false;
            const cashu::Keyset *ks = cashu::resolve_keyset(w->keysets(), p.id, &amb);
            if (!ks || amb) {
                ESP_LOGE(TAG, "offline: %s keyset %.16s, refusing",
                         amb ? "ambiguous" : "unknown", p.id.c_str());
                return -1;
            }
            p.id = ks->id;
        }
        if (!w->verify_incoming_proofs(inputs, true)) {
            ESP_LOGE(TAG, "offline: proof verification failed, refusing token");
            return -1;
        }
        if (!w->stash_pending_token(token_str)) {
            ESP_LOGE(TAG, "pending: stash failed");
            return -1;
        }
        ESP_LOGI(TAG, "offline: stashed %s for later drain", amt);
        return 0;
    }

    cashu::Wallet *w = wallet_store_get_or_create(token.mint);
    if (!w) return -1;

    if (w->keysets().empty() || !w->active_keyset(token.unit)) {
        if (!w->load_keysets()) { ESP_LOGE(TAG, "keyset load failed"); return -1; }
    }

    std::vector<cashu::Proof> received;
    if (!w->receive(token, received)) { ESP_LOGE(TAG, "swap failed"); return -1; }

    cashu::format_amount(amt, sizeof(amt),
                         cashu::proofs_sum(received), token.unit.c_str());
    if (desc && desc_len)
        snprintf(desc, desc_len, "%s", amt);
    ESP_LOGI(TAG, "redeemed %s (%d proofs)", amt, (int)received.size());
    return 1;
}

// -------------------------------------------------------------------------
// NDEF write callback
// -------------------------------------------------------------------------

// Single-task hand-off: on_ndef_written runs synchronously inside
// ndef_handle_apdu on the nfc task itself, so no synchronization is
// needed — the flag is only ever read after the call that may set it.
static struct {
    bool received;
    std::string token;
} s_rx;

struct NfcRequestParams {
    int amount = 0;
    std::string unit;
    std::string mint_url;
    // Terminal mode only: the till's sale, the price to show, and its request.
    std::string sale;
    std::string label;
    std::string request;
};

static NfcRequestParams s_request;

// Runs before the reader sees the final write succeed, so a terminal token
// is on flash before the payer considers it spent.
static bool accept_token(std::string token)
{
    if (!s_request.sale.empty()) {
        cashu::Token parsed;
        if (!cashu::deserialize_token(token.c_str(), parsed)) {
            ESP_LOGW(TAG, "refusing an unreadable token");
            return false;
        }
        if (!ble_outbox_store(s_request.sale, token))
            return false;
    }
    s_rx.token = std::move(token);
    s_rx.received = true;
    return true;
}

static bool on_ndef_written(const uint8_t *data, size_t len)
{
    ESP_LOGI(TAG, "NDEF written (%d bytes)", (int)len);

    std::string text;
    if (!ndef_parse_message(data, len, text)) {
        ESP_LOGW(TAG, "NDEF parse failed");
        return false;
    }

    std::string token = ndef_extract_cashu_token(text);
    if (token.empty()) {
        ESP_LOGW(TAG, "no cashu token in: %.60s", text.c_str());
        return false;
    }

    ESP_LOGI(TAG, "cashu token (%d chars)", (int)token.size());
    return accept_token(std::move(token));
}

#if CONFIG_NUCULA_TEST_TAP
static std::string s_test_token;
static std::atomic<bool> s_test_tap{false};
void nfc_test_tap(const std::string &token)
{
    s_test_token = token;
    s_test_tap.store(true);
}
#endif

// -------------------------------------------------------------------------
// NFC task
// -------------------------------------------------------------------------

static void run_request(const NfcRequestParams &params)
{
    const bool terminal = !params.sale.empty();
    // Build payment request and load into NDEF layer. NUT-18: `u` MUST be
    // set when an amount is set.
    cashu::PaymentRequest req;
    req.amount     = params.amount;
    req.unit       = params.unit;
    req.single_use = true;
    if (!params.mint_url.empty())
        req.mints = std::vector<std::string>{params.mint_url};

    // Offline-receive: ask the sender to lock the proofs to our P2PK pubkey
    // so we can swap them once WiFi returns. Online we skip the lock for
    // privacy (single static key would link receives).
    if (!terminal && !wifi_is_connected() && cashu::Wallet::ensure_p2pk_keypair(wallet_store_ctx())) {
        cashu::NUT10Option opt;
        opt.kind = "P2PK";
        opt.data = cashu::Wallet::p2pk_pubkey_hex();
        req.nut10 = std::move(opt);
        ESP_LOGI(TAG, "offline: requesting P2PK lock to %s",
                 cashu::Wallet::p2pk_pubkey_hex());
    }

    std::string creq = terminal ? params.request
                                : cashu::serialize_payment_request(req);
    ESP_LOGI(TAG, "creq: %s", creq.c_str());

    if (creq.empty() || !ndef_set_message(creq.c_str())) {
        ESP_LOGE(TAG, "payment request encode/NDEF failed");
        s_state.store(NfcState::error);
        ui_show_nfc_status("nfc error", "request too large");
        if (terminal) ble_notify_nfc("error");
        return;
    }

    ndef_set_receive_callback(on_ndef_written);
    s_state.store(NfcState::waiting);

    // Full radio responsiveness while a payment is in flight; restored on
    // every exit path below.
    wifi_set_low_latency(true);

    // Prime the TLS connection to the expected mint while the user is
    // still tapping: the post-tap swap then reuses it.
    if (wifi_is_connected()) {
        if (!params.mint_url.empty()) {
            http_prewarm(params.mint_url.c_str());
        } else if (wallet_store_try_lock(0)) {
            // A startup refresh may already be warming the connection.
            for (int i = 0; i < MAX_MINTS; i++) {
                auto *w = wallet_store_get(i);
                if (w) { http_prewarm(w->mint_url().c_str()); break; }
            }
            wallet_store_unlock();
        }
    }

    int64_t start = esp_timer_get_time();
    char amt_str[24];
    if (terminal)
        snprintf(amt_str, sizeof(amt_str), "%s", params.label.c_str());
    else
        cashu::format_amount(amt_str, sizeof(amt_str), params.amount,
                             params.unit.c_str());

    ui_show_nfc_status("tap to pay", amt_str);
    if (terminal) ble_notify_nfc("waiting");

    while (!s_stop_flag.load()) {
        // Timeout check; a terminal sale ends when the till says so.
        if (!terminal && (esp_timer_get_time() - start) > (int64_t)PAYMENT_TIMEOUT_MS * 1000) {
            ESP_LOGW(TAG, "payment timeout");
            s_state.store(NfcState::error);
            ui_show_nfc_status("nfc timeout", "");
            break;
        }

#if CONFIG_NUCULA_TEST_TAP
        if (s_test_tap.exchange(false) && !accept_token(s_test_token))
            console_notify("\r\ntest tap refused\r\n");
#endif
        if (terminal && s_rx.received) {
            s_state.store(NfcState::success);
            ui_show_nfc_status("received", "checking payment...");
            ble_notify_nfc("received");
            break;
        }

        // Poll IRQ with 100 ms window so we can also check stop flag / timeout
        if (!nci_poll_frame(&s_nci, 100)) continue;

        const uint8_t *frame = nci_frame(&s_nci);
        uint32_t frame_len = nci_frame_len(&s_nci);
        uint8_t mt  = frame[0];
        uint8_t oid = frame[1];

        // CORE_CONN_CREDITS_NTF — flow control, ignore
        if (mt == (NCI_MT_NTF | NCI_GID_CORE) &&
            oid == NCI_OID_CORE_CONN_CREDITS) continue;

        // Reader detected
        if (mt == (NCI_MT_NTF | NCI_GID_RF) &&
            oid == NCI_RF_INTF_ACTIVATED_NTF) {
            ESP_LOGI(TAG, "reader detected");
            s_state.store(NfcState::active);
            ndef_reset_receive();
            if (terminal) ble_notify_nfc("active");
            continue;
        }

        // Reader removed
        if (mt == (NCI_MT_NTF | NCI_GID_RF) && oid == NCI_RF_DEACTIVATE_NTF) {
            uint8_t dtype = frame_len > 3 ? frame[3] : 0xFF;
            ESP_LOGI(TAG, "reader removed (type=%d)", dtype);
            if (dtype != 3 && nci_restart_discovery(&s_nci) != ESP_OK)
                ESP_LOGW(TAG, "restart discovery failed");
            ndef_reset_receive();
            if (!s_rx.received) {
                s_state.store(NfcState::waiting);
                ui_show_nfc_status("tap to pay", amt_str);
                if (terminal) ble_notify_nfc("waiting");
            }
            continue;
        }

        // DATA packet (conn 0) — APDU from reader
        if (mt == NCI_MT_DATA && oid == 0x00) {
            uint8_t apdu_len = frame[2];
            static uint8_t rsp_buf[NCI_MAX_FRAME_SIZE];
            size_t rsp_len = 0;

            ndef_handle_apdu(&frame[3], apdu_len, rsp_buf, &rsp_len);
            if (nci_send_data(&s_nci, rsp_buf, rsp_len) != ESP_OK)
                ESP_LOGW(TAG, "APDU response write failed");

            // Check if a token arrived via the callback
            if (s_rx.received && !terminal) {
                s_state.store(NfcState::redeeming);
                ui_show_nfc_status("redeeming...", amt_str);

                // Show what was actually received (unit may differ from
                // the request); fall back to the requested amount.
                char recv_str[32];
                snprintf(recv_str, sizeof(recv_str), "%s", amt_str);
                int rc = redeem_or_stash_token(s_rx.token,
                                               params.unit.c_str(),
                                               recv_str, sizeof(recv_str));
                if (rc == 1) {
                    s_state.store(NfcState::success);
                    console_notify("\r\nNFC payment received: %s\r\n", recv_str);
                    ui_show_nfc_status("paid!", recv_str);
                    ui_refresh();
                } else if (rc == 0) {
                    s_state.store(NfcState::success);
                    console_notify("\r\nNFC token queued: %s (offline; redemption pending)\r\n",
                                   recv_str);
                    ui_show_nfc_status("queued", recv_str);
                    ui_refresh();
                } else {
                    s_state.store(NfcState::error);
                    ui_show_nfc_status("redeem failed", "");
                }
                break;
            }
            continue;
        }

        if (mt == (NCI_MT_NTF | NCI_GID_RF) && oid == NCI_RF_TXLDO_ERROR_NTF) {
            ESP_LOGW(TAG, "NFC transmitter did not start; check its supply");
            continue;
        }

        // Discovery RSP / NTF after restart, core error NTFs — ignore
        if ((mt == (NCI_MT_RSP | NCI_GID_RF) && oid == NCI_OID_RF_DISCOVER) ||
            (mt == (NCI_MT_NTF | NCI_GID_RF) && oid == NCI_RF_DISCOVER_NTF) ||
            (mt == (NCI_MT_NTF | NCI_GID_CORE) &&
             (oid == NCI_OID_CORE_GENERIC_ERROR ||
              oid == NCI_OID_CORE_INTERFACE_ERROR))) continue;

        ESP_LOGD(TAG, "unhandled NCI: %02X %02X", mt, oid);
    }

    wifi_set_low_latency(false);
    ndef_set_receive_callback(nullptr);
    ndef_clear_message();
}

static void nfc_task(void *)
{
    for (;;) {
        xSemaphoreTake(s_request_ready, portMAX_DELAY);
        run_request(s_request);
        s_request = {};
        s_rx = {};
        if (s_stop_flag.exchange(false))
            s_state.store(NfcState::idle);
        xSemaphoreGive(s_idle);
    }
}

// -------------------------------------------------------------------------
// Public API
// -------------------------------------------------------------------------

bool nfc_init(i2c_master_bus_handle_t bus)
{
    ndef_init();
    memset(&s_nci, 0, sizeof(s_nci));

    int retries = 3;
    while (retries-- > 0) {
        esp_err_t err = nci_setup_cardemu(&s_nci, bus);
        if (err == ESP_OK) {
            s_idle = xSemaphoreCreateBinary();
            s_request_ready = xSemaphoreCreateBinary();
            if (!s_idle || !s_request_ready ||
                xTaskCreate(nfc_task, "nfc", NUCULA_TASK_STACK_NFC, nullptr,
                            NUCULA_TASK_PRIO_NFC, nullptr) != pdPASS) {
                if (s_idle) vSemaphoreDelete(s_idle);
                if (s_request_ready) vSemaphoreDelete(s_request_ready);
                ESP_LOGE(TAG, "insufficient memory for NFC worker");
                return false;
            }
            xSemaphoreGive(s_idle);
            s_state.store(NfcState::idle);
            ESP_LOGI(TAG, "PN7160 ready");
            return true;
        }
        if (err == ESP_ERR_NOT_FOUND || err == ESP_ERR_INVALID_ARG) {
            // Chip absent (or no bus) — retrying won't make it appear.
            break;
        }
        ESP_LOGW(TAG, "NCI setup failed, retrying... (%d left)", retries);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    ESP_LOGW(TAG, "PN7160 unavailable, NFC disabled");
    s_state.store(NfcState::off);
    return false;
}

bool nfc_request_start(int amount, const char *unit, const char *mint_url)
{
    if (s_state.load() == NfcState::off || xSemaphoreTake(s_idle, 0) != pdTRUE)
        return false;

    s_request.amount = amount;
    s_request.unit = (unit && unit[0]) ? unit : cashu::Wallet::default_unit();
    if (mint_url) s_request.mint_url = mint_url;
    xSemaphoreGive(s_request_ready);
    return true;
}

bool nfc_terminal_start(const std::string &sale, const std::string &label,
                        const std::string &request)
{
    if (s_state.load() == NfcState::off || xSemaphoreTake(s_idle, 0) != pdTRUE)
        return false;
    s_request.sale = sale;
    s_request.label = label;
    s_request.request = request;
    xSemaphoreGive(s_request_ready);
    return true;
}

bool nfc_request_stop()
{
    if (s_state.load() == NfcState::off) return true;
    s_stop_flag.store(true);
    if (xSemaphoreTake(s_idle, pdMS_TO_TICKS(5000)) != pdTRUE) {
        ESP_LOGW(TAG, "nfc task did not stop within 5s");
        return false;
    }
    s_stop_flag.store(false);
    s_state.store(NfcState::idle);
    xSemaphoreGive(s_idle);
    return true;
}

NfcState nfc_state() { return s_state.load(); }

const char *nfc_status_str()
{
    switch (s_state.load()) {
        case NfcState::off:       return "off";
        case NfcState::idle:      return "idle";
        case NfcState::waiting:   return "waiting";
        case NfcState::active:    return "active";
        case NfcState::redeeming: return "redeeming";
        case NfcState::success:   return "success";
        case NfcState::error:     return "error";
    }
    return "?";
}
