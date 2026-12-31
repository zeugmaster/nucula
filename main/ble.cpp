#include "ble.hpp"

#include "console.h"
#include "hex.h"
#include "nfc.hpp"
#include "task_config.h"
#include "ui.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nvs.h"

#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

extern "C" void ble_store_config_init(void);

#define TAG "ble"

static const int     OUTBOX_SLOTS       = 4;
static const size_t  MAX_MESSAGE        = 6000;
static const int64_t SECOND             = 1000000;
static const int64_t PAIRING_WINDOW     = 120 * SECOND;
static const int64_t LINK_LOSS_GRACE    = 30 * SECOND;
static const int64_t RESEND_INTERVAL    = 10 * SECOND;
static const int     MAX_WRONG_CODES    = 3;

// -------------------------------------------------------------------------
// Saved state (NVS namespace "term")
// -------------------------------------------------------------------------
//
//   on       u8    1 = terminal mode
//   pair     u8    1 = open the pairing window at the next start
//   tok_<i>  blob  "<sale>\n<token>", until the till acknowledges it

struct TermNvs {
    nvs_handle_t h = 0;
    bool ok;
    explicit TermNvs(nvs_open_mode_t mode) : ok(nvs_open("term", mode, &h) == ESP_OK) {}
    ~TermNvs() { if (ok) nvs_close(h); }
    bool flag(const char *key) const
    {
        uint8_t v = 0;
        return ok && nvs_get_u8(h, key, &v) == ESP_OK && v;
    }
    bool set_flag(const char *key, bool on)
    {
        return ok && nvs_set_u8(h, key, on) == ESP_OK && nvs_commit(h) == ESP_OK;
    }
};

bool ble_terminal_mode()
{
    static const bool on = TermNvs(NVS_READONLY).flag("on");
    return on;
}

struct OutboxItem { int slot; std::string sale, token, id; };

static std::string token_id(const std::string &token)
{
    unsigned char hash[32];
    char hex[65];
    mbedtls_sha256((const unsigned char *)token.data(), token.size(), hash, 0);
    bytes_to_hex(hash, sizeof(hash), hex);
    return hex;
}

static bool outbox_load(int slot, OutboxItem &out)
{
    TermNvs nvs(NVS_READONLY);
    char key[16];
    snprintf(key, sizeof(key), "tok_%d", slot);
    size_t len = 0;
    if (!nvs.ok || nvs_get_blob(nvs.h, key, nullptr, &len) != ESP_OK || !len)
        return false;
    std::string raw(len, '\0');
    if (nvs_get_blob(nvs.h, key, &raw[0], &len) != ESP_OK)
        return false;
    size_t nl = raw.find('\n');
    if (nl == std::string::npos)
        return false;
    out = {slot, raw.substr(0, nl), raw.substr(nl + 1), ""};
    out.id = token_id(out.token);
    return true;
}

static int outbox_count()
{
    OutboxItem item;
    int n = 0;
    for (int i = 0; i < OUTBOX_SLOTS; i++) n += outbox_load(i, item);
    return n;
}

bool ble_outbox_store(const std::string &sale, const std::string &token)
{
    int free_slot = -1;
    OutboxItem item;
    for (int i = 0; i < OUTBOX_SLOTS; i++) {
        if (!outbox_load(i, item)) {
            if (free_slot < 0) free_slot = i;
        } else if (item.token == token) {
            return true;
        }
    }
    if (free_slot < 0) {
        ESP_LOGE(TAG, "outbox full, refusing payment");
        return false;
    }
    TermNvs nvs(NVS_READWRITE);
    char key[16];
    snprintf(key, sizeof(key), "tok_%d", free_slot);
    std::string raw = sale + "\n" + token;
    if (!nvs.ok || nvs_set_blob(nvs.h, key, raw.data(), raw.size()) != ESP_OK ||
        nvs_commit(nvs.h) != ESP_OK) {
        ESP_LOGE(TAG, "could not save the token, refusing payment");
        return false;
    }
    return true;
}

static void outbox_remove(const char *id)
{
    OutboxItem item;
    for (int i = 0; i < OUTBOX_SLOTS; i++) {
        if (!outbox_load(i, item) || item.id != id) continue;
        TermNvs nvs(NVS_READWRITE);
        char key[16];
        snprintf(key, sizeof(key), "tok_%d", i);
        if (!nvs.ok || nvs_erase_key(nvs.h, key) != ESP_OK || nvs_commit(nvs.h) != ESP_OK)
            ESP_LOGE(TAG, "could not clear a delivered token; it will be sent again");
    }
}

// -------------------------------------------------------------------------
// Link state. Written by the NimBLE host task, read by the worker/console.
// -------------------------------------------------------------------------

static std::atomic<uint16_t> s_conn{BLE_HS_CONN_HANDLE_NONE};
static std::atomic<bool>     s_till_ready{false}; // hello received, which only a paired till can write
static std::atomic<bool>     s_code_shown{false};
static std::atomic<int>      s_wrong_codes{0};
static std::atomic<int64_t>  s_connected_at{0};
static std::atomic<int64_t>  s_window_until{0};
static std::atomic<bool>     s_restart_adv{false};
static std::atomic<bool>     s_synced{false};
static uint16_t s_tx_handle;
static std::string s_rx;  // host task only
static QueueHandle_t s_events;

struct Event {
    std::string *message;   // owned; nullptr for the kinds below
    const char  *nfc_state; // string literal
};

static bool window_open() { return esp_timer_get_time() < s_window_until.load(); }

static int bond_count()
{
    ble_addr_t peers[MYNEWT_VAL(BLE_STORE_MAX_BONDS)];
    int n = 0;
    return ble_store_util_bonded_peers(peers, &n, MYNEWT_VAL(BLE_STORE_MAX_BONDS)) == 0 ? n : 0;
}

void ble_show_home()
{
    if (nfc_state() == NfcState::off)
        ui_show_nfc_status("no nfc", "reader not found");
    else if (window_open())
        ui_show_nfc_status("pairing", "open Point of Sale");
    else if (s_till_ready.load())
        ui_show_nfc_status("ready", "macadamia connected");
    else if (bond_count() == 0)
        ui_show_nfc_status("not paired", "run: ble pair");
    else
        ui_show_nfc_status("offline", "looking for macadamia");
}

void ble_notify_nfc(const char *state)
{
    Event e = {nullptr, state};
    // A dropped progress update is harmless: tokens are resent from the outbox.
    if (s_events) xQueueSend(s_events, &e, pdMS_TO_TICKS(100));
}

// -------------------------------------------------------------------------
// GATT service
// -------------------------------------------------------------------------

// A7D3000n-9C1B-4E0B-9B5C-6E7563756C61, little-endian.
#define NUCULA_UUID(n) BLE_UUID128_INIT(0x61, 0x6c, 0x75, 0x63, 0x75, 0x6e, 0x5c, 0x9b, \
                                        0x0b, 0x4e, 0x1b, 0x9c, n, 0x00, 0xd3, 0xa7)
static const ble_uuid128_t SERVICE_UUID = NUCULA_UUID(1);
static const ble_uuid128_t RX_UUID      = NUCULA_UUID(2);
static const ble_uuid128_t TX_UUID      = NUCULA_UUID(3);

static int on_access(uint16_t, uint16_t, struct ble_gatt_access_ctxt *ctxt, void *)
{
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) return BLE_ATT_ERR_UNLIKELY;
    size_t old = s_rx.size(), len = OS_MBUF_PKTLEN(ctxt->om);
    if (old + len > MAX_MESSAGE) { s_rx.clear(); return BLE_ATT_ERR_INSUFFICIENT_RES; }
    s_rx.resize(old + len);
    ble_hs_mbuf_to_flat(ctxt->om, &s_rx[old], len, nullptr);
    while (s_rx.size() >= 2) {
        size_t n = ((uint8_t)s_rx[0] << 8) | (uint8_t)s_rx[1];
        if (n > MAX_MESSAGE - 2) { s_rx.clear(); return BLE_ATT_ERR_INSUFFICIENT_RES; }
        if (s_rx.size() < n + 2) break;
        Event e = {new std::string(s_rx, 2, n), nullptr};
        s_rx.erase(0, n + 2);
        if (xQueueSend(s_events, &e, 0) != pdTRUE) {
            delete e.message;
            return BLE_ATT_ERR_INSUFFICIENT_RES;
        }
    }
    return 0;
}

static const struct ble_gatt_chr_def CHARACTERISTICS[] = {
    {.uuid = &RX_UUID.u, .access_cb = on_access, .arg = nullptr, .descriptors = nullptr,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN,
     .min_key_size = 16, .val_handle = nullptr, .cpfd = nullptr},
    {.uuid = &TX_UUID.u, .access_cb = on_access, .arg = nullptr, .descriptors = nullptr,
     .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC |
              BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHEN,
     .min_key_size = 16, .val_handle = &s_tx_handle, .cpfd = nullptr},
    {},
};
static const struct ble_gatt_svc_def SERVICES[] = {
    {.type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &SERVICE_UUID.u, .includes = nullptr,
     .characteristics = CHARACTERISTICS},
    {},
};

// -------------------------------------------------------------------------
// Connection handling (NimBLE host task)
// -------------------------------------------------------------------------

static int on_gap(struct ble_gap_event *event, void *);

static void advertise()
{
    if (!s_synced.load() || s_conn.load() != BLE_HS_CONN_HANDLE_NONE) return;
    ble_gap_adv_stop();
    struct ble_hs_adv_fields fields = {};
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    // New tills scan for the service, so it is only announced while pairing.
    // A paired till reconnects by address.
    if (window_open()) {
        fields.uuids128 = &SERVICE_UUID;
        fields.num_uuids128 = 1;
        fields.uuids128_is_complete = 1;
    }
    struct ble_hs_adv_fields name = {};
    name.name = (const uint8_t *)ble_svc_gap_device_name();
    name.name_len = strlen((const char *)name.name);
    name.name_is_complete = 1;
    struct ble_gap_adv_params params = {};
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    // 152.5 ms, one of the intervals Apple recommends for quick discovery.
    params.itvl_min = params.itvl_max = BLE_GAP_ADV_ITVL_MS(152.5);
    int rc = ble_gap_adv_set_fields(&fields);
    if (!rc) rc = ble_gap_adv_rsp_set_fields(&name);
    if (!rc) rc = ble_gap_adv_start(BLE_OWN_ADDR_PUBLIC, nullptr, BLE_HS_FOREVER,
                                    &params, on_gap, nullptr);
    if (rc) ESP_LOGI(TAG, "advertising failed: %d", rc);  // the worker retries
}

static void on_pairing_result(uint16_t conn, int status)
{
    if (!s_code_shown.exchange(false)) return;
    if (status == 0) {
        s_window_until.store(0);
        struct ble_gap_conn_desc desc;
        ble_addr_t peers[MYNEWT_VAL(BLE_STORE_MAX_BONDS)];
        int n = 0;
        if (ble_gap_conn_find(conn, &desc) == 0 &&
            ble_store_util_bonded_peers(peers, &n, MYNEWT_VAL(BLE_STORE_MAX_BONDS)) == 0)
            for (int i = 0; i < n; i++)
                if (ble_addr_cmp(&peers[i], &desc.peer_id_addr) != 0)
                    ble_store_util_delete_peer(&peers[i]);
        console_notify("\r\nble: paired\r\n");
    } else {
        if (s_wrong_codes.fetch_add(1) + 1 >= MAX_WRONG_CODES) s_window_until.store(0);
        console_notify("\r\nble: pairing failed (%d)%s\r\n", status,
                       window_open() ? "" : "; run 'ble pair' to try again");
    }
    ble_show_home();
}

static int on_gap(struct ble_gap_event *event, void *)
{
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            s_rx.clear();
            s_connected_at.store(esp_timer_get_time());
            s_conn.store(event->connect.conn_handle);
        } else {
            s_restart_adv.store(true);
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGI(TAG, "disconnected: %d", event->disconnect.reason);
        s_conn.store(BLE_HS_CONN_HANDLE_NONE);
        s_till_ready.store(false);
        on_pairing_result(event->disconnect.conn.conn_handle, event->disconnect.reason);
        s_restart_adv.store(true);
        return 0;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        s_restart_adv.store(true);
        return 0;

    case BLE_GAP_EVENT_PARING_COMPLETE:
        on_pairing_result(event->pairing_complete.conn_handle, event->pairing_complete.status);
        return 0;

    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        uint16_t conn = event->passkey.conn_handle;
        if (!window_open() || event->passkey.params.action != BLE_SM_IOACT_DISP) {
            ble_gap_terminate(conn, BLE_ERR_AUTH_FAIL);
            return 0;
        }
        struct ble_sm_io io = {};
        io.action = BLE_SM_IOACT_DISP;
#if CONFIG_NUCULA_TEST_TAP
        io.passkey = 123456;  // automated pairing in hardware tests
#else
        io.passkey = esp_random() % 1000000;
#endif
        s_code_shown.store(true);
        char code[8];
        snprintf(code, sizeof(code), "%06lu", (unsigned long)io.passkey);
        ui_show_nfc_status(code, "enter on the iPad");
        console_notify("\r\nble: pairing code %s\r\n", code);
        ble_sm_inject_io(conn, &io);
        return 0;
    }

    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        // The till lost its half of the pairing. Only an open window may replace ours.
        struct ble_gap_conn_desc desc;
        if (!window_open() ||
            ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) != 0)
            return BLE_GAP_REPEAT_PAIRING_IGNORE;
        ble_store_util_delete_peer(&desc.peer_id_addr);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    }
    return 0;
}

// -------------------------------------------------------------------------
// Terminal worker: the only task that talks to the till
// -------------------------------------------------------------------------

static std::string s_sale, s_label;
static bool s_sale_received;
static int64_t s_home_at, s_resend_at;

static bool send_json(cJSON *json)
{
    char *text = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);
    if (!text) return false;
    size_t n = strlen(text);
    std::string frame = {(char)(n >> 8), (char)n};
    frame.append(text, n);
    free(text);

    int64_t deadline = esp_timer_get_time() + 5 * SECOND;
    for (size_t at = 0; at < frame.size();) {
        uint16_t conn = s_conn.load();
        // Never notify before the till has proven itself with an authenticated write.
        if (!s_till_ready.load() || conn == BLE_HS_CONN_HANDLE_NONE) return false;
        size_t part = std::min(frame.size() - at, (size_t)ble_att_mtu(conn) - 3);
        struct os_mbuf *om = ble_hs_mbuf_from_flat(frame.data() + at, part);
        int rc = om ? ble_gatts_notify_custom(conn, s_tx_handle, om) : BLE_HS_ENOMEM;
        if (rc == 0) { at += part; continue; }
        if (rc != BLE_HS_ENOMEM || esp_timer_get_time() > deadline) {
            // A torn frame would garble everything after it; start over cleanly.
            ESP_LOGW(TAG, "send failed: %d", rc);
            ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    return true;
}

static cJSON *message(const char *op)
{
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "op", op);
    return j;
}

static void send_state(const char *state)
{
    cJSON *j = message("state");
    cJSON_AddStringToObject(j, "sale", s_sale.c_str());
    cJSON_AddStringToObject(j, "state", state);
    send_json(j);
}

static void send_outbox()
{
    s_resend_at = esp_timer_get_time() + RESEND_INTERVAL;
    OutboxItem item;
    for (int i = 0; i < OUTBOX_SLOTS; i++) {
        if (!outbox_load(i, item)) continue;
        cJSON *j = message("token");
        cJSON_AddStringToObject(j, "id", item.id.c_str());
        cJSON_AddStringToObject(j, "sale", item.sale.c_str());
        cJSON_AddStringToObject(j, "token", item.token.c_str());
        if (!send_json(j)) return;
    }
}

static void end_sale()
{
    nfc_request_stop();
    s_sale.clear();
    s_label.clear();
    s_sale_received = false;
}

static void handle(const std::string &text)
{
    cJSON *j = cJSON_ParseWithLength(text.data(), text.size());
    auto str = [&](const char *key) {
        const char *v = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(j, key));
        return std::string(v ? v : "");
    };
    const std::string op = str("op"), sale = str("sale");

    if (op == "hello") {
        s_till_ready.store(true);
        // Within Apple's accessory limits; a lost link is noticed after 4 s.
        struct ble_gap_upd_params p = {};
        p.itvl_min = BLE_GAP_CONN_ITVL_MS(30);
        p.itvl_max = BLE_GAP_CONN_ITVL_MS(45);
        p.supervision_timeout = BLE_GAP_SUPERVISION_TIMEOUT_MS(4000);
        ble_gap_update_params(s_conn.load(), &p);
        cJSON *r = message("hello");
        cJSON_AddNumberToObject(r, "v", 1);
        cJSON_AddStringToObject(r, "version", esp_app_get_description()->version);
        cJSON_AddBoolToObject(r, "nfc", nfc_state() != NfcState::off);
        cJSON_AddStringToObject(r, "sale", s_sale.c_str());
        send_json(r);
        send_outbox();
        if (s_sale.empty()) ble_show_home();
    } else if (op == "charge") {
        const std::string request = str("request");
        if (sale.empty() || sale.size() > 32 || sale.find('\n') != std::string::npos ||
            request.empty()) {
            ESP_LOGW(TAG, "invalid charge");
        } else if (sale == s_sale) {
            // Repeated after a reconnect; the tap may already have happened.
            send_state(s_sale_received ? "received" : "waiting");
        } else {
            end_sale();
            s_home_at = 0;
            s_sale = sale;
            s_label = str("label");
            if (!nfc_terminal_start(sale, s_label, request)) {
                send_state("error");
                end_sale();
                ble_show_home();
            }
        }
    } else if (op == "finish") {
        if (!s_sale.empty() && sale == s_sale) {
            const std::string label = s_label;
            end_sale();
            if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(j, "paid"))) {
                ui_show_nfc_status("paid!", label.c_str());
                s_home_at = esp_timer_get_time() + 4 * SECOND;
            } else {
                ble_show_home();
            }
        }
    } else if (op == "ack") {
        outbox_remove(str("id").c_str());
    }
    cJSON_Delete(j);
}

static void worker(void *)
{
    int64_t offline_since = 0;
    bool was_ready = false, was_open = false;
    for (;;) {
        Event e;
        if (xQueueReceive(s_events, &e, pdMS_TO_TICKS(250)) == pdTRUE) {
            if (e.message) {
                handle(*e.message);
                delete e.message;
            } else if (!s_sale.empty()) {
                if (!strcmp(e.nfc_state, "received")) s_sale_received = true;
                send_state(e.nfc_state);
                if (s_sale_received) send_outbox();
            }
        }

        const int64_t now = esp_timer_get_time();
        const uint16_t conn = s_conn.load();
        const bool ready = s_till_ready.load(), open = window_open();

        if (ready && now > s_resend_at) send_outbox();
        if (ready) {
            offline_since = 0;
        } else {
            if (!offline_since) offline_since = now;
            // The till cannot cancel while it is away, so do not take money for long.
            if (!s_sale.empty() && now - offline_since > LINK_LOSS_GRACE) {
                end_sale();
                ble_show_home();
            }
        }
        // Strangers must not hold the only connection.
        if (conn != BLE_HS_CONN_HANDLE_NONE && !ready &&
            now - s_connected_at.load() > (open ? 60 : 8) * SECOND)
            ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);

        if (open != was_open) s_restart_adv.store(true);
        if ((ready != was_ready || open != was_open) && s_sale.empty() &&
            !s_home_at && !s_code_shown.load())
            ble_show_home();
        was_ready = ready;
        was_open = open;

        if (s_home_at && now > s_home_at) {
            s_home_at = 0;
            if (s_sale.empty()) ble_show_home();
        }
        if (conn == BLE_HS_CONN_HANDLE_NONE &&
            (s_restart_adv.exchange(false) || !ble_gap_adv_active()))
            advertise();
    }
}

// -------------------------------------------------------------------------
// Startup and console
// -------------------------------------------------------------------------

static void open_window()
{
    s_wrong_codes.store(0);
    s_window_until.store(esp_timer_get_time() + PAIRING_WINDOW);
    console_notify("\r\nble: pairing open for 2 minutes. In macadamia, open Point of Sale "
                   "and tap Pair terminal.\r\n");
}

bool ble_start()
{
    s_events = xQueueCreate(8, sizeof(Event));
    if (!s_events || nimble_port_init() != ESP_OK) {
        ESP_LOGE(TAG, "Bluetooth did not start");
        return false;
    }
    ble_hs_cfg.sync_cb = [] {
        ble_hs_util_ensure_addr(0);
        s_synced.store(true);
        s_restart_adv.store(true);
    };
    ble_hs_cfg.reset_cb = [](int reason) {
        ESP_LOGW(TAG, "host reset: %d", reason);
        s_synced.store(false);
    };
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_DISP_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = ble_hs_cfg.sm_their_key_dist =
        BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(SERVICES);
    if (!rc) rc = ble_gatts_add_svcs(SERVICES);
    uint8_t mac[6] = {};
    esp_read_mac(mac, ESP_MAC_BT);
    char name[16];
    snprintf(name, sizeof(name), "nucula-%02X%02X", mac[4], mac[5]);
    if (!rc) rc = ble_svc_gap_device_name_set(name);
    if (rc) {
        ESP_LOGE(TAG, "GATT setup failed: %d", rc);
        return false;
    }
    ble_store_config_init();

    {
        TermNvs nvs(NVS_READWRITE);
        if (nvs.flag("pair") && nvs.set_flag("pair", false)) open_window();
    }
    if (xTaskCreate(worker, "terminal", NUCULA_TASK_STACK_TERMINAL, nullptr,
                    NUCULA_TASK_PRIO_TERMINAL, nullptr) != pdPASS)
        return false;
    nimble_port_freertos_init([](void *) {
        nimble_port_run();
        nimble_port_freertos_deinit();
    });
    return true;
}

static void switch_mode(bool on, bool pair)
{
    {
        TermNvs nvs(NVS_READWRITE);
        if (!nvs.set_flag("on", on) || !nvs.set_flag("pair", pair)) {
            console_print("error: could not save the mode\r\n");
            return;
        }
    }
    console_printf("restarting in %s mode...\r\n", on ? "terminal" : "wallet");
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_restart();
}

static void cmd_ble(const char *arg)
{
    const bool terminal = ble_terminal_mode();
    const std::string op = arg ? arg : "status";

    if (op == "status") {
        console_printf("mode:        %s\r\n", terminal ? "terminal" : "wallet");
        if (terminal) {
            console_printf("paired:      %s\r\n", bond_count() ? "yes" : "no");
            console_printf("connected:   %s\r\n", s_till_ready.load() ? "yes" : "no");
            console_printf("pairing:     %s\r\n", window_open() ? "open" : "closed");
        }
        console_printf("undelivered: %d\r\n", outbox_count());
    } else if (op == "on" || op == "off") {
        const bool on = op == "on";
        if (on == terminal) {
            console_printf("already in %s mode\r\n", on ? "terminal" : "wallet");
            return;
        }
        if (!on && outbox_count())
            console_print("note: undelivered payments stay saved; see 'ble outbox'\r\n");
        switch_mode(on, false);
    } else if (op == "pair") {
        if (!terminal)
            switch_mode(true, true);
        else if (s_till_ready.load())
            console_print("already connected; run 'ble forget' to pair another device\r\n");
        else
            open_window();
    } else if (op == "forget") {
        if (terminal) {
            uint16_t conn = s_conn.load();
            if (conn != BLE_HS_CONN_HANDLE_NONE)
                ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
            if (ble_store_clear() != 0) {
                console_print("error: could not delete the pairing\r\n");
                return;
            }
            ble_show_home();
        } else {
            nvs_handle_t h;
            if (nvs_open("nimble_bond", NVS_READWRITE, &h) == ESP_OK) {
                nvs_erase_all(h);
                nvs_commit(h);
                nvs_close(h);
            }
        }
        console_print("pairing deleted\r\n");
    } else if (op == "outbox") {
        OutboxItem item;
        for (int i = 0; i < OUTBOX_SLOTS; i++)
            if (outbox_load(i, item)) {
                console_printf("sale %s:\r\n", item.sale.c_str());
                console_print(item.token.c_str());
                console_print("\r\n");
            }
        console_printf("%d undelivered\r\n", outbox_count());
#if CONFIG_NUCULA_TEST_TAP
    } else if (op.rfind("tap ", 0) == 0) {
        nfc_test_tap(op.substr(4));
#endif
    } else {
        console_print("usage: ble [status|on|off|pair|forget|outbox]\r\n");
    }
}

void ble_register_command()
{
    console_register_cmd("ble", cmd_ble, "ble [status|on|off|pair|forget|outbox] — iPad terminal mode");
}
