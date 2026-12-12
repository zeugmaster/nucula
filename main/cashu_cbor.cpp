#include "cashu_cbor.hpp"
#include "base64url.hpp"
#include "cashu_suite.h"
#include "cashu_json.hpp"
#include <set>
#include "hex.h"

#include <cstring>
#include <esp_log.h>
#include <cbor.h>

#define TAG "cashu_cbor"

namespace cashu {

// -------------------------------------------------------------------------
// CBOR decoder helpers
// -------------------------------------------------------------------------

static bool cbor_find_in_map(CborValue *map, const char *key, CborValue *out)
{
    if (!cbor_value_is_map(map)) return false;
    CborValue it;
    if(cbor_value_enter_container(map,&it)!=CborNoError)return false;
    std::set<std::string> keys;
    while(!cbor_value_at_end(&it)) {
        size_t len=0;
        if(!cbor_value_is_text_string(&it)||cbor_value_get_string_length(&it,&len)!=CborNoError)return false;
        std::string name(len+1,'\0');
        if(cbor_value_copy_text_string(&it,name.data(),&len,nullptr)!=CborNoError)return false;
        name.resize(len);
        if(!keys.insert(name).second||cbor_value_advance(&it)!=CborNoError||
           cbor_value_advance(&it)!=CborNoError)return false;
    }
    return cbor_value_map_find_value(map,key,out)==CborNoError&&out->type!=CborInvalidType;
}

static bool cbor_get_string(CborValue *val, std::string &out)
{
    if (!cbor_value_is_text_string(val)) return false;
    size_t len = 0;
    if (cbor_value_get_string_length(val, &len) != CborNoError) return false;
    out.resize(len);
    if (cbor_value_copy_text_string(val, out.data(), &len, nullptr) != CborNoError)
        return false;
    out.resize(len);
    return true;
}

static bool cbor_get_bytes_as_hex(CborValue *val, std::string &out)
{
    if (!cbor_value_is_byte_string(val)) return false;
    size_t len = 0;
    if (cbor_value_get_string_length(val, &len) != CborNoError) return false;
    std::vector<uint8_t> buf(len);
    if (cbor_value_copy_byte_string(val, buf.data(), &len, nullptr) != CborNoError)
        return false;
    char *hex = new char[len * 2 + 1];
    bytes_to_hex(buf.data(), len, hex);
    out = std::string(hex);
    delete[] hex;
    return true;
}

static bool cbor_get_uint(CborValue *val, uint64_t &out)
{
    if (!cbor_value_is_unsigned_integer(val)) return false;
    return cbor_value_get_uint64(val, &out) == CborNoError;
}

static bool cbor_get_int(CborValue *val, int &out)
{
    // Amounts/fees are non-negative and must fit in int32; the previous
    // unchecked casts silently truncated 64-bit values.
    uint64_t u;
    if (cbor_get_uint(val, u)) {
        if (u > INT32_MAX)
            return false;
        out = (int)u;
        return true;
    }
    if (cbor_value_is_integer(val)) {
        int64_t i;
        if (cbor_value_get_int64(val, &i) == CborNoError) {
            if (i < 0 || i > INT32_MAX)
                return false;
            out = (int)i;
            return true;
        }
    }
    return false;
}

static bool cbor_get_bool(CborValue *val, bool &out)
{
    if (!cbor_value_is_boolean(val)) return false;
    return cbor_value_get_boolean(val, &out) == CborNoError;
}

// -------------------------------------------------------------------------
// Token V4 Decode
// -------------------------------------------------------------------------

static bool decode_v4_dleq(CborValue *map, DLEQ &dleq)
{
    CborValue val;
    if (!cbor_find_in_map(map, "e", &val) || !cbor_get_bytes_as_hex(&val, dleq.e))
        return false;
    if (!cbor_find_in_map(map, "s", &val) || !cbor_get_bytes_as_hex(&val, dleq.s))
        return false;
    CborValue rval;
    if (cbor_find_in_map(map, "r", &rval) && cbor_value_is_byte_string(&rval)) {
        std::string r_hex;
        if (cbor_get_bytes_as_hex(&rval, r_hex))
            dleq.r = r_hex;
    }
    return true;
}

static bool decode_spend_info(CborValue *map, std::string &out)
{
    if (!cbor_value_is_map(map)) return false;
    cJSON *json = cJSON_CreateObject();
    if (!json) return false;
    CborValue it;
    bool ok = cbor_value_enter_container(map, &it) == CborNoError;
    std::set<std::string> seen;
    while (ok && !cbor_value_at_end(&it)) {
        std::string key;
        ok = cbor_get_string(&it, key) && seen.insert(key).second && cbor_value_advance(&it) == CborNoError;
        if (!ok) break;
        const char *name = key=="k" ? "k" : key=="e" ? "E" : key=="i" ? "K" : key=="u" ? "u" : nullptr;
        if (name) {
            std::string hex;
            ok = cbor_get_bytes_as_hex(&it, hex) && hex.size() == ((key=="k"||key=="u") ? 64u : 66u) &&
                 cJSON_AddStringToObject(json, name, hex.c_str());
        } else if (key=="t") {
            cJSON *tree = cJSON_AddArrayToObject(json, "tree");
            CborValue leaf;
            ok = tree && cbor_value_is_array(&it) && cbor_value_enter_container(&it, &leaf)==CborNoError;
            unsigned count=0;
            while (ok && !cbor_value_at_end(&leaf)) {
                std::string hex;
                ok = ++count<=8 && cbor_get_bytes_as_hex(&leaf,hex) && !hex.empty() && hex.size()<=1026;
                cJSON *entry = ok ? cJSON_CreateString(hex.c_str()) : nullptr;
                if (!entry || !cJSON_AddItemToArray(tree,entry)) { cJSON_Delete(entry);ok=false; }
                if (ok) ok=cbor_value_advance(&leaf)==CborNoError;
            }
            ok=ok&&count>0;
        }
        if (ok) ok=cbor_value_advance(&it)==CborNoError;
    }
    char *text = ok ? cJSON_PrintUnformatted(json) : nullptr;
    if (text) out=text;
    ok=ok&&text;
    cJSON_free(text);cJSON_Delete(json);
    return ok;
}

static bool decode_v4_proof(CborValue *it, Proof &proof, const std::string &keyset_id)
{
    if (!cbor_value_is_map(it)) return false;

    CborValue val;
    int amount;
    if (!cbor_find_in_map(it, "a", &val) || !cbor_get_int(&val, amount))
        return false;
    proof.amount = amount;
    proof.id = keyset_id;

    if (!cbor_find_in_map(it, "s", &val) || !cbor_get_string(&val, proof.secret))
        return false;

    if (!cbor_find_in_map(it, "c", &val) || !cbor_get_bytes_as_hex(&val, proof.C))
        return false;

    CborValue dval;
    if (cbor_find_in_map(it, "d", &dval) && cbor_value_is_map(&dval)) {
        DLEQ dleq;
        if (decode_v4_dleq(&dval, dleq))
            proof.dleq = dleq;
    }

    CborValue wval;
    if (cbor_find_in_map(it, "w", &wval) && cbor_value_is_text_string(&wval)) {
        std::string w;
        if (cbor_get_string(&wval, w))
            proof.witness = w;
    }

    CborValue si;
    if (cbor_find_in_map(it,"si",&si)) {
        std::string text;
        if (!decode_spend_info(&si,text)) return false;
        proof.spend_info=std::move(text);
    }
    if (proof.id.compare(0,2,"02")==0) {
        if(proof.secret.size()!=66||proof.secret.find_first_not_of("0123456789abcdef")!=std::string::npos||
           (proof.secret.compare(0,2,"02")&&proof.secret.compare(0,2,"03"))||proof.C.size()!=96||
           cbor_find_in_map(it,"d",&dval))return false;
        proof.witness.reset();
    }
    return true;
}

bool deserialize_token_v4(const char *token_str, Token &out)
{
    size_t len = strlen(token_str);
    static const char PREFIX[] = "cashuB";
    static const size_t PREFIX_LEN = 6;

    if (len <= PREFIX_LEN || strncmp(token_str, PREFIX, PREFIX_LEN) != 0) {
        ESP_LOGE(TAG, "not a V4 token (wrong prefix)");
        return false;
    }

    std::string cbor_data;
    if (!base64url_decode(token_str + PREFIX_LEN, len - PREFIX_LEN, cbor_data)) {
        ESP_LOGE(TAG, "base64url decode failed");
        return false;
    }

    CborParser parser;
    CborValue root;
    if (cbor_parser_init((const uint8_t *)cbor_data.data(), cbor_data.size(),
                         0, &parser, &root) != CborNoError) {
        ESP_LOGE(TAG, "CBOR parse init failed");
        return false;
    }

    if (!cbor_value_is_map(&root)) {
        ESP_LOGE(TAG, "expected CBOR map at root");
        return false;
    }

    CborValue val;
    if (!cbor_find_in_map(&root, "m", &val) || !cbor_get_string(&val, out.mint))
        return false;
    if (!cbor_find_in_map(&root, "u", &val) || !cbor_get_string(&val, out.unit))
        return false;

    CborValue dval;
    if (cbor_find_in_map(&root, "d", &dval) && cbor_value_is_text_string(&dval)) {
        std::string memo;
        if (cbor_get_string(&dval, memo))
            out.memo = memo;
    }

    CborValue t_arr_val;
    if (!cbor_find_in_map(&root, "t", &t_arr_val) || !cbor_value_is_array(&t_arr_val))
        return false;

    CborValue t_it;
    if (cbor_value_enter_container(&t_arr_val, &t_it) != CborNoError)
        return false;

    out.proofs.clear();
    while (!cbor_value_at_end(&t_it)) {
        if (!cbor_value_is_map(&t_it)) return false;

        CborValue i_val;
        std::string keyset_id_hex;
        if (!cbor_find_in_map(&t_it, "i", &i_val) ||
            !cbor_get_bytes_as_hex(&i_val, keyset_id_hex))
            return false;

        CborValue p_arr_val;
        if (!cbor_find_in_map(&t_it, "p", &p_arr_val) || !cbor_value_is_array(&p_arr_val))
            return false;

        CborValue p_it;
        if (cbor_value_enter_container(&p_arr_val, &p_it) != CborNoError)
            return false;

        while (!cbor_value_at_end(&p_it)) {
            Proof proof;
            if (!decode_v4_proof(&p_it, proof, keyset_id_hex))
                return false;
            out.proofs.push_back(std::move(proof));
            if (cbor_value_advance(&p_it) != CborNoError)
                return false;
        }

        if (cbor_value_advance(&t_it) != CborNoError)
            return false;
    }

    ESP_LOGI(TAG, "decoded V4 token: %d proofs from %s",
             (int)out.proofs.size(), out.mint.c_str());
    return true;
}

// -------------------------------------------------------------------------
// Token V4 Encode
// -------------------------------------------------------------------------

// Encode a hex string as a CBOR byte string. Hard-fails on odd length,
// invalid characters, or more than max_bytes (<= CASHU_MAX_POINT_LEN)
// decoded bytes — a malformed field must abort the whole token, not
// silently truncate it.
static bool encode_hex_bytes(CborEncoder *enc, const std::string &hex,
                             size_t max_bytes)
{
    uint8_t bytes[513]; /* largest NUT-10 serialized leaf */
    size_t len = hex.size() / 2;
    if ((hex.size() % 2) != 0 || len > max_bytes || max_bytes > sizeof(bytes))
        return false;
    if (len > 0 && !hex_to_bytes(hex.c_str(), bytes, len))
        return false;
    cbor_encode_byte_string(enc, bytes, len);
    return true;
}

static bool encode_spend_info(CborEncoder *enc, const std::string &text)
{
    cJSON *json=cJSON_ParseWithOpts(text.c_str(),nullptr,true);
    if (!cJSON_IsObject(json)||!json_unique_members(json)) { cJSON_Delete(json);return false; }
    const char *names[]={"k","E","K","u","tree"};
    const char *keys[]={"k","e","i","u","t"};
    size_t count=0;
    for (const char *name:names) if(cJSON_GetObjectItemCaseSensitive(json,name)) count++;
    CborEncoder map;cbor_encoder_create_map(enc,&map,count);
    bool ok=true;
    for (unsigned i=0;i<5&&ok;i++) {
        const cJSON *value=cJSON_GetObjectItemCaseSensitive(json,names[i]);
        if(!value)continue;
        cbor_encode_text_stringz(&map,keys[i]);
        if(i<4) {
            size_t length=(i==0||i==3)?32:33;
            ok=cJSON_IsString(value)&&strlen(value->valuestring)==length*2&&encode_hex_bytes(&map,value->valuestring,length);
        } else {
            int n=cJSON_GetArraySize(value);ok=cJSON_IsArray(value)&&n>0&&n<=8;
            if(!ok)break;
            CborEncoder tree;cbor_encoder_create_array(&map,&tree,n);
            const cJSON *leaf;
            cJSON_ArrayForEach(leaf,value) {
                if(!cJSON_IsString(leaf)||!encode_hex_bytes(&tree,leaf->valuestring,513)) {ok=false;break;}
            }
            cbor_encoder_close_container(&map,&tree);
        }
    }
    cbor_encoder_close_container(enc,&map);cJSON_Delete(json);return ok;
}

// One encoding pass. Returns false on malformed fields; buffer overflow is
// not an error here — the caller checks cbor_encoder_get_extra_bytes_needed
// and retries with a larger buffer.
static bool encode_token_v4(const Token &token,
        const std::map<std::string, std::vector<const Proof *>> &by_keyset,
        uint8_t *buf, size_t buf_size, CborEncoder &enc)
{
    cbor_encoder_init(&enc, buf, buf_size, 0);

    int map_items = 3 + (token.memo ? 1 : 0);
    CborEncoder map_enc;
    cbor_encoder_create_map(&enc, &map_enc, map_items);

    // "m": mint URL
    cbor_encode_text_stringz(&map_enc, "m");
    cbor_encode_text_stringz(&map_enc, token.mint.c_str());

    // "u": unit
    cbor_encode_text_stringz(&map_enc, "u");
    cbor_encode_text_stringz(&map_enc, token.unit.c_str());

    if (token.memo) {
        cbor_encode_text_stringz(&map_enc, "d");
        cbor_encode_text_stringz(&map_enc, token.memo->c_str());
    }

    // "t": token entries array
    cbor_encode_text_stringz(&map_enc, "t");
    CborEncoder t_arr;
    cbor_encoder_create_array(&map_enc, &t_arr, by_keyset.size());

    for (const auto &[keyset_id, proofs] : by_keyset) {
        CborEncoder entry_map;
        cbor_encoder_create_map(&t_arr, &entry_map, 2);

        // "i": keyset ID as bytes. Encode the FULL id: v1 -> 8 bytes, v2 -> 33.
        // (NUT-00 also permits an 8-byte short form, but emitting the full id
        //  keeps our tokens losslessly round-trippable and keyset-verifiable.)
        cbor_encode_text_stringz(&entry_map, "i");
        if (!encode_hex_bytes(&entry_map, keyset_id, CASHU_MAX_POINT_LEN))
            return false;

        // "p": proofs array
        cbor_encode_text_stringz(&entry_map, "p");
        CborEncoder p_arr;
        cbor_encoder_create_array(&entry_map, &p_arr, proofs.size());

        for (const Proof *p : proofs) {
            int proof_items = 3;
            if (p->dleq) proof_items++;
            const bool v3=p->id.compare(0,2,"02")==0;
            if(v3&&(p->dleq||p->secret.size()!=66||p->C.size()!=96||
               (p->secret.compare(0,2,"02")&&p->secret.compare(0,2,"03"))||
               p->secret.find_first_not_of("0123456789abcdef")!=std::string::npos||
               p->C.find_first_not_of("0123456789abcdef")!=std::string::npos))return false;
            if (p->witness&&!v3) proof_items++;
            if (p->spend_info) proof_items++;

            CborEncoder p_map;
            cbor_encoder_create_map(&p_arr, &p_map, proof_items);

            // "a": amount
            cbor_encode_text_stringz(&p_map, "a");
            cbor_encode_uint(&p_map, (uint64_t)p->amount);

            // "s": secret (text string)
            cbor_encode_text_stringz(&p_map, "s");
            cbor_encode_text_stringz(&p_map, p->secret.c_str());

            // "c": signature (byte string), sized for any suite's points
            cbor_encode_text_stringz(&p_map, "c");
            if (!encode_hex_bytes(&p_map, p->C, CASHU_MAX_POINT_LEN))
                return false;

            if (p->dleq) {
                cbor_encode_text_stringz(&p_map, "d");
                CborEncoder dleq_map;
                int dleq_items = 2 + (p->dleq->r ? 1 : 0);
                cbor_encoder_create_map(&p_map, &dleq_map, dleq_items);

                cbor_encode_text_stringz(&dleq_map, "e");
                if (!encode_hex_bytes(&dleq_map, p->dleq->e, 32))
                    return false;

                cbor_encode_text_stringz(&dleq_map, "s");
                if (!encode_hex_bytes(&dleq_map, p->dleq->s, 32))
                    return false;

                if (p->dleq->r) {
                    cbor_encode_text_stringz(&dleq_map, "r");
                    if (!encode_hex_bytes(&dleq_map, *p->dleq->r, 32))
                        return false;
                }
                cbor_encoder_close_container(&p_map, &dleq_map);
            }

            if (p->witness&&!v3) {
                cbor_encode_text_stringz(&p_map, "w");
                cbor_encode_text_stringz(&p_map, p->witness->c_str());
            }

            if (p->spend_info) {
                cbor_encode_text_stringz(&p_map,"si");
                if (!encode_spend_info(&p_map,*p->spend_info)) return false;
            }
            cbor_encoder_close_container(&p_arr, &p_map);
        }
        cbor_encoder_close_container(&entry_map, &p_arr);
        cbor_encoder_close_container(&t_arr, &entry_map);
    }
    cbor_encoder_close_container(&map_enc, &t_arr);
    cbor_encoder_close_container(&enc, &map_enc);
    return true;
}

std::string serialize_token_v4(const Token &token)
{
    // Group proofs by keyset ID
    std::map<std::string, std::vector<const Proof *>> by_keyset;
    for (const auto &p : token.proofs)
        by_keyset[p.id].push_back(&p);

    // Capacity estimate only — if it's short, TinyCBOR reports how many
    // bytes were missing and we re-encode once into an exact-sized buffer.
    // The previous code skipped that check and could emit a silently
    // truncated token (callers like stickup destroy the proofs after).
    std::vector<uint8_t> buf(512 + token.proofs.size() * 200);
    CborEncoder enc;
    if (!encode_token_v4(token, by_keyset, buf.data(), buf.size(), enc)) {
        ESP_LOGE(TAG, "token encode: malformed field");
        return "";
    }

    size_t extra = cbor_encoder_get_extra_bytes_needed(&enc);
    if (extra > 0) {
        buf.resize(buf.size() + extra);
        if (!encode_token_v4(token, by_keyset, buf.data(), buf.size(), enc) ||
            cbor_encoder_get_extra_bytes_needed(&enc) > 0) {
            ESP_LOGE(TAG, "token encode: buffer sizing failed");
            return "";
        }
    }

    size_t cbor_len = cbor_encoder_get_buffer_size(&enc, buf.data());
    std::string encoded = base64url_encode(buf.data(), cbor_len);
    return std::string("cashuB") + encoded;
}

// -------------------------------------------------------------------------
// Payment Request Decode (NUT-18)
// -------------------------------------------------------------------------

static bool decode_tags(CborValue *arr_val,
                        std::vector<std::vector<std::string>> &out)
{
    if (!cbor_value_is_array(arr_val)) return false;
    CborValue arr_it;
    if (cbor_value_enter_container(arr_val, &arr_it) != CborNoError)
        return false;

    out.clear();
    while (!cbor_value_at_end(&arr_it)) {
        if (!cbor_value_is_array(&arr_it)) {
            cbor_value_advance(&arr_it);
            continue;
        }
        CborValue inner_it;
        if (cbor_value_enter_container(&arr_it, &inner_it) != CborNoError)
            return false;

        std::vector<std::string> tag;
        while (!cbor_value_at_end(&inner_it)) {
            std::string s;
            if (cbor_value_is_text_string(&inner_it) && cbor_get_string(&inner_it, s))
                tag.push_back(std::move(s));
            cbor_value_advance(&inner_it);
        }
        if (!tag.empty())
            out.push_back(std::move(tag));
        cbor_value_advance(&arr_it);
    }
    return true;
}

static bool decode_transport(CborValue *it, Transport &t)
{
    if (!cbor_value_is_map(it)) return false;
    CborValue val;
    if (!cbor_find_in_map(it, "t", &val) || !cbor_get_string(&val, t.type))
        return false;
    if (!cbor_find_in_map(it, "a", &val) || !cbor_get_string(&val, t.target))
        return false;

    CborValue g_val;
    if (cbor_find_in_map(it, "g", &g_val) && cbor_value_is_array(&g_val)) {
        std::vector<std::vector<std::string>> tags;
        if (decode_tags(&g_val, tags))
            t.tags = std::move(tags);
    }
    return true;
}

static bool decode_nut10(CborValue *it, NUT10Option &opt)
{
    if (!cbor_value_is_map(it)) return false;
    CborValue val;
    if (!cbor_find_in_map(it, "k", &val) || !cbor_get_string(&val, opt.kind))
        return false;
    if (!cbor_find_in_map(it, "d", &val) || !cbor_get_string(&val, opt.data))
        return false;

    CborValue t_val;
    if (cbor_find_in_map(it, "t", &t_val) && cbor_value_is_array(&t_val)) {
        std::vector<std::vector<std::string>> tags;
        if (decode_tags(&t_val, tags))
            opt.tags = std::move(tags);
    }
    return true;
}

bool deserialize_payment_request(const char *req_str, PaymentRequest &out)
{
    size_t len = strlen(req_str);
    static const char PREFIX[] = "creqA";
    static const size_t PREFIX_LEN = 5;

    if (len <= PREFIX_LEN || strncmp(req_str, PREFIX, PREFIX_LEN) != 0) {
        ESP_LOGE(TAG, "not a payment request (wrong prefix)");
        return false;
    }

    std::string cbor_data;
    if (!base64url_decode(req_str + PREFIX_LEN, len - PREFIX_LEN, cbor_data)) {
        ESP_LOGE(TAG, "base64url decode failed");
        return false;
    }

    CborParser parser;
    CborValue root;
    if (cbor_parser_init((const uint8_t *)cbor_data.data(), cbor_data.size(),
                         0, &parser, &root) != CborNoError)
        return false;

    if (!cbor_value_is_map(&root)) return false;

    CborValue val;
    if (cbor_find_in_map(&root, "i", &val) && cbor_value_is_text_string(&val)) {
        std::string id;
        if (cbor_get_string(&val, id))
            out.payment_id = id;
    }

    if (cbor_find_in_map(&root, "a", &val)) {
        int amount;
        if (cbor_get_int(&val, amount))
            out.amount = amount;
    }

    if (cbor_find_in_map(&root, "u", &val) && cbor_value_is_text_string(&val)) {
        std::string unit;
        if (cbor_get_string(&val, unit))
            out.unit = unit;
    }

    if (cbor_find_in_map(&root, "s", &val)) {
        bool single;
        if (cbor_get_bool(&val, single))
            out.single_use = single;
    }

    if (cbor_find_in_map(&root, "d", &val) && cbor_value_is_text_string(&val)) {
        std::string desc;
        if (cbor_get_string(&val, desc))
            out.description = desc;
    }

    if (cbor_find_in_map(&root, "m", &val) && cbor_value_is_array(&val)) {
        CborValue m_it;
        if (cbor_value_enter_container(&val, &m_it) == CborNoError) {
            std::vector<std::string> mints;
            while (!cbor_value_at_end(&m_it)) {
                std::string m;
                if (cbor_value_is_text_string(&m_it) && cbor_get_string(&m_it, m))
                    mints.push_back(std::move(m));
                cbor_value_advance(&m_it);
            }
            if (!mints.empty())
                out.mints = std::move(mints);
        }
    }

    if (cbor_find_in_map(&root, "t", &val) && cbor_value_is_array(&val)) {
        CborValue t_it;
        if (cbor_value_enter_container(&val, &t_it) == CborNoError) {
            std::vector<Transport> transports;
            while (!cbor_value_at_end(&t_it)) {
                Transport t;
                if (decode_transport(&t_it, t))
                    transports.push_back(std::move(t));
                cbor_value_advance(&t_it);
            }
            if (!transports.empty())
                out.transports = std::move(transports);
        }
    }

    CborValue nut10_val;
    if (cbor_find_in_map(&root, "nut10", &nut10_val) && cbor_value_is_map(&nut10_val)) {
        NUT10Option opt;
        if (decode_nut10(&nut10_val, opt))
            out.nut10 = std::move(opt);
    }

    ESP_LOGI(TAG, "decoded payment request id=%s amount=%s unit=%s",
             out.payment_id.value_or("-").c_str(),
             out.amount ? std::to_string(*out.amount).c_str() : "-",
             out.unit.value_or("-").c_str());
    return true;
}

// -------------------------------------------------------------------------
// Payment Request Encode (NUT-18)
// -------------------------------------------------------------------------

static void encode_tags(CborEncoder *parent,
                        const std::vector<std::vector<std::string>> &tags)
{
    CborEncoder arr;
    cbor_encoder_create_array(parent, &arr, tags.size());
    for (const auto &tag : tags) {
        CborEncoder inner;
        cbor_encoder_create_array(&arr, &inner, tag.size());
        for (const auto &s : tag)
            cbor_encode_text_stringz(&inner, s.c_str());
        cbor_encoder_close_container(&arr, &inner);
    }
    cbor_encoder_close_container(parent, &arr);
}

std::string serialize_payment_request(const PaymentRequest &req)
{
    uint8_t buf[2048];
    CborEncoder enc;
    cbor_encoder_init(&enc, buf, sizeof(buf), 0);

    int items = 0;
    if (req.payment_id) items++;
    if (req.amount) items++;
    if (req.unit) items++;
    if (req.single_use) items++;
    if (req.mints) items++;
    if (req.description) items++;
    if (req.transports) items++;
    if (req.nut10) items++;

    CborEncoder map_enc;
    cbor_encoder_create_map(&enc, &map_enc, items);

    if (req.transports && !req.transports->empty()) {
        cbor_encode_text_stringz(&map_enc, "t");
        CborEncoder t_arr;
        cbor_encoder_create_array(&map_enc, &t_arr, req.transports->size());
        for (const auto &t : *req.transports) {
            int t_items = 2 + (t.tags && !t.tags->empty() ? 1 : 0);
            CborEncoder t_map;
            cbor_encoder_create_map(&t_arr, &t_map, t_items);
            cbor_encode_text_stringz(&t_map, "t");
            cbor_encode_text_stringz(&t_map, t.type.c_str());
            cbor_encode_text_stringz(&t_map, "a");
            cbor_encode_text_stringz(&t_map, t.target.c_str());
            if (t.tags && !t.tags->empty()) {
                cbor_encode_text_stringz(&t_map, "g");
                encode_tags(&t_map, *t.tags);
            }
            cbor_encoder_close_container(&t_arr, &t_map);
        }
        cbor_encoder_close_container(&map_enc, &t_arr);
    }

    if (req.payment_id) {
        cbor_encode_text_stringz(&map_enc, "i");
        cbor_encode_text_stringz(&map_enc, req.payment_id->c_str());
    }
    if (req.amount) {
        cbor_encode_text_stringz(&map_enc, "a");
        cbor_encode_uint(&map_enc, (uint64_t)*req.amount);
    }
    if (req.unit) {
        cbor_encode_text_stringz(&map_enc, "u");
        cbor_encode_text_stringz(&map_enc, req.unit->c_str());
    }
    if (req.mints && !req.mints->empty()) {
        cbor_encode_text_stringz(&map_enc, "m");
        CborEncoder m_arr;
        cbor_encoder_create_array(&map_enc, &m_arr, req.mints->size());
        for (const auto &m : *req.mints)
            cbor_encode_text_stringz(&m_arr, m.c_str());
        cbor_encoder_close_container(&map_enc, &m_arr);
    }
    if (req.description) {
        cbor_encode_text_stringz(&map_enc, "d");
        cbor_encode_text_stringz(&map_enc, req.description->c_str());
    }
    if (req.single_use) {
        cbor_encode_text_stringz(&map_enc, "s");
        cbor_encode_boolean(&map_enc, *req.single_use);
    }
    if (req.nut10) {
        cbor_encode_text_stringz(&map_enc, "nut10");
        int n_items = 2 + (req.nut10->tags && !req.nut10->tags->empty() ? 1 : 0);
        CborEncoder n_map;
        cbor_encoder_create_map(&map_enc, &n_map, n_items);
        cbor_encode_text_stringz(&n_map, "k");
        cbor_encode_text_stringz(&n_map, req.nut10->kind.c_str());
        cbor_encode_text_stringz(&n_map, "d");
        cbor_encode_text_stringz(&n_map, req.nut10->data.c_str());
        if (req.nut10->tags && !req.nut10->tags->empty()) {
            cbor_encode_text_stringz(&n_map, "t");
            encode_tags(&n_map, *req.nut10->tags);
        }
        cbor_encoder_close_container(&map_enc, &n_map);
    }

    cbor_encoder_close_container(&enc, &map_enc);

    if (cbor_encoder_get_extra_bytes_needed(&enc) > 0) {
        ESP_LOGE(TAG, "payment request encode: buffer too small");
        return "";
    }

    size_t cbor_len = cbor_encoder_get_buffer_size(&enc, buf);
    std::string encoded = base64url_encode(buf, cbor_len);
    return std::string("creqA") + encoded;
}

// -------------------------------------------------------------------------
// Self-test: V4 token round-trip with mixed v2 (33-byte C + dleq) and
// v3 (48-byte C, no dleq) proofs.
// -------------------------------------------------------------------------

bool cashu_cbor_run_tests()
{
    bool ok = true;

    Token t;
    t.mint = "https://mint.example.com";
    t.unit = "sat";
    t.memo = "cbor self-test";

    Proof p2; // secp v2: 33-byte C, forwarded DLEQ
    p2.id = "018fa0e10e36d5d1d5bb784c8081c2dac0dcd022d9d188e96c320e5a7016c9883c";
    p2.amount = 2;
    p2.secret = "407915bc212be61a77e3e6d2aeb4c727980bda51cd06a6afc29e2861768a7837";
    p2.C = "02bc9097997d81afb2cc7346b5e4345a9346bd2a506eb7958598a72f0cf85163ea";
    p2.dleq = DLEQ{
        "9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73d9",
        "9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73da",
        std::optional<std::string>(
            "a6d13fcd7a18442e6076f5e1e7c887ad5de40a019824bdfa9fe740d302e8d861"),
    };
    t.proofs.push_back(p2);

    Proof p3; // BLS v3: 48-byte C (the NUT-00 vector's unblinded C), no dleq
    p3.id = "02abd02ebc1ff44652153375162407deaf0b30e590844cca0b6e4894a08a8828dd";
    p3.amount = 8;
    p3.secret = "0240c186f3e19f6f8cd00db81c5266d5c74ddca48ff848efd0e3e125b2846f30d9";
    p3.spend_info=R"({"k":"930c88ad9dc8531c147862d4ef9c0981200ff1f510c0a9e1c024db725a1d56c6"})";
    p3.C = "b7a4881059133fd91a8753600d9a5e524c65d6224f6fe2d5aef9e59f1507fdad"
           "90b3b4d48ee46da5c8dfaa0b88e28b69";
    t.proofs.push_back(p3);

    const std::string ser = serialize_token_v4(t);
    if (ser.empty() || ser.compare(0, 6, "cashuB") != 0) {
        ESP_LOGE(TAG, "self-test: serialize_token_v4 failed");
        return false;
    }

    Token back;
    if (!deserialize_token_v4(ser.c_str(), back)) {
        ESP_LOGE(TAG, "self-test: deserialize_token_v4 failed");
        return false;
    }
    if (back.mint != t.mint || back.unit != t.unit ||
        !back.memo || *back.memo != *t.memo || back.proofs.size() != 2) {
        ESP_LOGE(TAG, "self-test: token metadata mismatch");
        ok = false;
    }
    for (const auto &want : t.proofs) {
        const Proof *got = nullptr;
        for (const auto &p : back.proofs)
            if (p.secret == want.secret)
                got = &p;
        if (!got || got->id != want.id || got->amount != want.amount ||
            got->C != want.C) {
            ESP_LOGE(TAG, "self-test: proof mismatch (amount=%d)", want.amount);
            ok = false;
            continue;
        }
        if (want.dleq) {
            if (!got->dleq || got->dleq->e != want.dleq->e ||
                got->dleq->s != want.dleq->s || !got->dleq->r ||
                *got->dleq->r != *want.dleq->r) {
                ESP_LOGE(TAG, "self-test: dleq not preserved");
                ok = false;
            }
        } else if (got->dleq) {
            ESP_LOGE(TAG, "self-test: phantom dleq on v3 proof");
            ok = false;
        }
    }

    { // an oversized point (49 bytes) must fail encode, not truncate
        Token bad = t;
        bad.proofs[1].C += "ff";
        if (!serialize_token_v4(bad).empty()) {
            ESP_LOGE(TAG, "self-test: oversized C was not rejected");
            ok = false;
        }
    }

    if (ok)
        ESP_LOGI(TAG, "v4 token round-trip (v2+v3 proofs): OK");
    return ok;
}

} // namespace cashu
