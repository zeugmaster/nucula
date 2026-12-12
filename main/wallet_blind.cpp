#include "wallet.hpp"
#include "nutroot_wallet.hpp"
#include "nutroot.h"
#include "crypto_bls.h"
#include <climits>
#include "wallet_internal.hpp"
#include "crypto.h"
#include "keyset.hpp"
#include "hex.h"

#include <cstdio>
#include <cstring>
#include <esp_log.h>
#include <esp_random.h>

namespace cashu {

// -------------------------------------------------------------------------
// Output generation (blinding)
// -------------------------------------------------------------------------

bool Wallet::generate_outputs(const std::vector<int>& amounts,
                              const std::string& keyset_id,
                              BlindingData& out)
{
    out.outputs.clear();
    out.secrets.clear();
    out.blinding_factors.clear();
    out.spend_info.clear();

    const cashu_suite_t* suite = suite_for_id(keyset_id);
    if (!suite) {
        ESP_LOGE(TAG, "generate_outputs: no crypto suite for keyset %s",
                 keyset_id.c_str());
        return false;
    }

    const bool v3=keyset_version(keyset_id)==KeysetVersion::v3;
    if(v3) {
        const Keyset* ks=keyset_for_id(keyset_id);
        if(!ks||!verify_keyset_id(*ks))return false;
    }
    uint64_t counter = 0;
    bool deterministic = s_seed_loaded;
    if (deterministic) {
        if (!load_counter(keyset_id,counter) || amounts.size()>UINT64_MAX-counter ||
            !save_counter(keyset_id,counter+amounts.size())) return false;
        ESP_LOGI(TAG, "deterministic outputs: keyset=%.16s... counter=%lu n=%d",
                 keyset_id.c_str(), (unsigned long)counter, (int)amounts.size());
    }

    for (size_t i = 0; i < amounts.size(); i++) {
        int amt = amounts[i];
        if (amt < 0) return false;
        struct Secrets {
            unsigned char k[32], r[32];
            ~Secrets() { volatile unsigned char *p=k, *q=r; for(unsigned j=0;j<32;j++){p[j]=0;q[j]=0;} }
        } private_bytes;
        auto& secret_bytes=private_bytes.k;
        auto& r_bytes=private_bytes.r;

        if (deterministic) {
            if (!suite->derive_secret(s_seed, 64, keyset_id.c_str(),
                                      counter + i, secret_bytes)) {
                ESP_LOGE(TAG, "derive_secret failed at counter %lu",
                         (unsigned long)(counter + i));
                return false;
            }
            if (!suite->derive_r(s_seed, 64, keyset_id.c_str(),
                                 counter + i, r_bytes)) {
                ESP_LOGE(TAG, "derive_r failed at counter %lu",
                         (unsigned long)(counter + i));
                return false;
            }
        } else {
            esp_fill_random(secret_bytes, 32);
            esp_fill_random(r_bytes, 32);
        }

        unsigned char point[33];
        std::optional<std::string> spend_info;
        std::string secret;
        if(v3) {
            secp256k1_pubkey pub;size_t len=33;
            if(!deterministic) {
                for(int tries=0;tries<8&&!secp256k1_ec_seckey_verify(ctx_,secret_bytes);tries++)
                    esp_fill_random(secret_bytes,32);
            }
            if(!secp256k1_ec_pubkey_create(ctx_,&pub,secret_bytes)||
               !secp256k1_ec_pubkey_serialize(ctx_,point,&len,&pub,SECP256K1_EC_COMPRESSED))return false;
            char hex[67];bytes_to_hex(point,33,hex);secret=hex;
            bytes_to_hex(secret_bytes,32,hex);
            spend_info=std::string("{\"k\":\"")+hex+"\"}";
            volatile char* wipe=hex;for(unsigned j=0;j<sizeof(hex);j++)wipe[j]=0;
        } else {
            char hex[65];bytes_to_hex(secret_bytes,32,hex);secret=hex;
        }
        const unsigned char* message=v3?point:reinterpret_cast<const unsigned char*>(secret.data());
        const size_t message_len=v3?33:secret.size();

        unsigned char B_ser[CASHU_MAX_POINT_LEN];
        size_t B_len = sizeof(B_ser);
        bool blinded = suite->blind((void*)ctx_,
                                    message, message_len, r_bytes, 32, B_ser, &B_len);
        // A random r can fall outside the suite's scalar range (~55% odds
        // against the BLS12-381 Fr order); the deterministic path already
        // rejection-samples inside derive_r, so only random r retries here.
        for (int retry = 0; !blinded && !deterministic && retry < 16; retry++) {
            esp_fill_random(r_bytes, 32);
            B_len = sizeof(B_ser);
            blinded = suite->blind((void*)ctx_,
                                   message, message_len, r_bytes, 32, B_ser, &B_len);
        }
        if (!blinded) {
            ESP_LOGE(TAG, "blind_message failed");
            return false;
        }

        char r_hex[65];
        bytes_to_hex(r_bytes, 32, r_hex);
        char B_hex[CASHU_MAX_POINT_LEN * 2 + 1];
        bytes_to_hex(B_ser, B_len, B_hex);

        out.outputs.push_back(BlindedMessage{amt, std::string(B_hex), keyset_id});
        out.secrets.push_back(secret);
        out.spend_info.push_back(std::move(spend_info));
        out.blinding_factors.push_back(std::string(r_hex));
    }

    return true;
}

// -------------------------------------------------------------------------
// Unblinding (NUT-00) + NUT-12 DLEQ verification
// -------------------------------------------------------------------------

bool Wallet::keyset_key_hex_for_amount(const Keyset& ks, uint64_t amount,
                                       std::string& out_hex) const
{
    auto key_it = ks.keys.find(amount);
    if (key_it == ks.keys.end()) {
        ESP_LOGE(TAG, "no key for amount %llu in keyset %s",
                 (unsigned long long)amount, ks.id.c_str());
        return false;
    }
    out_hex = key_it->second;
    return true;
}

bool Wallet::unblind_signatures(const std::vector<BlindSignature>& signatures,
                                const BlindingData& blinding,
                                const Keyset& keyset,
                                std::vector<Proof>& proofs_out)
{
    if (signatures.size() != blinding.outputs.size() ||
        signatures.size() != blinding.blinding_factors.size() ||
        signatures.size() != blinding.secrets.size()) {
        ESP_LOGE(TAG, "signature count (%d) != output count (%d)",
                 (int)signatures.size(), (int)blinding.outputs.size());
        return false;
    }

    proofs_out.clear();

    const cashu_suite_t* suite = suite_for_id(keyset.id);
    if (!suite) {
        ESP_LOGE(TAG, "unblind: no crypto suite for keyset %s", keyset.id.c_str());
        return false;
    }
    const size_t plen = suite->point_len;
    const size_t klen = suite->mint_key_len;
    if (plen > CASHU_MAX_POINT_LEN || klen > CASHU_MAX_MINTKEY_LEN) {
        ESP_LOGE(TAG, "unblind: suite point/key length too large");
        return false;
    }

    // For suites with intrinsic verification (v3 pairing): collect
    // (K, unblinded C, secret) per signature and verify the whole mint
    // response in ONE batch call after the loop — the Alice-side
    // equivalent of the per-signature DLEQ check.
    const bool retained_bls = suite == &cashu_suite_bls;
    std::vector<unsigned char> batch_Ks, batch_Cs;
    struct PrivateBytes : std::vector<unsigned char> {
        ~PrivateBytes() {
            volatile unsigned char *p = data();
            for (size_t i = 0; i < size(); i++) p[i] = 0;
        }
    } batch_rs;
    std::vector<std::vector<unsigned char>> messages(signatures.size());
    std::vector<const unsigned char*> batch_secrets;
    std::vector<size_t> batch_secret_lens;
    if (suite->verify_proofs) {
        batch_Ks.reserve(signatures.size() * klen);
        batch_Cs.reserve(signatures.size() * plen);
        batch_secrets.reserve(signatures.size());
        batch_secret_lens.reserve(signatures.size());
        if (retained_bls) batch_rs.reserve(signatures.size() * 32);
    }

    for (size_t i = 0; i < signatures.size(); i++) {
        const auto& sig = signatures[i];
        if (sig.id != keyset.id || sig.amount <= 0 ||
            (blinding.outputs[i].amount != 0 && sig.amount != blinding.outputs[i].amount)) return false;
        if (retained_bls && sig.C_.find_first_not_of("0123456789abcdef") != std::string::npos) return false;
        uint64_t amt = (uint64_t)sig.amount;

        std::string K_hex;
        if (!keyset_key_hex_for_amount(keyset, amt, K_hex))
            return false;
        unsigned char K_bytes[CASHU_MAX_MINTKEY_LEN];
        if (K_hex.size() != klen * 2 || !hex_to_bytes(K_hex.c_str(), K_bytes, klen)) {
            ESP_LOGE(TAG, "invalid mint key hex");
            return false;
        }

        unsigned char C__bytes[CASHU_MAX_POINT_LEN];
        if (sig.C_.size() != plen * 2 || !hex_to_bytes(sig.C_.c_str(), C__bytes, plen)) {
            ESP_LOGE(TAG, "invalid C_ hex");
            return false;
        }

        unsigned char r_bytes[32];
        if (!hex_to_bytes(blinding.blinding_factors[i].c_str(), r_bytes, 32)) {
            ESP_LOGE(TAG, "invalid blinding factor hex");
            return false;
        }

        // NUT-12: verify the DLEQ proof on the BlindSignature before we trust C_.
        if (sig.dleq) {
            if (!suite->has_dleq) {
                ESP_LOGE(TAG, "v3 signature must not include DLEQ");
                return false;
            } else {
                unsigned char e_b[32], s_b[32];
                if (!hex_to_bytes(sig.dleq->e.c_str(), e_b, 32) ||
                    !hex_to_bytes(sig.dleq->s.c_str(), s_b, 32)) {
                    ESP_LOGE(TAG, "dleq: invalid e/s hex on sig[%d]", (int)i);
                    return false;
                }
                unsigned char B__bytes[CASHU_MAX_POINT_LEN];
                if (blinding.outputs[i].B_.size() != plen * 2 ||
                    !hex_to_bytes(blinding.outputs[i].B_.c_str(), B__bytes, plen)) {
                    ESP_LOGE(TAG, "dleq: invalid B_ hex on sig[%d]", (int)i);
                    return false;
                }
                if (!suite->verify_dleq((void*)ctx_, K_bytes, klen, B__bytes, plen,
                                        C__bytes, plen, e_b, s_b)) {
                    ESP_LOGE(TAG, "dleq verification failed for sig[%d] amount=%d",
                             (int)i, sig.amount);
                    return false;
                }
            }
        } else if (suite->has_dleq) {
            // Only DLEQ suites can "omit" anything — v3 verification is
            // intrinsic (the batch pairing check below) and carries no dleq.
#if CASHU_REQUIRE_DLEQ_FROM_MINT
            ESP_LOGE(TAG, "mint omitted DLEQ on sig[%d] amount=%d (rejecting)",
                     (int)i, sig.amount);
            return false;
#else
            ESP_LOGW(TAG, "mint omitted DLEQ on sig[%d] amount=%d",
                     (int)i, sig.amount);
#endif
        }

        unsigned char C_ser[CASHU_MAX_POINT_LEN];
        size_t C_len = sizeof(C_ser);
        if (retained_bls) {
            memcpy(C_ser, C__bytes, plen);
            C_len = plen;
            batch_rs.insert(batch_rs.end(), r_bytes, r_bytes+32);
        } else if (!suite->unblind((void*)ctx_, C__bytes, plen, r_bytes, 32,
                            K_bytes, klen, C_ser, &C_len)) {
            ESP_LOGE(TAG, "unblind failed");
            return false;
        }
        char C_hex[CASHU_MAX_POINT_LEN * 2 + 1];
        bytes_to_hex(C_ser, C_len, C_hex);

        if (suite->verify_proofs) {
            batch_Ks.insert(batch_Ks.end(), K_bytes, K_bytes + klen);
            batch_Cs.insert(batch_Cs.end(), C_ser, C_ser + C_len);
            Proof message;message.id=keyset.id;message.secret=blinding.secrets[i];
            if(!proof_secret_bytes(message,messages[i]))return false;
            batch_secrets.push_back(messages[i].data());
            batch_secret_lens.push_back(messages[i].size());
        }

        Proof proof;
        proof.id = keyset.id;
        proof.amount = sig.amount;
        proof.secret = blinding.secrets[i];
        if(keyset_version(keyset.id)==KeysetVersion::v3) {
            if(i>=blinding.spend_info.size()||!blinding.spend_info[i])return false;
            proof.spend_info=blinding.spend_info[i];
        }
        if (!retained_bls) proof.C = std::string(C_hex);
        // Attach the DLEQ for later forwarding (NUT-12 Carol-mode) — only for
        // DLEQ suites: a spurious v3 dleq must not end up in our tokens.
        if (suite->has_dleq && sig.dleq &&
            blinding.blinding_factors[i].size() == 64) {
            proof.dleq = DLEQ{
                sig.dleq->e,
                sig.dleq->s,
                blinding.blinding_factors[i]
            };
        }
        proofs_out.push_back(std::move(proof));
    }

    if (retained_bls && !batch_secrets.empty()) {
        if (!cashu_bls_unblind_verify(batch_secrets.size(), batch_Ks.data(), batch_Cs.data(),
                                     batch_rs.data(), batch_secrets.data(), batch_secret_lens.data(),
                                     batch_Cs.data())) {
            ESP_LOGE(TAG, "BLS mint-response verification failed");
            proofs_out.clear();
            return false;
        }
        for (size_t i = 0; i < proofs_out.size(); i++) {
            char encoded[97];
            bytes_to_hex(batch_Cs.data()+48*i, 48, encoded);
            proofs_out[i].C = encoded;
        }
    } else if (suite->verify_proofs && !batch_secrets.empty()) {
        if (!suite->verify_proofs((void*)ctx_, batch_secrets.size(),
                                  batch_Ks.data(), batch_Cs.data(),
                                  batch_secrets.data(),
                                  batch_secret_lens.data())) {
#if CASHU_REQUIRE_PROOF_VERIFY
            ESP_LOGE(TAG, "proof verification failed (%d unblinded sigs)",
                     (int)batch_secrets.size());
            return false;
#else
            ESP_LOGW(TAG, "proof verification failed (%d unblinded sigs)",
                     (int)batch_secrets.size());
#endif
        }
    }

    return true;
}

} // namespace cashu
