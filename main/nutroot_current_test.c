/* Cashu NUTs be719fba0d1d687a9dbe64e4ef8d56774b04f899 (2026-12-12).
 * Expected values copied from upstream NUT-00/10/13/28 fixtures. */
#include "nutroot_current_test.h"
#include "nutroot.h"
#include "nutroot_prepare.h"
#include "cashu_suite.h"
#include "hex.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_nucula.h>
#ifdef ESP_PLATFORM
#include <esp_log.h>
#define REPORT(...) ESP_LOGI("nutroot_current", __VA_ARGS__)
#else
#define REPORT(...) do { printf(__VA_ARGS__); puts(""); } while (0)
#endif
#define CHECK(e) do { if (!(e)) { REPORT("FAILED at line %d: %s", __LINE__, #e); return 0; } } while (0)
static int equal_hex(const unsigned char *bytes, size_t n, const char *hex) {
    unsigned char expected[96];
    return n <= sizeof(expected) && hex_to_bytes(hex, expected, n) && !memcmp(bytes,expected,n);
}
static int public_key(const secp256k1_context *ctx, const unsigned char sk[32], unsigned char out[33]) {
    secp256k1_pubkey p; size_t n=33;
    return secp256k1_ec_pubkey_create(ctx,&p,sk) && secp256k1_ec_pubkey_serialize(ctx,out,&n,&p,SECP256K1_EC_COMPRESSED);
}
int nutroot_current_run_tests(const secp256k1_context *ctx) {
    unsigned char id[33], secrets[2][33], signatures[2][48], blinds[2][48], ys[2][48];
    unsigned char txhash[32], digest[32], one[32]={0}; one[31]=1;
    CHECK(hex_to_bytes("022546ab0a2dee9f79510f4e20a4e3d9e894a97361047c594902573a7e64f9d701",id,33));
    CHECK(hex_to_bytes("0240c186f3e19f6f8cd00db81c5266d5c74ddca48ff848efd0e3e125b2846f30d9",secrets[0],33));
    CHECK(hex_to_bytes("a33dd4de26ea950060ae5c45bdc408d72aaf51ba9f4ccdeee4a040df067ca87c799a406fec88c2a328b75b290e27f7b6",signatures[0],48));
    CHECK(hex_to_bytes("b42a0bcc39598db1dca617aeea6bc367f2566636826dc961a54faae15b3b8d10afc1cb0206e70ab3b0e12c2b9478cd55",blinds[0],48));
    CHECK(hex_to_bytes("0385fe6eb0608c6b5241e0fd86ebbd5dd30a6a97a0014a110c0c6297001147e5be",secrets[1],33));
    CHECK(hex_to_bytes("84c2b06e690cf434f38bca886cfe2ca2d8739231f14b350d907bd4dd62ef901c0c99453d30651d43727cdbb2f07fd1b3",signatures[1],48));
    CHECK(hex_to_bytes("a14669f181e074cc466e2a165c47ab7db5b3939e42b349f1201874033943ef279f36476e627ab1c937e8ea6a76448fc2",blinds[1],48));
    for (unsigned i=0;i<2;i++) {
        size_t len=48; CHECK(cashu_suite_bls.blind(NULL,secrets[i],33,one,32,ys[i],&len));
    }
    CHECK(equal_hex(ys[0],48,"90f53b3088936b80ecfcc065a0746c5c1843ffd4527dbe3b9aba5a6109aed338ddc0f109511e9dfd37342aa99dd816d8"));
    nutroot_input_t inputs[2]={
        {.amount=8,.keyset_id=id,.keyset_id_len=33,.secret=secrets[0],.secret_len=33,.C=signatures[0],.C_len=48,.Y=ys[0],.Y_len=48},
        {.amount=4,.keyset_id=id,.keyset_id_len=33,.secret=secrets[1],.secret_len=33,.C=signatures[1],.C_len=48,.Y=ys[1],.Y_len=48}};
    nutroot_output_t outputs[2]={
        {.amount=4,.keyset_id=id,.keyset_id_len=33,.B_=blinds[0],.B_len=48},
        {.amount=4,.keyset_id=id,.keyset_id_len=33,.B_=blinds[1],.B_len=48}};
    nutroot_tx_t tx={.proof_inputs=inputs,.n_proof_inputs=1,.blinded_outputs=outputs,.n_blinded_outputs=2};
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"e88d16feadb0abc0cf4a08a7f5929a3a7c5e595f8d4e659d9ba66086aead402e"));
    CHECK(nutroot_input_digest(txhash,&inputs[0],digest)&&equal_hex(digest,32,"88a664e4f25fbd76baf5846221aa8f9d95beb0341f67d5458332e4f6809abcde"));
    inputs[0].witness="{\"signatures\":[\"3c2ce5dc36aea01a9b9f44287ef12e67a7fb0e0113720c3a000b5942835426e6635b09c087dbd30bde77ddf03b43b87858b3d2bf29d4b3ca7895f73e4839d3c2\"]}";
    CHECK(nutroot_verify_transaction(ctx,&tx,2000000000));
    outputs[0].amount++; CHECK(!nutroot_verify_transaction(ctx,&tx,2000000000)); outputs[0].amount--;
    tx.n_proof_inputs=2; outputs[0].amount=8;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"9430a89c2db9df2a8c645369ea6f8ca1100f21b3c365ac0bb153422d2fd7e483"));
    CHECK(nutroot_input_digest(txhash,&inputs[0],digest)&&equal_hex(digest,32,"56a8a7ea8c0e785f2c4b77b99648daca04f7e110dac4c86b2d6372a34ce9393e"));
    inputs[0].witness="{\"signatures\":[\"d390c4ad38c949c3dceb1d6a75de4bbb68291e2a72a4abef26ea3a0d373a24840572aef6d4359f8baea1ae2ed62336c8d833e91aaf3e78f32c7cf9c0581c3552\"]}";
    CHECK(nutroot_input_digest(txhash,&inputs[1],digest)&&equal_hex(digest,32,"681a5a9f1881a685e5e8fb0d33dabd7c8987bf78a1e9424bb4535d124dfe6877"));
    inputs[1].witness="{\"signatures\":[\"f608bb156579e85c5788de9e7d89e10a0aeb39ba6983bc352583406cd8eab1743cdb1eb0b7fb31f2679a2f0c4138b72cfbc92888d409af26c4109016a378a74a\"]}";
    CHECK(nutroot_verify_transaction(ctx,&tx,2000000000));
    const unsigned char *saved_y=inputs[1].Y;
    inputs[1].Y=inputs[0].Y;CHECK(!nutroot_tx_digest(&tx,txhash));inputs[1].Y=saved_y;
    const unsigned char *saved_b=outputs[1].B_;
    outputs[1].B_=outputs[0].B_;CHECK(!nutroot_tx_digest(&tx,txhash));outputs[1].B_=saved_b;
    const char *saved=inputs[1].witness; inputs[1].witness=inputs[0].witness;
    CHECK(!nutroot_verify_transaction(ctx,&tx,2000000000)); inputs[1].witness=saved;
    unsigned char prefix=secrets[0][0];secrets[0][0]=4;
    CHECK(!nutroot_verify_transaction(ctx,&tx,2000000000));secrets[0][0]=prefix;
    id[0]=3;CHECK(!nutroot_verify_transaction(ctx,&tx,2000000000));id[0]=2;
    size_t oldlen=inputs[0].Y_len;inputs[0].Y_len=SIZE_MAX;CHECK(!nutroot_tx_digest(&tx,txhash));inputs[0].Y_len=oldlen;
    unsigned char lock_key[33];
    CHECK(hex_to_bytes("0292905560a6a511a13e383ee27e220aeffc85b7a7bc293e6935b1d3678d209812",lock_key,33));
    nutroot_quote_t mint={.amount=8,.quote_id="quote-mint-0001",.lock_key=lock_key};
    tx.n_proof_inputs=0;tx.mint_quote_inputs=&mint;tx.n_mint_quote_inputs=1;tx.n_blinded_outputs=1;outputs[0].amount=8;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"37e64e944b7580653f44cfa06b416fac9a548d5bbf372e6545c9c982e5a3a70f"));
    CHECK(nutroot_quote_input_digest(txhash,&mint,digest)&&equal_hex(digest,32,"b8218d99fe1d3138c16230ed0b119a8ea8a17975131fedd9b7459f2af9aa483a"));
    nutroot_quote_t repeated_quotes[2]={mint,mint};
    tx.mint_quote_inputs=repeated_quotes;tx.n_mint_quote_inputs=2;
    CHECK(!nutroot_tx_digest(&tx,txhash));tx.mint_quote_inputs=&mint;tx.n_mint_quote_inputs=1;

    mint.amount=4;mint.issued=3;mint.quote_id="quote-mint-0004";outputs[0].amount=4;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"90d943e1f02938e5d50a7ead9f04ec1a633bc207bf7976f54569632db62d8d4d"));
    CHECK(nutroot_quote_input_digest(txhash,&mint,digest)&&equal_hex(digest,32,"7754960e452ae522213f1112c6eb5946b0bac278b0a307e38927d59531ed558e"));
    CHECK(nutroot_verify_witness(ctx,lock_key,digest,"{\"signatures\":[\"c6709751b0d3c14fef333326f4cd9d45c7af327ea4659a7b4637e92d9a82b0f6c25a4bce9e99385f40f39ea6fe26af9ba07bfaf2c378f2f47a1eb2d474a0a7a6\"]}",2000000000));
    mint.issued=0;CHECK(nutroot_tx_digest(&tx,txhash)&&!equal_hex(txhash,32,"90d943e1f02938e5d50a7ead9f04ec1a633bc207bf7976f54569632db62d8d4d"));
    tx.n_mint_quote_inputs=0;tx.n_proof_inputs=1;tx.n_blinded_outputs=0;
    nutroot_quote_t melt={.amount=8,.quote_id="quote-melt-0001"};tx.melt_quote_outputs=&melt;tx.n_melt_quote_outputs=1;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"f2fd9eaf27d572e47d776bd09856f760b3bb18338a9b497bee18b5ebec804048"));
    CHECK(nutroot_input_digest(txhash,&inputs[0],digest)&&equal_hex(digest,32,"e5bde063cdeb9187aafc8e521a63c3463188836ff8e1c6575e60c5a045f620b6"));
    repeated_quotes[0]=repeated_quotes[1]=melt;
    tx.melt_quote_outputs=repeated_quotes;tx.n_melt_quote_outputs=2;
    CHECK(!nutroot_tx_digest(&tx,txhash));tx.melt_quote_outputs=&melt;tx.n_melt_quote_outputs=1;

    melt.quote_id="quote-melt-0002";outputs[0].amount=outputs[1].amount=0;tx.n_blinded_outputs=2;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"6649c7b016115b0d7f94fecef9af59ed616a32bb3e9f0313222427d29d087b80"));
    inputs[0].witness="{\"signatures\":[\"8129d244fa8d370a70c511f934788f2327f35739b8a60dac4545f190882a72774a947323ef6399d3e5e16e8687810549c19dcaab054f700caf05cbcd2e9c457b\"]}";CHECK(nutroot_verify_transaction(ctx,&tx,2000000000));
    melt.quote_id="quote-melt-0003";melt.has_fee_index=1;tx.n_blinded_outputs=0;
    CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"ce3fff2131053b7a062c0edd1c3f8b0f63d32b272802b4926e148aa1c811c938"));
    melt.fee_index=1;CHECK(nutroot_tx_digest(&tx,txhash)&&equal_hex(txhash,32,"333e212a256868bca7624df989a90a55e812b173269dd5e42ab9845b11179f9f"));
    unsigned char point[33],input_digest[32],leaf[514],lh[32],root[32];nutroot_leaf_t parsed;
    CHECK(hex_to_bytes("02d310a4d661e3158e7d360617e739d6bacbf015431b24a43168db0ab99ef8f828",point,33));
    CHECK(hex_to_bytes("e1d7170b89a2b6eedec90453e32b6c320dfadd590e6a6454bddec95a0e3834cd",input_digest,32));
    const char *script="{\"leaf\":\"00020200010104002102e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1306000468a3be80\",\"control\":{\"K\":\"03a3e12cc077e5605f36441046f50c114fcc883b079a34028bed66732e3a419e51\",\"path\":[]},\"signatures\":[\"8e78d060669184b2aad25d26dc7b332c3c75c4f669d3cfcb39c203e84ebaa8db61e8b28e161b2009b524c3bd8f554aaa498e7bf583b2870948b2c17bbca0dc7e\"]}";
    CHECK(nutroot_verify_witness(ctx,point,input_digest,script,2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,script,0));
    CHECK(nutroot_verify_witness(ctx,point,input_digest,"{\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"]}",2000000000));
    size_t len=49;CHECK(hex_to_bytes("00020200010104002102e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1306000468a3be80",leaf,len));
    CHECK(nutroot_leaf_hash(leaf,len,lh)&&nutroot_script_digest(input_digest,lh,digest));
    CHECK(equal_hex(digest,32,"e3b48916cf9e794ad1242edf3120d354cdd252057e2f685f4afef082fe9b5545"));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"],\"extra\":1}",2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"],\"preimage\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"],\"control\":{}}",2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"],\"signatures\":[\"619e0726595b5adff06cc3e6ea1c409f10f7b064cf8888f0eed0efbac854eabf4632642930bdc7c4d7d983379301a4f263991dbd19d96e5ebcfab9e8583bd510\"]}",2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"leaf\":\"00020200010104002102e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1306000468a3be80\",\"control\":{\"K\":\"03a3e12cc077e5605f36441046f50c114fcc883b079a34028bed66732e3a419e51\",\"path\":[]},\"signatures\":[\"8e78d060669184b2aad25d26dc7b332c3c75c4f669d3cfcb39c203e84ebaa8db61e8b28e161b2009b524c3bd8f554aaa498e7bf583b2870948b2c17bbca0dc7e\",\"bad\"]}",2000000000));
    CHECK(!nutroot_verify_witness(ctx,point,input_digest,"{\"leaf\":\"00020200010104002102e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1306000468a3be80\",\"control\":{\"K\":\"03a3e12cc077e5605f36441046f50c114fcc883b079a34028bed66732e3a419e51\",\"path\":[]},\"signatures\":[\"8e78d060669184b2aad25d26dc7b332c3c75c4f669d3cfcb39c203e84ebaa8db61e8b28e161b2009b524c3bd8f554aaa498e7bf583b2870948b2c17bbca0dc7e\",123]}",2000000000));
    CHECK(hex_to_bytes("00010200010104002102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9090004deadbeef",leaf,49)&&!nutroot_leaf_parse(ctx,leaf,49,&parsed));
    CHECK(hex_to_bytes("00ff0200010104002102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",leaf,42)&&!nutroot_leaf_parse(ctx,leaf,42,&parsed));
    CHECK(hex_to_bytes("000408002064451ff981aa92887b070762e97302df00a0ab97a853c323394b0a9cfaf46fae",leaf,37)&&nutroot_leaf_parse(ctx,leaf,37,&parsed)&&parsed.type==NUTROOT_LEAF_COMMIT);
    CHECK(hex_to_bytes("00040200010108002064451ff981aa92887b070762e97302df00a0ab97a853c323394b0a9cfaf46fae",leaf,41)&&!nutroot_leaf_parse(ctx,leaf,41,&parsed));
    unsigned char hashes[9*32]={0};CHECK(!nutroot_merkle_root(hashes,9,root));CHECK(!nutroot_root_from_path(hashes,hashes,4,root));
    /* NUT-10 ordered signatures: every entry must verify, even after n. */
    static const struct { const char *leaf, *signatures; int valid; } ordered[] = {
        {"00010200010204004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"828e384961cb05a019d18a9b0512e7ca83aa2c243d42f91ed674073a3712433c6c5a2c2a3618a24f6d819b81ce3a78403a21fd0f0f8664487ef06cf98ef45275\",\"f1c05e1cebb17b327f4905626a2226831346c2e1d18150c6d561e2f11f34112fcc4c880e39c545e36408c60fc0a792d6ff2dacfd7ea52bd14b805e459cb835de\"]",1},
        {"00010200010204004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"f1c05e1cebb17b327f4905626a2226831346c2e1d18150c6d561e2f11f34112fcc4c880e39c545e36408c60fc0a792d6ff2dacfd7ea52bd14b805e459cb835de\",\"828e384961cb05a019d18a9b0512e7ca83aa2c243d42f91ed674073a3712433c6c5a2c2a3618a24f6d819b81ce3a78403a21fd0f0f8664487ef06cf98ef45275\"]",0},
        {"00010200010204004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"828e384961cb05a019d18a9b0512e7ca83aa2c243d42f91ed674073a3712433c6c5a2c2a3618a24f6d819b81ce3a78403a21fd0f0f8664487ef06cf98ef45275\",\"828e384961cb05a019d18a9b0512e7ca83aa2c243d42f91ed674073a3712433c6c5a2c2a3618a24f6d819b81ce3a78403a21fd0f0f8664487ef06cf98ef45275\"]",0},
        {"00010200010104004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"5c8e2a2f05a0bb83ac4e5b0e1843c075be39796ef923728905e60616b48905c0364da419e21264de404280cfed6c384988471e31455fa69a81deef7259454708\"]",1},
        {"00010200010104004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"275ccc36ed6153101160d0f6d647020af531268d4911bb46a11b9ee7d45d11f2090840fd206b78476b7f82a757372fef6d4e764cf69b63e261f8c9031e176e4b\"]",1},
        {"00010200010104004202f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f902e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13","[\"5c8e2a2f05a0bb83ac4e5b0e1843c075be39796ef923728905e60616b48905c0364da419e21264de404280cfed6c384988471e31455fa69a81deef7259454708\",\"f1c05e1cebb17b327f4905626a2226831346c2e1d18150c6d561e2f11f34112fcc4c880e39c545e36408c60fc0a792d6ff2dacfd7ea52bd14b805e459cb835de\"]",0},
    };
    unsigned char internal[33];
    CHECK(hex_to_bytes("02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",internal,33));
    for (size_t i=0;i<sizeof(ordered)/sizeof(ordered[0]);i++) {
        size_t length=strlen(ordered[i].leaf)/2;
        CHECK(hex_to_bytes(ordered[i].leaf,leaf,length)&&nutroot_leaf_hash(leaf,length,lh)&&
              nutroot_tweak_pubkey(ctx,internal,lh,point));
        char witness[1600];
        snprintf(witness,sizeof(witness),"{\"leaf\":\"%s\",\"control\":{\"K\":\"02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\",\"path\":[]},\"signatures\":%s}",ordered[i].leaf,ordered[i].signatures);
        CHECK(nutroot_verify_witness(ctx,point,input_digest,witness,2000000000)==ordered[i].valid);
    }
    /* Raw x-coordinate ECDH and NUT-28 slot derivation. */
    unsigned char e[32],p[32],E[33],P[33],zx[32],other[32],r[32];
    CHECK(hex_to_bytes("1cedb9df0c6872188b560ace9e35fd55c2532d53e19ae65b46159073886482ca",e,32));
    CHECK(hex_to_bytes("ad37e8abd800be3e8272b14045873f4353327eedeb702b72ddcc5c5adff5129c",p,32));
    CHECK(public_key(ctx,e,E)&&public_key(ctx,p,P));CHECK(nutroot_ecdh_x(ctx,e,P,zx)&&nutroot_ecdh_x(ctx,p,E,other));CHECK(!memcmp(zx,other,32));
    CHECK(equal_hex(zx,32,"40d6ba4430a6dfa915bb441579b0f4dee032307434e9957a092bbca73151df8b"));
    CHECK(nutroot_p2bk_scalar(ctx,zx,0,r));CHECK(equal_hex(r,32,"f43cfecf4d44e109872ed601156a01211c0d9eba0460d5be254a510782a2d4aa"));
    CHECK(nutroot_p2bk_scalar(ctx,zx,10,r));CHECK(equal_hex(r,32,"9de35112d62e6343d02301d8f58fef87958e99bb68cfdfa855e04fe18b95b114"));
    CHECK(!nutroot_p2bk_scalar(ctx,zx,256,r));memset(e,0,32);CHECK(!nutroot_ecdh_x(ctx,e,P,zx));
    /* Current NUT-13: explicit length framing, full u64 counters, all
     * per-proof branches, and reference rejection-loop outputs. */
    nutroot_kdf_t kdf;
    unsigned char seed[64];CHECK(hex_to_bytes("6e757431332076332074657374207365656400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",seed,64));
    CHECK(!nutroot_kdf_init(&kdf,seed,64,id,8));
    CHECK(!nutroot_kdf_init(&kdf,seed,64,NULL,0));
    CHECK(!nutroot_kdf_init(&kdf,seed,32,id,33));
    CHECK(nutroot_kdf_init(&kdf,seed,64,id,33));
    static const char *keys[]={"930c88ad9dc8531c147862d4ef9c0981200ff1f510c0a9e1c024db725a1d56c6","a2ac179175fc3bb7c8cf05542193017a0d33b3316ea5d8a97777c7660d2a55b6","fec1f9c77a85ea144b6ea2ecd90a61a226855b4ed692a7e8c7db7afb600f7205","1aa7018e67ac4655d3d6dd120a2c715adb6bcd6b54dbf90a685ae452916edb61"};
    static const char *factors[]={"4381a54d5fb006bf9cd63a30e857f0ef4b58a5a123c7cd8909099abe77d5736e","2349fa461401f98e1ffa80d34baf1c11bbe62014bbd076985229f0706cda83f1","7121cd4ce638011afaea356eefe1834b03a86080064c7c28f1eab45c32d7b06e","46186ec0f98f00aaf51a7cb59472c65e35a33f94e2785b6b384d1666b9c1759c"};
    char id_hex[67];bytes_to_hex(id,33,id_hex);
    for(unsigned i=0;i<4;i++) {
        CHECK(cashu_suite_bls.derive_secret(seed,64,id_hex,i,p)&&equal_hex(p,32,keys[i]));
        CHECK(cashu_suite_bls.derive_r(seed,64,id_hex,i,r)&&equal_hex(r,32,factors[i]));
        CHECK(nutroot_kdf_derive(&kdf,i,0,0,p)&&equal_hex(p,32,keys[i]));
        CHECK(nutroot_kdf_derive(&kdf,i,1,0,r)&&equal_hex(r,32,factors[i]));
    }
    CHECK(nutroot_kdf_derive(&kdf,0,2,0,p)&&equal_hex(p,32,"c4b697b346799e55a80ba7a0b6f7670a7f62a985c97de685dc693e87dc6d137a"));
    CHECK(nutroot_kdf_derive(&kdf,0,3,2,p)&&equal_hex(p,32,"520f39607492fad03cf0b2c44929680ef3b0955adf20a9b2d9b64b18bffaeaa4"));
    CHECK(nutroot_kdf_derive(&kdf,UINT64_MAX,0,0,p)&&nutroot_kdf_derive(&kdf,UINT32_MAX,0,0,r)&&memcmp(p,r,32));
    CHECK(!nutroot_kdf_derive(&kdf,0,5,0,p));
    nutroot_kdf_clear(&kdf);CHECK(!nutroot_kdf_derive(&kdf,0,0,0,p));
    unsigned char mint_identity[33];
    CHECK(hex_to_bytes("0338596797cef0627f653cd6568387361b00314add55d9f1ea9c94f46ae421e3da",mint_identity,33));
    CHECK(nutroot_kdf_init(&kdf,seed,64,mint_identity,33));
    CHECK(nutroot_kdf_derive(&kdf,0,4,0,p)&&equal_hex(p,32,"8140af6b627ddf38f9148c7266dca12d396de9266859648df699727c5b205a99"));
    CHECK(nutroot_kdf_derive(&kdf,1,4,0,p)&&equal_hex(p,32,"5980da641d9391abed79f528dbea0b85a61cff419bc93bce744d105779413b7a"));
    CHECK(!nutroot_kdf_derive(&kdf,0,0,0,p)&&!nutroot_kdf_derive(&kdf,0,4,1,p));
    nutroot_kdf_clear(&kdf);
    memset(p,0,32);p[31]=7;CHECK(nutroot_nums_key(ctx,p,P));
    CHECK(equal_hex(P,33,"028edfebd6fdea3e1d89359af20868a2e76315b36cdb1a79de497a1757ca7bd407"));
    CHECK(nutroot_nums_verify(ctx,p,P));p[31]=8;CHECK(!nutroot_nums_verify(ctx,p,P));p[31]=0;CHECK(!nutroot_nums_key(ctx,p,P));
    CHECK(secp256k1_nucula_sqrt_compare(64));
    REPORT("current proposal: transcript, per-input witnesses, routing, script binding, strict witnesses, caps and ECDH vectors OK");
    return 1;
}
#ifdef NUCULA_HOST_TEST_MAIN
int main(void) {
    secp256k1_context *ctx=secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    for(unsigned opt=0;opt<64;opt=opt==0?15:opt==15?31:opt==31?63:64) {
        nutroot_set_optimizations(opt);if(!nutroot_current_run_tests(ctx))return 1;
    }
    secp256k1_context_destroy(ctx);return 0;
}
#endif

#ifdef ESP_PLATFORM
#include "cashu_suite.h"
#include "crypto_bls.h"
#include "crypto_bls_test.h"
#include <blst.h>
#include <blst_aux.h>
#include <blst_mpi.h>
#include <mbedtls/sha256.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <stdlib.h>
#define CURRENT_N 10
static const unsigned char BLS_DST[]="CASHU_BLS12_381_G1_XMD:SHA-256_SSWU_RO_";
typedef struct {
    unsigned char e[32], E[33], K[33], root[32], point[33], spend_sk[32];
    unsigned char leaf[64]; size_t leaf_len;
    secp256k1_keypair spend_keypair;
    char witness[160];
} current_input;
typedef struct {
    current_input in[CURRENT_N];
    unsigned char Ks[CURRENT_N*96], C[CURRENT_N*48], B[CURRENT_N*48], Y[CURRENT_N*48];
    unsigned char Cblind[CURRENT_N*48], unblinded[CURRENT_N*48], rs[CURRENT_N*32];
    unsigned char out_secrets[CURRENT_N][33], receiver_sk[32], receiver_pk[33];
    const unsigned char *secrets[CURRENT_N], *outputs[CURRENT_N];size_t lengths[CURRENT_N];
    nutroot_input_t inputs[CURRENT_N];nutroot_output_t outs[CURRENT_N];nutroot_tx_t tx;
} current_work;
static void fixture_scalar(const char *label,unsigned index,unsigned attempt,unsigned char sk[32]) {
    char message[80];int n=snprintf(message,sizeof(message),"nucula/current/%s/%u/%u",label,index,attempt);
    mbedtls_sha256((unsigned char *)message,(size_t)n,sk,0);
}
static int recover_current(const secp256k1_context *ctx,current_work *w,int retain) {
    for(size_t i=0;i<CURRENT_N;i++) {
        current_input *in=&w->in[i];unsigned char shared[32],r[32],K[33],root[32],t[32],P[33];
        nutroot_leaf_t leaf;
        memcpy(in->spend_sk,w->receiver_sk,32);
        if(!nutroot_ecdh_x(ctx,w->receiver_sk,in->E,shared)||!nutroot_p2bk_scalar(ctx,shared,0,r)||
           !secp256k1_ec_seckey_tweak_add(ctx,in->spend_sk,r)||!public_key(ctx,in->spend_sk,K)||memcmp(K,in->K,33)||
           !nutroot_leaf_parse(ctx,in->leaf,in->leaf_len,&leaf)||!nutroot_leaf_hash(in->leaf,in->leaf_len,root))return 0;
        if(retain) {
            secp256k1_pubkey point;size_t length=33;
            if(!nutroot_tweak_scalar(K,root,t)||!secp256k1_ec_seckey_tweak_add(ctx,in->spend_sk,t)||
               !secp256k1_keypair_create(ctx,&in->spend_keypair,in->spend_sk)||
               !secp256k1_keypair_pub(ctx,&point,&in->spend_keypair)||
               !secp256k1_ec_pubkey_serialize(ctx,P,&length,&point,SECP256K1_EC_COMPRESSED)||memcmp(P,in->point,33))return 0;
        } else if(!nutroot_tweak_pubkey(ctx,K,root,P)||memcmp(P,in->point,33)||!nutroot_tweak_seckey(ctx,in->spend_sk,root))return 0;
    }
    return 1;
}
static int sign_current(const secp256k1_context *ctx,current_work *w,int retain) {
    unsigned char transaction[32],digest[32],sig[64],aux[32]={0};char hex[129];
    if(!nutroot_tx_digest(&w->tx,transaction))return 0;
    for(size_t i=0;i<CURRENT_N;i++) {
        if(!nutroot_input_digest(transaction,&w->inputs[i],digest))return 0;
        int ok=retain?secp256k1_schnorrsig_sign32(ctx,sig,digest,&w->in[i].spend_keypair,aux):nutroot_sign_digest(ctx,w->in[i].spend_sk,digest,sig);
        if(!ok)return 0;
        bytes_to_hex(sig,64,hex);snprintf(w->in[i].witness,sizeof(w->in[i].witness),"{\"signatures\":[\"%s\"]}",hex);
        w->inputs[i].witness=w->in[i].witness;
    }
    return 1;
}
#define TIMED(label,reps,...) do { \
    int64_t total=0,minimum=INT64_MAX,maximum=0; \
    for(int repeat=0;repeat<(reps);repeat++) { \
        int64_t start=esp_timer_get_time(); __VA_ARGS__; int64_t elapsed=esp_timer_get_time()-start; \
        total+=elapsed;if(elapsed<minimum)minimum=elapsed;if(elapsed>maximum)maximum=elapsed;vTaskDelay(2); \
    } \
    REPORT("%-29s x%d mean %lld min %lld max %lld us",label,reps,total/(reps),minimum,maximum); \
} while(0)
void nutroot_current_benchmark(const secp256k1_context *ctx) {
    current_work *w=calloc(1,sizeof(*w));if(!w){REPORT("FAILED: fixture allocation");return;}
    int ok=1;unsigned char keyset_id[33]={2};
    fixture_scalar("receiver",0,0,w->receiver_sk);ok&=public_key(ctx,w->receiver_sk,w->receiver_pk);
    for(size_t i=0;i<CURRENT_N&&ok;i++) {
        current_input *in=&w->in[i];unsigned char shared[32],r[32],out_sk[32];
        fixture_scalar("ephemeral",i,0,in->e);ok&=public_key(ctx,in->e,in->E);
        ok&=nutroot_ecdh_x(ctx,in->e,w->receiver_pk,shared)&&nutroot_p2bk_scalar(ctx,shared,0,r);
        memcpy(in->spend_sk,w->receiver_sk,32);ok&=secp256k1_ec_seckey_tweak_add(ctx,in->spend_sk,r)&&public_key(ctx,in->spend_sk,in->K);
        in->leaf_len=sizeof(in->leaf);ok&=nutroot_leaf_build(NUTROOT_LEAF_THRESHOLD,1,w->receiver_pk,1,0,NULL,in->leaf,&in->leaf_len)&&
              nutroot_leaf_hash(in->leaf,in->leaf_len,in->root)&&nutroot_tweak_pubkey(ctx,in->K,in->root,in->point);
        fixture_scalar("output",i,0,out_sk);ok&=public_key(ctx,out_sk,w->out_secrets[i]);
        w->secrets[i]=in->point;w->outputs[i]=w->out_secrets[i];w->lengths[i]=33;
        blst_scalar scalar;unsigned attempt=0;
        do {fixture_scalar("blinding",i,attempt++,w->rs+32*i);blst_scalar_from_bendian(&scalar,w->rs+32*i);}while(!blst_sk_check(&scalar));
        hex_to_bytes(crypto_bls_bench_key_hex(i),w->Ks+96*i,96);
        w->inputs[i]=(nutroot_input_t){.amount=1ULL<<i,.keyset_id=keyset_id,.keyset_id_len=33,.secret=in->point,.secret_len=33,.C=w->C+48*i,.C_len=48,.Y=w->Y+48*i,.Y_len=48};
        w->outs[i]=(nutroot_output_t){.amount=1ULL<<i,.keyset_id=keyset_id,.keyset_id_len=33,.B_=w->B+48*i,.B_len=48};
        size_t length=48;ok&=cashu_suite_bls.blind(NULL,w->outputs[i],33,w->rs+32*i,32,w->B+48*i,&length);
        blst_hw_acquire();
        blst_p1 point,signed_point;blst_p1_affine affine;unsigned char a[32]={0};a[0]=2+i;
        blst_hash_to_g1(&point,in->point,33,BLS_DST,sizeof(BLS_DST)-1,NULL,0);blst_p1_compress(w->Y+48*i,&point);blst_p1_mult(&signed_point,&point,a,256);blst_p1_compress(w->C+48*i,&signed_point);
        ok&=blst_p1_uncompress(&affine,w->B+48*i)==BLST_SUCCESS;blst_p1_from_affine(&point,&affine);blst_p1_mult(&signed_point,&point,a,256);blst_p1_compress(w->Cblind+48*i,&signed_point);
        blst_hw_release();vTaskDelay(2);
    }
    w->tx=(nutroot_tx_t){.proof_inputs=w->inputs,.n_proof_inputs=CURRENT_N,.blinded_outputs=w->outs,.n_blinded_outputs=CURRENT_N};
    if(!ok){REPORT("FAILED: current fixture setup");goto done;}
    REPORT("NUT-10 be719fba0d1d; 10 distinct keys, 33B point secrets, full-width factors, fresh E per receiver-keyed output; BLS=%u Nutroot=%u",cashu_bls_options(),nutroot_optimizations());
    cashu_bls_clear_key_cache();
    TIMED("BLS verify cold n=10",1,ok&=cashu_suite_bls.verify_proofs(NULL,CURRENT_N,w->Ks,w->C,w->secrets,w->lengths));
    TIMED("BLS verify warm n=10",4,ok&=cashu_suite_bls.verify_proofs(NULL,CURRENT_N,w->Ks,w->C,w->secrets,w->lengths));
    TIMED("BLS known keys fresh Y n=10",3,cashu_bls_clear_hash_cache();ok&=cashu_suite_bls.verify_proofs(NULL,CURRENT_N,w->Ks,w->C,w->secrets,w->lengths));
    TIMED("recover+sign separate n=10",3,ok&=recover_current(ctx,w,0)&&sign_current(ctx,w,0));
    ok&=nutroot_verify_transaction(ctx,&w->tx,2000000000);
    TIMED("recover+sign retained n=10",3,ok&=recover_current(ctx,w,1)&&sign_current(ctx,w,1));
    TIMED("current witnesses n=10",3,ok&=nutroot_verify_transaction(ctx,&w->tx,2000000000));
    {
        struct {unsigned char P[33*CURRENT_N],K[33*CURRENT_N],t[32*CURRENT_N];const unsigned char *roots[CURRENT_N];} *commitments=malloc(sizeof(*commitments));
        size_t bytes=secp256k1_nucula_tweak_scratch_size(CURRENT_N);void *arena=malloc(bytes);
        if(commitments&&arena) {
            for(size_t i=0;i<CURRENT_N;i++) {
                memcpy(commitments->P+33*i,w->in[i].point,33);memcpy(commitments->K+33*i,w->in[i].K,33);
                commitments->roots[i]=w->in[i].root;
                ok&=nutroot_tweak_scalar(w->in[i].K,w->in[i].root,commitments->t+32*i);
            }
            unsigned char calculated[33];
            TIMED("commitments individual n=10",3,for(size_t i=0;i<CURRENT_N;i++)ok&=nutroot_tweak_pubkey(ctx,w->in[i].K,w->in[i].root,calculated)&&!memcmp(calculated,w->in[i].point,33));
            TIMED("commitments batch n=10",3,ok&=secp256k1_nucula_verify_tweaks(ctx,CURRENT_N,commitments->P,commitments->K,commitments->t,arena,bytes));
            free(arena);arena=NULL;
            TIMED("commitments API n=10",3,ok&=nutroot_verify_commitments(ctx,CURRENT_N,commitments->P,commitments->K,commitments->roots));
            arena=malloc(bytes);
            commitments->t[31]^=1;ok&=arena&&!secp256k1_nucula_verify_tweaks(ctx,CURRENT_N,commitments->P,commitments->K,commitments->t,arena,bytes);
        } else REPORT("commitment batch unavailable: scratch allocation (no timing reported)");
        free(arena);free(commitments);
    }
    TIMED("blind fresh secrets n=10",1,for(size_t i=0;i<CURRENT_N;i++){size_t length=48;ok&=cashu_suite_bls.blind(NULL,w->outputs[i],33,w->rs+32*i,32,w->B+48*i,&length);});
    TIMED("blind cached secrets n=10",3,for(size_t i=0;i<CURRENT_N;i++){size_t length=48;ok&=cashu_suite_bls.blind(NULL,w->outputs[i],33,w->rs+32*i,32,w->B+48*i,&length);});
    TIMED("unblind+verify separate n=10",3,
        for(size_t i=0;i<CURRENT_N;i++){size_t length=48;ok&=cashu_suite_bls.unblind(NULL,w->Cblind+48*i,48,w->rs+32*i,32,w->Ks+96*i,96,w->unblinded+48*i,&length);}
        ok&=cashu_suite_bls.verify_proofs(NULL,CURRENT_N,w->Ks,w->unblinded,w->outputs,w->lengths));
    TIMED("unblind+verify retained n=10",3,ok&=cashu_bls_unblind_verify(CURRENT_N,w->Ks,w->Cblind,w->rs,w->outputs,w->lengths,w->unblinded));
    unsigned saved_bls=cashu_bls_options();
    ok&=cashu_bls_configure(saved_bls|CASHU_BLS_BATCH_INVERSE,cashu_bls_capacity());
    TIMED("unblind+verify batch inverse",3,ok&=cashu_bls_unblind_verify(CURRENT_N,w->Ks,w->Cblind,w->rs,w->outputs,w->lengths,w->unblinded));
    ok&=cashu_bls_configure(saved_bls,cashu_bls_capacity());
    {
        nutroot_kdf_t kdf;nutroot_prepared_output_t entry,entries[10];
        static const unsigned char seed[64]="synthetic preparation seed";
        ok&=nutroot_kdf_init(&kdf,seed,sizeof(seed),keyset_id,33);
        unsigned char scalar[32],K[33];
        TIMED("KDF cached prefix n=10",3,for(unsigned i=0;i<10;i++)ok&=nutroot_kdf_derive(&kdf,100+i,1,0,scalar));
        TIMED("KDF new context n=10",3,for(unsigned i=0;i<10;i++) {
            nutroot_kdf_t fresh;ok&=nutroot_kdf_init(&fresh,seed,sizeof(seed),keyset_id,33)&&nutroot_kdf_derive(&fresh,100+i,1,0,scalar);nutroot_kdf_clear(&fresh);
        });
        TIMED("prepare fresh outputs n=10",3,for(unsigned i=0;i<10;i++)ok&=nutroot_prepare_bare(ctx,&kdf,100+10*(unsigned)repeat+i,&entries[i]));
        TIMED("read prepared outputs n=10",3,for(unsigned i=0;i<10;i++){memcpy(&entry,&entries[i],sizeof(entry));ok&=entry.ready;});
        ok&=nutroot_kdf_derive(&kdf,100,2,0,scalar);
        TIMED("NUMS offset verify",5,ok&=nutroot_nums_key(ctx,scalar,K));
        for(unsigned i=0;i<10;i++)nutroot_prepared_clear(&entries[i]);
        nutroot_prepared_clear(&entry);nutroot_kdf_clear(&kdf);
    }
    /* Tight current cap: 8 leaves * at most 15 keys = 120 leaf slots.
     * Value matching tries candidates only up to the enumerated key count. */
    unsigned char shared[32],r[32],sk[32],target[33],candidate[33];
    ok&=nutroot_ecdh_x(ctx,w->receiver_sk,w->in[0].E,shared)&&nutroot_p2bk_scalar(ctx,shared,120,r);
    memcpy(sk,w->receiver_sk,32);ok&=secp256k1_ec_seckey_tweak_add(ctx,sk,r)&&public_key(ctx,sk,target);
    TIMED("leaf slot match at 120",2,
        int found=0;for(unsigned slot=1;slot<=120&&!found;slot++) {
            ok&=nutroot_p2bk_scalar(ctx,shared,slot,r);memcpy(sk,w->receiver_sk,32);
            ok&=secp256k1_ec_seckey_tweak_add(ctx,sk,r)&&public_key(ctx,sk,candidate);
            found=!memcmp(candidate,target,33);if((slot&7)==0)vTaskDelay(2);
        }ok&=found);
    /* Quantify the possible payoff of a different SHA backend before taking
     * additional peripheral locks in BLS's MPI critical section. */
    unsigned char sw[32],hw[32];unsigned char message[1024];memset(message,0xa5,sizeof(message));
    TIMED("blst SHA256 33B x100",3,for(unsigned i=0;i<100;i++)blst_sha256(sw,message,33));
    TIMED("IDF SHA256 33B x100",3,for(unsigned i=0;i<100;i++)ok&=mbedtls_sha256(message,33,hw,0)==0);
    ok&=!memcmp(sw,hw,32);
    TIMED("blst SHA256 1KiB x100",3,for(unsigned i=0;i<100;i++)blst_sha256(sw,message,sizeof(message)));
    TIMED("IDF SHA256 1KiB x100",3,for(unsigned i=0;i<100;i++)ok&=mbedtls_sha256(message,sizeof(message),hw,0)==0);
    ok&=!memcmp(sw,hw,32);
    {
        struct {blst_fp12 miller,gt,value;blst_fp2 a,b,result;} *profile=calloc(1,sizeof(*profile));
        if(profile) {
            uint32_t words[12]={17};blst_hw_acquire();
            blst_fp_from_uint32(&profile->a.fp[0],words);words[0]=31;blst_fp_from_uint32(&profile->a.fp[1],words);
            profile->b=profile->a;
            blst_miller_loop(&profile->miller,blst_p2_affine_generator(),blst_p1_affine_generator());
            blst_final_exp(&profile->gt,&profile->miller);
            TIMED("BLS Fp2 multiply x100",3,for(unsigned j=0;j<100;j++)blst_fp2_mul(&profile->result,&profile->a,&profile->b));
            TIMED("BLS Fp2 square x100",3,for(unsigned j=0;j<100;j++)blst_fp2_sqr(&profile->result,&profile->a));
            TIMED("BLS Fp2 inverse x100",3,for(unsigned j=0;j<100;j++)blst_fp2_inverse(&profile->result,&profile->a));
            TIMED("BLS cyclotomic square x100",3,for(unsigned j=0;j<100;j++)blst_fp12_cyclotomic_sqr(&profile->value,&profile->gt));
            TIMED("BLS final exponent",5,blst_final_exp(&profile->value,&profile->miller));
            ok&=blst_fp12_is_equal(&profile->value,&profile->gt);
            blst_hw_release();free(profile);
        } else REPORT("BLS arithmetic profile unavailable: allocation");
    }
    ok&=secp256k1_nucula_hwfield_compare(2000);
    TIMED("secp field mul x1000",3,secp256k1_nucula_field_chain(sw,1000,0));
    TIMED("secp field square x1000",3,secp256k1_nucula_field_chain(sw,1000,1));
    TIMED("MPI secp field mul x1000",3,ok&=secp256k1_nucula_hwfield_chain(hw,1000,0));
    secp256k1_nucula_field_chain(sw,1000,0);ok&=!memcmp(hw,sw,32);
    TIMED("MPI secp field square x1000",3,ok&=secp256k1_nucula_hwfield_chain(hw,1000,1));
    secp256k1_nucula_field_chain(sw,1000,1);ok&=!memcmp(hw,sw,32);
    TIMED("secp scalar mul x1000",3,secp256k1_nucula_field_chain(sw,1000,2));
    uint32_t a[48],b[48],product[96],reference[96];
    for (unsigned i=0;i<48;i++) { a[i]=0xfedcba98u-321u*i; b[i]=0x89abcdefu-751u*i; }
    static const unsigned widths[]={8,12,24,36,48};
    for(unsigned i=0;i<5;i++) {
        unsigned words=widths[i];memset(reference,0,sizeof(reference));
        for(unsigned j=0;j<words;j++) {
            uint64_t carry=0;
            for(unsigned k=0;k<words;k++) { uint64_t v=(uint64_t)a[j]*b[k]+reference[j+k]+carry;reference[j+k]=(uint32_t)v;carry=v>>32; }
            reference[j+words]=(uint32_t)carry;
        }
        blst_hw_acquire();ok&=blst_mpi_raw_multiply(product,a,b,words);blst_hw_release();
        ok&=!memcmp(product,reference,2*words*sizeof(uint32_t));
        char label[48];snprintf(label,sizeof(label),"MPI raw %u-bit x1000",32*words);
        TIMED(label,3,blst_hw_acquire();for(unsigned j=0;j<1000;j++)ok&=blst_mpi_raw_multiply(product,a,b,words);blst_hw_release());
    }
    REPORT("current benchmark correctness: %s",ok?"OK":"FAILED");
done:
    /* Fixtures are public deterministic data, but follow the ownership rule
     * used for real ephemeral keys and retained signing keypairs. */
    volatile unsigned char *wipe=(volatile unsigned char *)w;
    for(size_t i=0;i<sizeof(*w);i++)wipe[i]=0;
    free(w);
}
#endif
