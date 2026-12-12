# Keyset v3 wallet compatibility

This implementation targets the merged Cashu v3 specifications at [`be719fba0d1d687a9dbe64e4ef8d56774b04f899`](https://github.com/cashubtc/nuts/tree/be719fba0d1d687a9dbe64e4ef8d56774b04f899), checked on 2026-12-12. The earlier PR #443 snapshot and historical BLS/NutRoot benchmark entry points remain documented for comparison.

## Implemented scope

- Binary-framed v3 keyset commitments: keys, unit and input fee; `final_expiry` is no longer committed. Legacy v1/v2 commitments remain unchanged.
- BLS signatures over the decoded 33-byte secp256k1 secret, with intrinsic verification of mint responses and received proofs.
- Mandatory bare-secret signing for each v3 transaction input. Transcripts commit to proof `Y`, hashed blinded outputs, mint lock keys and starting issued amounts, and melt quote amounts including fee reserves. The core also handles the optional melt fee index, including zero.
- Latest NUT-13 length framing, 64-bit counters, rejection sampling and per-proof branches 0–3. Counter reservations are durable before outputs are created; existing 32-bit NVS counters are read and upgraded. Quote branch 4 uses the mint identity and its own durable counter.
- Locked mint quotes, mint, swap, bearer token export, receive, melt and change. Seeded wallets derive quote lock keys through NUT-13 type 4, reserve their counters before requesting payment, and save the keys for immediate reboot recovery. Seedless wallets use random keys. Existing saved quote keys remain readable.
- Token/NVS preservation of `spend_info` (`k`, `E`, `K`, `u`, `tree`); private spend information is excluded from all mint requests. V3 token witnesses are dropped on both encoding and decoding. Unknown JSON spend-info members survive JSON round trips; unknown CBOR spend-info members are currently ignored.
- Key-path reception and signing for bearer and NUT-28 receiver outputs, including disclosed trees when receiving online. Offline acceptance is restricted to bare or empty-tree key paths. Offline checks cannot detect double-spending.
- Optional NUT-10 verification in the protocol core: threshold, after, hashlock and unspendable commit leaves; leaf-bound script digests; eight-leaf/512-byte limits; strict witness members and ordered signatures that all verify. The production wallet does not construct script-path witnesses or a conditional-payment UI and refuses tokens it cannot spend. NUT-10 remains optional.

Unified transactions, template leaves, and signing packages are outside this wallet’s scope. The wallet's existing signed 32-bit amount limit remains; larger amounts are rejected.

## Storage and recovery

Quote-key recovery from a mnemonic still requires the original mint identity and the quote public key; the firmware does not yet expose a quote scan command.

Before submitting a mint, swap or melt request, the wallet saves its exact request (including inputs and witnesses), output secrets, blinding factors and spend info in NVS. Older records with a separate input array remain readable. It saves verified replacement proofs before clearing that record. New spending and export are blocked while an operation remains unresolved. A successful `Wallet::swap` now persists all returned proofs; code exporting its send proofs must subsequently call `remove_proofs`.

Recovery runs once at connected startup and is also available through the console's `recover` command. Mint/swap recovery first requests NUT-09 signatures for the original outputs. Melt recovery checks the quote and its change. Otherwise it retries the exact saved request; a mint's NUT-19 response cache can resolve that retry. Failed or ambiguous recovery retains the record and blocks new spending. Mints without usable recovery endpoints may require operator assistance. After recovery, retry the original command using fresh quote/wallet state; recovered swap outputs are credited to this wallet.

NVS contains bearer keys and recovery material. Preserve the device backup as well as the mnemonic. Old experimental v3 proofs/keysets do not automatically migrate to this incompatible draft. Redeem them with their original firmware/mint before upgrading. Unreadable stored proofs block writes instead of being replaced with an empty wallet. Do not erase NVS to clear an unresolved operation.

## Validation

The host suites use ASan/UBSan and the portable 32-bit BLS representation. Current vectors are copied from the pinned upstream NUT-00/02/10/13/28 fixtures, including type-4 quote keys, duplicate transaction elements and ordered script signatures. The wallet harness compiles the real wallet, JSON/CBOR codecs and crypto against a simulated mint and NVS.

```sh
python3 tools/run_crypto_host.py --only current --output /tmp/nucula-current
python3 tools/run_crypto_host.py --only nutroot --output /tmp/nucula-nutroot
python3 tools/run_crypto_host.py --only legacy --output /tmp/nucula-legacy
python3 tools/run_crypto_host.py --only bls --workspace-only --output /tmp/nucula-bls
IDF_PATH=/path/to/esp-idf python3 tools/run_wallet_host.py --output /tmp/nucula-wallet
idf.py -B /tmp/nucula-build -D IDF_TARGET=esp32c3 build
```

Use a fresh output directory for each host run. The runners require Clang, OpenSSL and cJSON (default prefix `/opt/homebrew`; override with `--prefix`). The wallet runner additionally uses TinyCBOR from `managed_components`, provisioned by an ESP-IDF build, and mbedTLS from `IDF_PATH`.

Coverage includes valid and malformed witnesses, quote/transaction binding, receiver keys, mint/send/receive/melt, private-data isolation, token round trips, JSON allocation failures, counter migration/overflow, lost responses, proof-save failures, invalid mint signatures and recovery across reload. Firmware flashing, Wi-Fi connection, restored storage and on-device crypto/protocol self-tests were checked on Nucula v2 Rev B. The deployed FakeWallet v3 flows and reset recovery were validated as detailed below. NFC payment timing with a compatible v3 sender and physical power-cut testing still require validation.

## Rev B and Wi-Fi compatibility

The original v3 branch still had XIAO prototype pins and compiled Wi-Fi credentials. It now uses Nucula v2 Rev B wiring (I²C 4/5, NFC IRQ/VEN 6/7, OLED boost/reset 3/10), external I²C pull-ups, the existing Rev B display power sequence, and native USB without occupying keypad GPIO20.

Wi-Fi settings and the private USB setup protocol come from `perf/esp32c3-optimizations` (`ae10a2f`). Saved `web_wifi/station` settings take precedence over legacy driver settings, and firmware no longer overwrites saved settings with a header file. SSIDs retain leading/trailing spaces. The current main branch is merged, preserving its wallet/command file split and shared HTTP, display and release support.

The OLED driver and its failure tests were carried from the Rev B work in the original workspace. The console retains the v3 branch's 24 KB stack for BLS verification. Startup preserves unreadable NVS instead of erasing it. Release/USB metadata uses `nucula-nvs-v2` with a distinct `factory_v2` partition label to prevent unsafe downgrades; see [migration details](releases.md#manifest-contract).

Rev B uses DIO flash mode. An application built for QIO must not be flashed over a DIO bootloader: runtime flash reads return invalid data and NVS can reinitialize pages. The defaults now explicitly select DIO for app-only updates.


## Live Rev B validation (2026-12-12)

Rebuilt with ESP-IDF 5.5.1 and tested the production wallet on the connected
Rev-B board against the same FakeWallet service. Main's refactor and release
support are merged without rewriting the existing feature commits.

| Check | Observed result |
| --- | --- |
| Locked mint quote | Minted 64 test sat and rejected a repeated claim |
| Multi-proof transfer | Exported 1,087 test sat in 11 proofs, rejected a modified signature, received/swapped the valid token, and rejected its replay |
| Paid payment | Paid an independently generated 13-sat invoice with a 1-sat fee; verified 1,010 sat change and independently confirmed the actual wallet quote as PAID |
| Failed payment | Error 20004 left the test balance unchanged and cleared the operation record |
| Quote persistence | Claimed a 9-sat quote created before reboot using its saved lock key |
| Large-wallet recovery | Retained the exact request through allocation failures and firmware updates; recovered the paid quote and its change into a 28-proof wallet |
| Lost response on final build | Reset during a 7-sat payment before the wallet response; independently confirmed PAID, then recovered automatically to 1,050 test sat in 31 proofs without another flash |
| Protected storage | Original-wallet proofs, identity, URL and keyset records matched the private backup byte for byte; saved Wi-Fi remained unchanged and no test operation remained pending |
| Hardware checks | Full on-device self-test passed; NFC initialized; console and recovery-task minimum free stacks were 11,504 and 8,716 bytes |
| Storage migration | Changed only the app partition label to `factory_v2`; all partition addresses/sizes and wallet/Wi-Fi storage were preserved |

The stress runs exposed several ESP32 memory peaks: duplicate signed requests,
duplicate journal inputs, copying the entire wallet while saving change,
JSON buffer growth, and allocating the background task after heap fragmentation.
The final implementation reserves the task earlier, reuses verified unchanged
keysets, serializes proofs one at a time into an exactly sized buffer, and writes
the proposed proof set before updating RAM. Transactions release cached TLS
connections before large allocations, so those operations establish a fresh
connection. Old journals remain readable, and failed saves retain both the old
proofs and the recovery record.

ASan/UBSan regressions cover 11-proof receive, wallet blobs over 8 KB, adding
funds to an existing 24-proof wallet, failures in both serialization passes,
old/new journals, unchanged keysets, rotation and malformed partial keyset
responses. The crypto suites passed 2,500 NutRoot threshold comparisons,
288 BLS differential cases plus 64-input chunk/alias checks, 256 legacy DLEQ
comparisons and 512 secret-multiplication comparisons. USB privacy/packet tests,
14 display scenarios and six packaging tests passed. CI runs these suites.

## Live Rev B validation (2026-11-27)

Tested the production wallet on the physical ESP32-C3 Rev B against [the Nutroot FakeWallet mint](https://nutroot.fake.macadamia.cash), which advertises `cdk-mintd/0.18.0`, active v3 sat/USD keysets and zero input fees. Only a separate test-mint slot was used; the existing wallet's proofs, identity and Wi-Fi settings were compared byte for byte against a private NVS backup.

| Check | Observed result |
| --- | --- |
| Locked quote, mint and repeated claim | Minted 64 test sat; repeated claim reported already issued |
| Scoped V4 export and receive | Exported 64 test sat from the selected mint; received/swapped them back with valid nutroot witnesses and BLS signatures |
| Melt and change | Paid 13 test sat plus a 1 sat fee; verified 50 sat change in three proofs and independently confirmed the mint's PAID quote |
| Invalid input/replay | Rejected a modified signature locally and a spent-token replay at the mint; balance unchanged |
| Payment failure | FakeWallet returned payment-failed error 20004; balance stayed at 50 test sat and no operation remained pending |
| Lost melt response | Reset after submitting a 7 test sat payment and before its response; startup recovered automatically to 42 test sat, including the 1 sat fee |
| Persistence | Both 32-key BLS keysets and change proofs survived reboot; original wallet data stayed unchanged |
| Export selection | Invalid slot rejected; selected-mint export left the other mint untouched |

The first live keyset load exposed unnecessary duplicate key maps retained during NVS serialization. Releasing those maps before saving fixes the memory peak; keyset serialization now fails completely on allocation failure instead of emitting partial keysets. The ASan/UBSan wallet suite includes allocation-failure coverage for a 32-key BLS keyset. `stickup [mint_idx]` allows isolated token-export testing without draining other mints.

A USB-controlled hardware reset exercised lost-response recovery; this does not establish behavior under an actual brownout or power cut. End-to-end NFC payment with a v3-capable sender remains untested.
