#!/usr/bin/env python3
"""Host-test the real NDEF tag emulation: a payer must only see success once the token is accepted."""
from pathlib import Path
import subprocess
import tempfile

main = Path(__file__).resolve().parents[1] / "main"
stubs = {
    "esp_log.h": "#pragma once\n" + "".join(f"#define ESP_LOG{x}(...) ((void)0)\n" for x in "EWID"),
    "esp_timer.h": "#pragma once\n",
}
harness = r'''
#include "ndef.hpp"
#include <algorithm>
#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>
using Bytes = std::vector<uint8_t>;
static Bytes apdu(Bytes a) {
    uint8_t out[300]; size_t n = 0;
    ndef_handle_apdu(a.data(), a.size(), out, &n);
    return Bytes(out, out + n);
}
static bool write_at(int offset, const Bytes &b) {
    Bytes a = {0x00, 0xD6, (uint8_t)(offset >> 8), (uint8_t)offset, (uint8_t)b.size()};
    a.insert(a.end(), b.begin(), b.end());
    return apdu(a) == Bytes{0x90, 0x00};
}
static void select() {
    assert(apdu({0,0xA4,4,0,7,0xD2,0x76,0,0,0x85,1,1,0}) == (Bytes{0x90,0}));
    assert(apdu({0,0xA4,0,0x0C,2,0xE1,4}) == (Bytes{0x90,0}));
}
int main() {
    const std::string token = "cashuB" + std::string(900, 'x');
    ndef_init();
    assert(ndef_set_message(token.c_str()));
    // The file this side serves is a valid Text record, so reuse it as the payer's message.
    Bytes file; select();
    auto read = [&](int at, int n) {
        auto r = apdu({0, 0xB0, (uint8_t)(at >> 8), (uint8_t)at, (uint8_t)n});
        assert((int)r.size() == n + 2);
        file.insert(file.end(), r.begin(), r.end() - 2);
    };
    read(0, 2);
    const int size = ((file[0] << 8) | file[1]) + 2;
    for (int at = 2; at < size; at += 50) read(at, std::min(50, size - at));

    int calls = 0; bool accept = true; std::string got;
    ndef_set_receive_callback([&](const uint8_t *d, size_t n) {
        calls++; std::string t;
        assert(ndef_parse_message(d, n, t)); got = ndef_extract_cashu_token(t);
        return accept;
    });
    auto body_first = [&] {   // iOS and Android: NLEN=0, body, then NLEN
        select(); calls = 0; got.clear();
        assert(write_at(0, {0, 0}));
        for (size_t at = 2; at < file.size(); at += 52)
            assert(write_at(at, Bytes(file.begin() + at, file.begin() + std::min(at + 52, file.size()))));
        assert(calls == 0);
        return write_at(0, {file[0], file[1]});
    };
    auto sequential = [&] {   // header and body together, in order
        select(); calls = 0; got.clear(); bool ok = true;
        for (size_t at = 0; at < file.size(); at += 52) {
            ok = write_at(at, Bytes(file.begin() + at, file.begin() + std::min(at + 52, file.size())));
            if (at + 52 < file.size()) assert(ok && calls == 0);
        }
        return ok;
    };
    assert(body_first() && calls == 1 && got == token);
    assert(sequential() && calls == 1 && got == token);
    accept = false;           // storage failed: the payer must keep its token
    assert(!body_first() && calls == 1);
    assert(!sequential() && calls == 1);
    std::cout << "NDEF checks passed: both write orders, and refusal reaches the payer.\n";
}
'''
with tempfile.TemporaryDirectory(prefix="nucula-ndef-test-") as temp:
    root = Path(temp)
    for name, content in stubs.items():
        (root / name).write_text(content)
    (root / "test.cpp").write_text(harness)
    subprocess.run(["c++", "-std=c++17", "-fsanitize=address,undefined", f"-I{root}", f"-I{main}",
                    str(root / "test.cpp"), str(main / "ndef.cpp"), "-o", str(root / "test")], check=True)
    subprocess.run([str(root / "test")], check=True)
