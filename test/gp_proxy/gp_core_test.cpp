// Tests for main/gp_core.cpp on a PC. All switches here are made up.
//
//   gp_core_test                run the tests
//   gp_core_test --dump         print frames for the host, for host_check.js
//   gp_core_test --replay FILE  run recorded MAC frames (one hex string per line, each
//                               followed by LQI and RSSI) through pairing and reception
#include "gp_core.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <vector>

#include <mbedtls/ccm.h>

using bytes = std::vector<uint8_t>;

static int s_failures = 0;
#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); \
            s_failures++; \
        } \
    } while (0)

static bytes hex(const std::string& s) {
    bytes r;
    std::string digits;
    for (char c : s) {
        if (isxdigit(static_cast<unsigned char>(c))) digits += c;
    }
    for (size_t i = 0; i + 1 < digits.size(); i += 2) r.push_back(uint8_t(strtoul(digits.substr(i, 2).c_str(), nullptr, 16)));
    return r;
}
static std::string to_hex(const bytes& b) {
    std::string s;
    char c[3];
    for (uint8_t x : b) {
        snprintf(c, sizeof(c), "%02x", x);
        s += c;
    }
    return s;
}
static void add(bytes& b, uint32_t v, int n) {
    for (int i = 0; i < n; i++) b.push_back(uint8_t(v >> (8 * i)));
}
static void add(bytes& b, const bytes& x) { b.insert(b.end(), x.begin(), x.end()); }
static uint32_t get(const bytes& b, size_t at, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) v |= uint32_t(b.at(at + i)) << (8 * i);
    return v;
}

// Appends ciphertext and MIC.
static bytes seal(const bytes& key, uint32_t id, uint32_t counter, const bytes& aad, const bytes& in) {
    bytes nonce;
    add(nonce, id, 4);
    add(nonce, id, 4);
    add(nonce, counter, 4);
    nonce.push_back(5);
    bytes out(in.size() + 4);
    mbedtls_ccm_context c;
    mbedtls_ccm_init(&c);
    mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key.data(), 128);
    mbedtls_ccm_encrypt_and_tag(&c, in.size(), nonce.data(), 13, aad.data(), aad.size(), in.data(), out.data(),
                                out.data() + in.size(), 4);
    mbedtls_ccm_free(&c);
    return out;
}

static const bytes LINK_KEY = hex("5a6967426565416c6c69616e63653039");
static const bytes MAC_BROADCAST = hex("0108");

struct sw {
    uint32_t id = 0x01712345;
    bytes key = hex("000102030405060708090a0b0c0d0e0f");
    uint32_t counter = 100;
    uint8_t options = 0xC5, ext = 0xF2;

    bytes mac(uint8_t seq) const {
        bytes f = MAC_BROADCAST;
        add(f, seq, 1);
        add(f, 0xFFFFFFFF, 4);
        return f;
    }
    bytes press(uint8_t cmd, const bytes& payload = {}) {
        counter++;
        return press_at(counter, cmd, payload);
    }
    bytes press_at(uint32_t ctr, uint8_t cmd, const bytes& payload = {}, uint8_t ext_fc = 0x30) const {
        bytes nwk = {0x8C, ext_fc};
        add(nwk, id, 4);
        add(nwk, ctr, 4);
        nwk.push_back(cmd);
        add(nwk, payload);
        bytes f = mac(uint8_t(ctr));
        add(f, nwk);
        add(f, seal(key, id, ctr, nwk, {}));
        return f;
    }
    bytes pairing_payload() const {
        bytes p = {0x02, options};
        if (options & 0x80) p.push_back(ext);
        if (ext & 0x20) {
            bytes aad;
            add(aad, id, 4);
            add(p, (ext & 0x40) ? seal(LINK_KEY, id, id, aad, key) : key);
        }
        if (ext & 0x80) add(p, counter, 4);
        if (options & 0x04) add(p, hex("0402 1014"));  // command list
        return p;
    }
    bytes pairing() {
        counter++;
        bytes f = mac(uint8_t(counter));
        f.push_back(0x0C);
        add(f, id, 4);
        f.push_back(0xE0);
        add(f, pairing_payload());
        return f;
    }
};

struct bench final : gp::platform {
    struct sent {
        uint16_t addr;
        uint8_t lqi;
        int8_t rssi;
        bytes zcl;
    };
    std::vector<sent> out;
    std::map<uint32_t, gp::device> stored;
    int counter_writes = 0;
    bool storage_ok = true;
    uint32_t now = 1000;
    gp::proxy proxy{*this};

    void forward(uint16_t a, uint8_t lqi, int8_t rssi, const uint8_t* z, size_t n) override {
        out.push_back({a, lqi, rssi, bytes(z, z + n)});
    }
    bool store_device(const gp::device& d) override {
        if (storage_ok) stored[d.src_id] = d;
        return storage_ok;
    }
    bool store_counter(uint32_t id, uint32_t c) override {
        counter_writes++;
        if (storage_ok) stored[id].frame_counter = c;
        return storage_ok;
    }
    void erase_device(uint32_t id) override { stored.erase(id); }

    bool rx(const bytes& f) {
        bytes exact(f);  // own allocation: an overread is caught by the sanitizer
        exact.shrink_to_fit();
        return proxy.on_mac_frame(exact.data(), exact.size(), 100, -60, now);
    }
    size_t count(const bytes& f, int copies = 3) {
        const size_t before = out.size();
        for (int i = 0; i < copies; i++) rx(f);
        return out.size() - before;
    }
    gp::host_result host(const bytes& f) { return proxy.on_host_command(f.data(), f.size(), now); }
    gp::host_result open(uint16_t seconds = 254, uint8_t extra = 0x08) {
        bytes f = {0x19, 1, 0x02, uint8_t(0x03 | extra)};
        add(f, seconds, 2);
        return host(f);
    }
    // What zigbee-herdsman answers to a Commissioning Notification.
    static bytes pairing_cmd(const sw& s, uint32_t options = 0x00E5E8) {
        bytes f = {0x19, 2, 0x01};
        add(f, options, 3);
        add(f, s.id, 4);
        add(f, bytes(8, 0x77));
        add(f, 0, 2);
        f.push_back(0x02);
        add(f, s.counter, 4);
        add(f, s.key);
        return f;
    }
    static bytes remove_cmd(const sw& s) {  // herdsman Device.removeFromNetwork
        bytes f = {0x19, 3, 0x01};
        add(f, 0x002550, 3);
        add(f, s.id, 4);
        return f;
    }
    void pair(sw& s) {
        open();
        CHECK(count(s.pairing()) == 1);
        CHECK(host(pairing_cmd(s)) == gp::host_result::ok);
        open(0, 0);
    }
};

static void spec_vectors() {
    // 14-0563-18 A.1.5.4.2: level 2, shared key
    {
        bench b;
        gp::device d = {};
        d.src_id = 0x87654321;
        d.frame_counter = 1;
        const bytes key = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        memcpy(d.key, key.data(), 16);
        CHECK(b.proxy.restore_device(d));
        CHECK(b.count(hex("010802FFFFFFFF8C10214365870200000020CF787E72")) == 1);
        CHECK(b.out.at(0).zcl.at(13) == 0x20);
    }
    // A.1.5.8.1 and .2: protected key in a Commissioning GPDF
    for (const auto& [key, wrapped] : std::vector<std::pair<std::string, std::string>>{
             {"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "7D177BD29EA0FDA6B017036587DC2600 61F163A9"},
             {"16681668166816681668166816681668", "ABBEAF794C0D2D096EB6DFC65D79FEA7 6731426A"}}) {
        bench b;
        sw s;
        s.id = 0x12345678;
        s.key = hex(key);
        b.open();
        bytes f = s.mac(1);
        add(f, hex("0C 78563412 E0 02 81 F2 " + wrapped + " 05000000"));
        CHECK(b.count(f) == 1);
        sw wrong = s;  // the key checked over the air wins over the host's copy
        wrong.key = bytes(16, 0);
        CHECK(b.host(bench::pairing_cmd(wrong)) == gp::host_result::ok);
        CHECK(b.count(s.press_at(6, 0x10)) == 1);
    }
}

static void pairing_and_presses() {
    bench b;
    sw s;
    CHECK(b.count(s.press(0x10)) == 0);      // unknown switch
    CHECK(!b.rx(s.press(0x10)));             // ... is left to the stack
    CHECK(b.count(s.pairing()) == 0);        // closed
    CHECK(b.open() == gp::host_result::ok);
    b.out.clear();
    const bytes pairing = s.pairing();
    CHECK(b.count(pairing) == 1);
    b.now += 1000;
    CHECK(b.host(bench::pairing_cmd(s)) == gp::host_result::ok);
    CHECK(b.count(pairing) == 0);            // late copy after the answer

    const bytes& z = b.out.at(0).zcl;        // Commissioning Notification
    const bytes payload = s.pairing_payload();
    CHECK(b.out[0].addr == (s.id & 0xFFFF));
    CHECK(z.at(0) == 0x11 && z.at(1) == uint8_t(s.counter) && z.at(2) == 0x04);
    CHECK(get(z, 3, 2) == 0x0800);
    CHECK(get(z, 5, 4) == s.id && get(z, 9, 4) == uint8_t(s.counter) && z.at(13) == 0xE0);
    CHECK(z.at(14) == payload.size() && bytes(z.begin() + 15, z.begin() + 15 + payload.size()) == payload);
    CHECK(z.size() == 15 + payload.size() + 3);
    CHECK(get(z, z.size() - 3, 2) == 0 && z.back() == (25 | 1 << 6));  // -60 dBm, LQI 100

    b.out.clear();
    for (uint8_t cmd : {0x10, 0x14, 0x11, 0x15, 0x12, 0x16, 0x13, 0x17, 0x68}) CHECK(b.count(s.press(cmd)) == 1);
    CHECK(b.out.size() == 9);
    const bytes& n = b.out.at(8).zcl;        // Notification
    CHECK(to_hex(n).substr(0, 4) == "11" + to_hex({uint8_t(s.counter)}) && n.at(2) == 0x00);
    CHECK(get(n, 3, 2) == (2u << 6 | 4u << 8 | 1u << 12 | 1u << 14));
    CHECK(get(n, 9, 4) == s.counter && n.at(13) == 0x68 && n.at(14) == 0 && n.size() == 18);
    CHECK(b.count(s.press(0x40, hex("aabbcc"))) == 1);
    CHECK(b.out.back().zcl.at(14) == 3 && b.out.back().zcl.at(17) == 0xCC);
    CHECK(b.counter_writes == 10);

    b.open(0, 0);
    CHECK(b.count(s.press(0x10)) == 1);      // closing does not affect paired switches
    CHECK(b.count(s.press(0xE1)) == 1);      // decommissioning reaches the host
    CHECK(b.count(s.press(0xE2)) == 0);
    CHECK(b.host(bench::remove_cmd(s)) == gp::host_result::ok);
    CHECK(b.stored.empty() && b.proxy.device_count() == 0 && b.count(s.press(0x10)) == 0);
}

static void attacks() {
    bench b;
    sw s;
    b.pair(s);
    const bytes good = s.press(0x10);
    for (size_t i = 7; i < good.size(); i++) {  // every signed or signature bit
        for (int bit = 0; bit < 8; bit++) {
            bytes bad = good;
            bad[i] ^= uint8_t(1 << bit);
            if (b.count(bad) != 0) {
                printf("accepted with byte %zu bit %d changed\n", i, bit);
                s_failures++;
            }
        }
    }
    CHECK(b.count(good) == 1);               // forgeries did not use up the counter
    CHECK(b.count(good) == 0);               // replay
    CHECK(b.count(s.press_at(s.counter - 1, 0x10)) == 0);
    b.now += 3600 * 1000;
    CHECK(b.count(good) == 0);
    s.counter += 1000;                       // presses out of range are no problem
    CHECK(b.count(s.press(0x10)) == 1);

    sw thief = s;                            // right ID, other key
    thief.key[0] ^= 1;
    CHECK(b.count(thief.press_at(s.counter + 5, 0x10)) == 0);
    CHECK(b.count(s.press_at(s.counter + 1, 0x10, {}, 0x10)) == 0);  // other key type
    CHECK(b.count(s.press_at(s.counter + 1, 0x10, {}, 0x38)) == 0);  // level 3
    bytes unsigned_press = s.mac(9);
    add(unsigned_press, hex("0C"));
    add(unsigned_press, s.id, 4);
    unsigned_press.push_back(0x10);
    CHECK(b.count(unsigned_press) == 0 && b.rx(unsigned_press));
    CHECK(b.count(s.pairing()) == 0);        // closed
    CHECK(b.count(s.press(0x10)) == 1);

    // Replay of a recorded pairing frame must not lower the counter.
    sw old = s;
    old.counter = 50;
    const bytes used = s.press(0x10);
    CHECK(b.count(used) == 1);
    b.open();
    CHECK(b.count(old.pairing()) == 0);
    CHECK(b.host(bench::pairing_cmd(old)) == gp::host_result::ok);  // host repeats an old one
    CHECK(b.count(used) == 0 && b.count(s.press(0x10)) == 1);

    bytes damaged = s.pairing();             // key fails its check value
    damaged.at(7 + 1 + 4 + 1 + 3) ^= 1;
    CHECK(b.count(damaged) == 0);
}

static void commissioning_window() {
    bench b;
    sw s;
    b.open(60);
    b.now += 59999;
    CHECK(b.count(s.pairing()) == 1);
    b.now += 1;
    CHECK(b.count(s.pairing()) == 0);
    CHECK(b.host({0x19, 1, 0x02, 0x01}) == gp::host_result::ok);  // no window given: 180 s
    b.now += 179999;
    CHECK(b.count(s.pairing()) == 1);
    b.now += 1;
    CHECK(b.count(s.pairing()) == 0);
    b.now = 0xFFFFFF00u;                     // millisecond counter wraps
    b.open(60);
    b.now += 30000;
    CHECK(b.count(s.pairing()) == 1);
    b.now += 40000;
    CHECK(b.count(s.pairing()) == 0);
    b.open(60, 0x04);                        // close on first pairing
    CHECK(b.count(s.pairing()) == 1);
    CHECK(b.host(bench::pairing_cmd(s)) == gp::host_result::ok);
    CHECK(!b.proxy.commissioning(b.now));
    b.open(60);                              // a failed attempt can be repeated
    CHECK(b.count(s.pairing()) == 1 && b.count(s.pairing()) == 1);
    const bytes f = s.pairing();
    CHECK(b.count(f) == 1);
    b.now += 2000;
    CHECK(b.count(f) == 1);                  // same sequence number, but a new attempt
}

static void unsupported_switches() {
    const auto refused = [](const std::function<void(sw&)>& change) {
        bench b;
        sw s;
        change(s);
        b.open();
        return b.count(s.pairing()) == 0;
    };
    CHECK(!refused([](sw&) {}));
    CHECK(!refused([](sw& s) { s.ext &= ~0x40; }));                // key in the clear
    CHECK(refused([](sw& s) { s.options = 0x01; s.ext = 0; }));    // no security
    CHECK(refused([](sw& s) { s.ext = (s.ext & ~3) | 3; }));       // encrypting
    CHECK(refused([](sw& s) { s.options |= 0x02; }));              // expects replies
    CHECK(refused([](sw& s) { s.ext &= ~0x20; }));                 // no key
    CHECK(refused([](sw& s) { s.ext &= 0x7F; }));                  // no counter
    for (uint32_t id : {0u, 0xFFFFFFF9u, 0xFFFFFFFFu}) CHECK(refused([id](sw& s) { s.id = id; }));
    bench b;
    sw s;
    b.open();
    bytes f = s.pairing();
    f.at(7) |= 0x40;                         // auto-commissioning
    CHECK(b.count(f) == 0);
}

static void host_commands() {
    bench b;
    sw s;
    CHECK(b.host({}) == gp::host_result::not_handled);
    CHECK(b.host({0x18, 1, 0x0B, 0x00, 0x00}) == gp::host_result::not_handled);  // default response
    CHECK(b.host({0x19, 1, 0x06, 0x00}) == gp::host_result::not_handled);        // GP Response
    CHECK(b.host({0x19, 1, 0x02}) == gp::host_result::invalid);
    CHECK(b.host({0x19, 1, 0x02, 0x03, 0x10}) == gp::host_result::invalid);
    CHECK(b.host(bench::pairing_cmd(s, 0x00E5F8)) == gp::host_result::invalid);  // add and remove
    CHECK(b.host(bench::pairing_cmd(s, 0x00E1E8)) == gp::host_result::invalid);  // level 0
    const bytes full = bench::pairing_cmd(s);
    for (size_t n = 3; n < full.size(); n++) {
        CHECK(b.host(bytes(full.begin(), full.begin() + n)) == gp::host_result::invalid);
    }
    CHECK(b.proxy.device_count() == 0);
    // Pairing frame heard by another proxy: the command alone is enough.
    CHECK(b.host(full) == gp::host_result::ok && b.count(s.press(0x10)) == 1);
    // As built by zigbee-herdsman 11.3.0 (output of host_check.js).
    bench c;
    sw h;
    h.id = 0x01700001;
    h.counter = 101;
    CHECK(c.host(hex("190001e8e5000100700188776655443322110000"
                     "0265000000000102030405060708090a0b0c0d0e0f")) == gp::host_result::ok);
    CHECK(c.count(h.press_at(101, 0x10)) == 0 && c.count(h.press(0x10)) == 1);
}

static void storage() {
    sw s;
    bench b;
    b.storage_ok = false;
    b.open();
    CHECK(b.count(s.pairing()) == 1);
    CHECK(b.host(bench::pairing_cmd(s)) == gp::host_result::no_space);
    CHECK(b.proxy.device_count() == 0);
    b.storage_ok = true;
    b.pair(s);
    const bytes last = s.press(0x10);
    CHECK(b.count(last) == 1);

    bench rebooted;
    for (const auto& [id, d] : b.stored) CHECK(rebooted.proxy.restore_device(d));
    CHECK(rebooted.count(last) == 0);        // replay across a reboot
    CHECK(rebooted.count(s.press(0x10)) == 1);

    for (uint32_t i = 1; i < gp::MAX_DEVICES; i++) {
        sw o;
        o.id = 0x02000000 + i;
        b.pair(o);
    }
    sw one_more;
    one_more.id = 0x03000000;
    b.open();
    CHECK(b.proxy.device_count() == gp::MAX_DEVICES);
    CHECK(b.count(one_more.pairing()) == 0);
    CHECK(b.host(bench::pairing_cmd(one_more)) == gp::host_result::no_space);
    CHECK(b.count(s.pairing()) == 1);        // pairing a known one again still works
    CHECK(b.host(bench::pairing_cmd(s)) == gp::host_result::ok);
    b.proxy.forget_all();
    CHECK(b.stored.empty() && b.proxy.device_count() == 0);
}

static void mac_headers() {
    bench b;
    sw s;
    b.pair(s);
    const auto with_header = [&](const char* header) {
        const bytes f = s.press(0x10);
        bytes g = hex(header);
        g.insert(g.end(), f.begin() + 7, f.end());
        return b.count(g);
    };
    CHECK(with_header("0108 05 ffff ffff") == 1);
    CHECK(with_header("0108 05 34b9 ffff") == 1);                       // own PAN
    CHECK(with_header("0188 05 ffff ffff 34b9 1122") == 1);             // source PAN and address
    CHECK(with_header("4188 05 ffff ffff 1122") == 1);                  // PAN compressed
    CHECK(with_header("01c8 05 ffff ffff 34b9 1122334455667788") == 1); // long source address
    CHECK(with_header("0108 05 ffff 0000") == 0);                       // not a broadcast
    CHECK(with_header("0308 05 ffff ffff") == 0);                       // MAC command
    CHECK(with_header("0908 05 ffff ffff") == 0);                       // MAC security
    CHECK(with_header("0128 05 ffff ffff") == 0);                       // 2015 frame version
    CHECK(!b.rx(hex("6188 22 98b9 ffff 0000 48 02 fdff 0000 1e 10")));  // ordinary Zigbee
}

static void damaged_input() {
    bench b;
    sw s;
    b.pair(s);
    b.open(0xFFFF);
    std::vector<bytes> seeds = {s.press(0x10), s.pairing(), s.press(0x40, hex("010203"))};
    const std::vector<bytes> commands = {bench::pairing_cmd(s), bench::remove_cmd(s), {0x19, 1, 2, 3, 0xff, 0xff}};
    b.out.clear();
    for (const auto& seed : seeds) {
        for (size_t n = 0; n < seed.size(); n++) b.rx(bytes(seed.begin(), seed.begin() + n));
    }
    std::mt19937 rng(1);
    for (int i = 0; i < 300000; i++) {
        bytes f;
        if (i % 3 == 0) {
            f.resize(rng() % 140);
            for (auto& x : f) x = uint8_t(rng());
        } else {
            f = i % 3 == 1 ? seeds[rng() % seeds.size()] : commands[rng() % commands.size()];
            for (int k = rng() % 4; k >= 0 && !f.empty(); k--) f[rng() % f.size()] = uint8_t(rng());
            if (rng() % 4 == 0) f.resize(rng() % 140);
        }
        if (i % 3 == 2) {
            bytes exact(f);
            exact.shrink_to_fit();
            b.host(exact);
        } else {
            b.rx(f);
        }
        if (i % 1000 == 0) b.out.clear();
    }
    CHECK(b.proxy.device_count() <= gp::MAX_DEVICES);
}

static int dump() {
    bench b;
    sw s;
    s.id = 0x01700001;
    b.open();
    b.rx(s.pairing());
    b.host(bench::pairing_cmd(s));
    b.rx(s.press(0x10));
    b.rx(s.press(0x14));
    for (const auto& o : b.out) printf("%s\n", to_hex(o.zcl).c_str());
    return 0;
}

static int replay(const char* path) {
    std::ifstream in(path);
    bench b;
    std::string line;
    int frames = 0;
    b.open(0xFFFF);
    while (std::getline(in, line)) {
        bytes f = hex(line);
        if (f.size() < 3) continue;
        frames++;
        const int8_t rssi = int8_t(f.back());
        f.pop_back();
        const uint8_t lqi = f.back();
        f.pop_back();
        const size_t before = b.out.size();
        b.proxy.on_mac_frame(f.data(), f.size(), lqi, rssi, b.now);
        if (b.out.size() == before) continue;
        const bytes& z = b.out.back().zcl;
        printf("%s 0x%02x counter %u\n", z[2] == 4 ? "pairing" : "press", z[13], get(z, 9, 4));
        if (z[2] == 4) {
            // Deliberately a useless key: only the one from the frame can work.
            sw host;
            host.id = get(z, 5, 4);
            CHECK(b.host(bench::pairing_cmd(host)) == gp::host_result::ok);
        }
    }
    printf("%d frames received, %zu forwarded\n", frames, b.out.size());
    return s_failures != 0;
}

int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--dump")) return dump();
    if (argc == 3 && !strcmp(argv[1], "--replay")) return replay(argv[2]);
    const std::pair<const char*, void (*)()> tests[] = {
        {"spec_vectors", spec_vectors}, {"pairing_and_presses", pairing_and_presses},
        {"attacks", attacks}, {"commissioning_window", commissioning_window},
        {"unsupported_switches", unsupported_switches}, {"host_commands", host_commands},
        {"storage", storage}, {"mac_headers", mac_headers}, {"damaged_input", damaged_input}};
    for (const auto& [name, run] : tests) {
        const int before = s_failures;
        run();
        printf("%-22s %s\n", name, s_failures == before ? "ok" : "FAILED");
    }
    return s_failures != 0;
}
