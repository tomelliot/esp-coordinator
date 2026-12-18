#include "gp_core.h"

#include <cstring>
#include <mbedtls/ccm.h>

namespace gp {

namespace {

constexpr uint8_t SECURITY_LEVEL_NONE = 0;
constexpr uint8_t SECURITY_LEVEL_MIC = 2;

constexpr uint8_t GPD_COMMISSIONING = 0xE0;
constexpr uint8_t GPD_DECOMMISSIONING = 0xE1;

constexpr uint8_t ZCL_GP_NOTIFICATION = 0x00;
constexpr uint8_t ZCL_GP_COMMISSIONING_NOTIFICATION = 0x04;
constexpr uint8_t ZCL_GP_PAIRING = 0x01;
constexpr uint8_t ZCL_GP_PROXY_COMMISSIONING_MODE = 0x02;

constexpr size_t MIC_SIZE = 4;
constexpr size_t NONCE_SIZE = 13;
constexpr size_t MAX_PAYLOAD = 100;  // a MAC frame has at most 125 bytes before the FCS

constexpr uint32_t DUPLICATE_TIMEOUT_MS = 2000;        // gpDuplicateTimeout, A.3.6.1.2.1
constexpr uint32_t CANDIDATE_TIMEOUT_MS = 30000;      // the host gives up after 2 x 10 s
constexpr uint32_t DEFAULT_WINDOW_S = 180;             // gppCommissioningWindow, A.3.6.3.2

// Default gpLinkKey, A.3.3.3.3. Public, so it protects nothing; its check value
// still catches a damaged key.
constexpr uint8_t LINK_KEY[KEY_SIZE + 1] = "ZigBeeAlliance09";

// Bounds-checked little-endian reader. After a short read every result is 0 and ok()
// stays false, so callers check once at the end.
class reader {
public:
    reader(const uint8_t* p, size_t len) : m_p(p), m_left(len) {}
    const uint8_t* bytes(size_t n) {
        if (!m_ok || n > m_left) {
            m_ok = false;
            return nullptr;
        }
        const uint8_t* r = m_p;
        m_p += n;
        m_left -= n;
        return r;
    }
    uint8_t u8() { return static_cast<uint8_t>(uint(1)); }
    uint16_t u16() { return static_cast<uint16_t>(uint(2)); }
    uint32_t u24() { return uint(3); }
    uint32_t u32() { return uint(4); }
    const uint8_t* pos() const { return m_p; }
    size_t left() const { return m_left; }
    bool ok() const { return m_ok; }

private:
    uint32_t uint(size_t n) {
        const uint8_t* b = bytes(n);
        uint32_t v = 0;
        for (size_t i = 0; b && i < n; i++) v |= static_cast<uint32_t>(b[i]) << (8 * i);
        return v;
    }
    const uint8_t* m_p;
    size_t m_left;
    bool m_ok = true;
};

void put_u16(uint8_t*& out, uint16_t v) {
    *out++ = static_cast<uint8_t>(v);
    *out++ = static_cast<uint8_t>(v >> 8);
}
void put_u32(uint8_t*& out, uint32_t v) {
    put_u16(out, static_cast<uint16_t>(v));
    put_u16(out, static_cast<uint16_t>(v >> 16));
}

bool valid_src_id(uint32_t id) { return id != 0 && id < 0xFFFFFFF9u; }  // A.1.4.1.4

// AES nonce for frames sent by a GPD with SrcID, A.1.5.3.2.
void make_nonce(uint8_t* out, uint32_t src_id, uint32_t counter) {
    put_u32(out, src_id);
    put_u32(out, src_id);
    put_u32(out, counter);
    *out = 0x05;
}

bool ccm_open(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len,
              const uint8_t* in, size_t in_len, uint8_t* out, const uint8_t* mic) {
    mbedtls_ccm_context ctx;
    mbedtls_ccm_init(&ctx);
    const bool ok = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, KEY_SIZE * 8) == 0 &&
                    mbedtls_ccm_auth_decrypt(&ctx, in_len, nonce, NONCE_SIZE, aad, aad_len, in, out,
                                             mic, MIC_SIZE) == 0;
    mbedtls_ccm_free(&ctx);
    return ok;
}

// Over-the-air protected key in a Commissioning GPDF, A.3.7.1.2.3.
bool unwrap_key(uint32_t src_id, const uint8_t* wrapped, const uint8_t* mic, uint8_t* key) {
    uint8_t nonce[NONCE_SIZE];
    make_nonce(nonce, src_id, src_id);
    uint8_t aad[4];
    uint8_t* p = aad;
    put_u32(p, src_id);
    return ccm_open(LINK_KEY, nonce, aad, sizeof(aad), wrapped, KEY_SIZE, key, mic);
}

// Signature of a level 2 frame: covers header, command and payload, encrypts nothing
// (A.1.5.3.3, A.1.5.3.4.1).
bool verify_mic(const device& d, uint32_t counter, const uint8_t* nwk, size_t signed_len,
                const uint8_t* mic) {
    uint8_t nonce[NONCE_SIZE];
    make_nonce(nonce, d.src_id, counter);
    uint8_t unused[1];
    return ccm_open(d.key, nonce, nwk, signed_len, unused, 0, unused, mic);
}

// GPP-GPD link field, A.3.3.4.1 Figure 27.
uint8_t link_field(uint8_t lqi, int8_t rssi) {
    int r = rssi;
    if (r > 8) r = 8;
    if (r < -109) r = -109;
    return static_cast<uint8_t>(((r + 110) / 2) | ((lqi >> 6) << 6));
}

}  // namespace

// Data frame sent by a GPD that is identified by SrcID.
struct proxy::gpdf {
    const uint8_t* nwk;         // signed part starts here
    size_t         signed_len;
    const uint8_t* mic;         // level 2 and 3 only
    const uint8_t* payload;
    size_t         payload_len;
    uint32_t       src_id;
    uint32_t       counter;     // level 0: MAC sequence number
    uint8_t        mac_seq;
    uint8_t        level;
    uint8_t        command;     // meaningless for level 3 (encrypted)
    bool           individual_key;
    bool           rx_after_tx;
    bool           auto_commissioning;
    uint8_t        lqi;
    int8_t         rssi;

    // False: not a GPDF this proxy deals with.
    bool parse(const uint8_t* frame, size_t len);
};

bool proxy::gpdf::parse(const uint8_t* frame, size_t len) {
    reader r(frame, len);

    // MAC header. Extra address fields are allowed and ignored (A.1.4.1.1).
    const uint16_t fc = r.u16();
    const uint8_t dst_mode = (fc >> 10) & 3;
    const uint8_t src_mode = (fc >> 14) & 3;
    if ((fc & 7) != 1 || (fc & 0x0008) || ((fc >> 12) & 3) > 1) {
        return false;  // not a data frame, MAC security, or a newer frame version
    }
    mac_seq = r.u8();
    r.u16();  // destination PAN
    if (dst_mode != 2 || r.u16() != 0xFFFF) {
        return false;
    }
    if (src_mode == 1) {
        return false;
    }
    if (src_mode != 0) {
        if (!(fc & 0x0040)) {
            r.u16();  // source PAN
        }
        r.bytes(src_mode == 2 ? 2 : 8);
    }

    // GP stub NWK header, A.1.4.1.2 and A.1.4.1.3.
    nwk = r.pos();
    const uint8_t nwk_fc = r.u8();
    if ((nwk_fc & 0x03) != 0 || ((nwk_fc >> 2) & 0x0F) != 3) {
        return false;  // ordinary Zigbee, or a Maintenance frame
    }
    auto_commissioning = nwk_fc & 0x40;
    const uint8_t ext = (nwk_fc & 0x80) ? r.u8() : 0;
    if ((ext & 0x07) != 0 || (ext & 0x80)) {
        return false;  // IEEE-addressed, reserved, or sent to a GPD
    }
    level = (ext >> 3) & 3;
    individual_key = ext & 0x20;
    rx_after_tx = ext & 0x40;
    if (level == 1 || (rx_after_tx && auto_commissioning)) {
        return false;
    }
    src_id = r.u32();
    counter = level ? r.u32() : mac_seq;
    command = r.u8();
    const size_t mic_len = level ? MIC_SIZE : 0;
    if (!r.ok() || r.left() < mic_len || !valid_src_id(src_id)) {
        return false;
    }
    payload = r.pos();
    payload_len = r.left() - mic_len;
    signed_len = static_cast<size_t>(payload - nwk) + payload_len;
    mic = level ? payload + payload_len : nullptr;
    // 0xF0-0xFF are only sent to a GPD (A.1.5.2.2).
    return payload_len <= MAX_PAYLOAD && (level == 3 || command < 0xF0);
}

device* proxy::find(uint32_t src_id) {
    for (auto& d : m_devices) {
        if (d.src_id == src_id) return &d;
    }
    return nullptr;
}

size_t proxy::device_count() const {
    size_t n = 0;
    for (const auto& d : m_devices) n += d.src_id != 0;
    return n;
}

bool proxy::restore_device(const device& d) {
    if (!valid_src_id(d.src_id) || find(d.src_id)) return false;
    device* slot = find(0);
    if (!slot) return false;
    *slot = d;
    return true;
}

bool proxy::commissioning(uint32_t now_ms) {
    if (m_open && now_ms - m_opened_ms >= m_window_ms) {
        m_open = false;
    }
    return m_open;
}

bool proxy::on_mac_frame(const uint8_t* frame, size_t len, uint8_t lqi, int8_t rssi, uint32_t now_ms) {
    gpdf f;
    if (!f.parse(frame, len)) return false;
    f.lqi = lqi;
    f.rssi = rssi;

    if (f.level == SECURITY_LEVEL_NONE && f.command == GPD_COMMISSIONING && commissioning(now_ms)) {
        return on_commissioning(f, now_ms);
    }
    device* d = find(f.src_id);
    if (!d) return false;
    if (f.level == SECURITY_LEVEL_MIC) {
        on_secured(f, *d);
    }
    // Any other level does not match the pairing: dropped (A.3.5.2.3).
    return true;
}

void proxy::on_secured(const gpdf& f, device& d) {
    // Freshness (A.3.6.1.3). This also drops the second and third copy of every frame.
    // Checked first: it costs nothing.
    if (f.individual_key != d.individual_key || f.counter <= d.frame_counter) return;
    if (!verify_mic(d, f.counter, f.nwk, f.signed_len, f.mic)) return;

    d.frame_counter = f.counter;
    // Outside commissioning, only these two of the commissioning commands are passed on
    // (A.3.5.2.3).
    if (f.command < 0xE0 || f.command == GPD_COMMISSIONING || f.command == GPD_DECOMMISSIONING) {
        forward(f, false);
    }
    // After forwarding, so that a press does not wait for the flash.
    m_platform.store_counter(d.src_id, d.frame_counter);
}

// Unprotected Commissioning GPDF (A.3.9.1 step 12, payload A.4.2.1.1).
bool proxy::on_commissioning(const gpdf& f, uint32_t now_ms) {
    if (f.auto_commissioning) return true;  // step 12.a
    if (m_candidate.dev.src_id == f.src_id && m_candidate.mac_seq == f.mac_seq &&
        now_ms - m_candidate.seen_ms < DUPLICATE_TIMEOUT_MS) {
        return true;  // another copy of the same transmission
    }

    reader r(f.payload, f.payload_len);
    r.u8();  // DeviceID
    const uint8_t options = r.u8();
    const uint8_t ext = (options & 0x80) ? r.u8() : 0;
    const bool rx_on = options & 0x02;
    const uint8_t level = ext & 0x03;
    const uint8_t key_type = (ext >> 2) & 0x07;
    const bool key_present = ext & 0x20;
    const bool key_encrypted = ext & 0x40;
    const bool counter_present = ext & 0x80;
    if (rx_on || f.rx_after_tx || level != SECURITY_LEVEL_MIC || !key_present || !counter_present) {
        return true;  // outside the supported scope
    }
    device dev = {};
    dev.src_id = f.src_id;
    dev.individual_key = key_type == 0x04 || key_type == 0x07;  // Table 12
    const uint8_t* key = r.bytes(KEY_SIZE);
    const uint8_t* key_mic = key_encrypted ? r.bytes(MIC_SIZE) : nullptr;
    dev.frame_counter = r.u32();
    if (!r.ok()) return true;
    if (!key_encrypted) {
        memcpy(dev.key, key, KEY_SIZE);
    } else if (!unwrap_key(f.src_id, key, key_mic, dev.key)) {
        return true;
    }

    const device* known = find(f.src_id);
    if (!known && !find(0)) return true;  // table full: let the host not list it at all
    if (known && memcmp(known->key, dev.key, KEY_SIZE) == 0 && dev.frame_counter < known->frame_counter) {
        return true;  // a device that keeps its key never lowers its counter: replay
    }

    m_candidate.dev = dev;
    m_candidate.seen_ms = now_ms;
    m_candidate.mac_seq = f.mac_seq;
    m_candidate.pending = true;
    forward(f, true);
    return true;
}

// GP Notification (A.3.3.4.1) and GP Commissioning Notification (A.3.3.4.3).
// The two use different option layouts.
void proxy::forward(const gpdf& f, bool commissioning_notification) {
    uint8_t zcl[3 + 2 + 4 + 4 + 1 + 1 + MAX_PAYLOAD + 2 + 1];
    uint8_t* out = zcl;
    *out++ = 0x11;  // cluster-specific, client to server, no default response
    *out++ = f.mac_seq;
    uint16_t options;
    if (commissioning_notification) {
        *out++ = ZCL_GP_COMMISSIONING_NOTIFICATION;
        options = 1u << 11;  // proxy info present; level 0 and no key: bits 4-8 are 0
    } else {
        *out++ = ZCL_GP_NOTIFICATION;
        const uint16_t key_type = f.individual_key ? 0x04 : 0x00;
        options = static_cast<uint16_t>(f.level << 6 | key_type << 8 | (f.rx_after_tx ? 1u << 11 : 0) |
                                        1u << 12 /* TX queue full */ | 1u << 14 /* proxy info present */);
    }
    put_u16(out, options);
    put_u32(out, f.src_id);
    put_u32(out, f.counter);
    *out++ = f.command;
    *out++ = static_cast<uint8_t>(f.payload_len);
    memcpy(out, f.payload, f.payload_len);
    out += f.payload_len;
    put_u16(out, COORDINATOR_ADDR);
    *out++ = link_field(f.lqi, f.rssi);
    m_platform.forward(static_cast<uint16_t>(f.src_id), f.lqi, f.rssi, zcl, static_cast<size_t>(out - zcl));
}

host_result proxy::on_host_command(const uint8_t* zcl, size_t len, uint32_t now_ms) {
    reader r(zcl, len);
    const uint8_t fc = r.u8();
    r.u8();  // transaction sequence number
    const uint8_t command = r.u8();
    // Cluster-specific, not manufacturer-specific, server to client.
    if (!r.ok() || (fc & 0x0F) != 0x09) return host_result::not_handled;
    switch (command) {
    case ZCL_GP_PAIRING:
        return on_pairing(r.pos(), r.left(), now_ms);
    case ZCL_GP_PROXY_COMMISSIONING_MODE:
        return on_commissioning_mode(r.pos(), r.left(), now_ms);
    default:
        return host_result::not_handled;
    }
}

// GP Proxy Commissioning Mode, A.3.3.5.3.
host_result proxy::on_commissioning_mode(const uint8_t* p, size_t len, uint32_t now_ms) {
    reader r(p, len);
    const uint8_t options = r.u8();
    const uint32_t window_s = (options & 0x02) ? r.u16() : DEFAULT_WINDOW_S;
    if (!r.ok()) return host_result::invalid;
    m_open = options & 0x01;
    m_close_on_pairing = options & 0x04;
    m_opened_ms = now_ms;
    m_window_ms = window_s * 1000;
    return host_result::ok;
}

// GP Pairing, A.3.3.5.2 and A.3.5.2.3.
host_result proxy::on_pairing(const uint8_t* p, size_t len, uint32_t now_ms) {
    reader r(p, len);
    const uint32_t options = r.u24();
    const bool add_sink = options & 0x08;
    const bool remove_gpd = options & 0x10;
    const uint8_t comm_mode = (options >> 5) & 3;
    const uint8_t level = (options >> 9) & 3;
    const uint8_t key_type = (options >> 11) & 7;
    const bool counter_present = options & (1u << 14);
    const bool key_present = options & (1u << 15);
    if (!r.ok()) return host_result::invalid;
    if ((options & 0x07) != 0) return host_result::not_handled;  // IEEE-addressed
    const uint32_t src_id = r.u32();
    if (!r.ok() || !valid_src_id(src_id) || (add_sink && remove_gpd)) return host_result::invalid;

    device* known = find(src_id);
    if (!add_sink) {
        // The host is the only sink, so removing it removes the device.
        if (known) remove(*known);
        if (m_candidate.dev.src_id == src_id) m_candidate.pending = false;
        return host_result::ok;
    }

    r.bytes(comm_mode == 0 || comm_mode == 3 ? 8 + 2 : 2);  // sink address or group
    r.u8();                                                 // DeviceID
    device dev = {};
    dev.src_id = src_id;
    dev.individual_key = key_type == 0x04 || key_type == 0x07;
    dev.frame_counter = counter_present ? r.u32() : 0;
    const uint8_t* key = key_present ? r.bytes(KEY_SIZE) : nullptr;
    if (!r.ok()) return host_result::invalid;
    if (key) memcpy(dev.key, key, KEY_SIZE);
    if (m_candidate.pending && m_candidate.dev.src_id == src_id &&
        now_ms - m_candidate.seen_ms < CANDIDATE_TIMEOUT_MS) {
        dev = m_candidate.dev;
    } else if (!key || !counter_present || level != SECURITY_LEVEL_MIC) {
        return host_result::invalid;
    }
    if (known && memcmp(known->key, dev.key, KEY_SIZE) == 0 && known->frame_counter > dev.frame_counter) {
        dev.frame_counter = known->frame_counter;
    }

    device* slot = known ? known : find(0);
    if (!slot || !m_platform.store_device(dev)) return host_result::no_space;
    *slot = dev;
    m_candidate.pending = false;
    if (m_close_on_pairing) m_open = false;
    return host_result::ok;
}

void proxy::remove(device& d) {
    m_platform.erase_device(d.src_id);
    d = {};
}

void proxy::forget_all() {
    for (auto& d : m_devices) {
        if (d.src_id) remove(d);
    }
    m_candidate = {};
    m_open = false;
}

}  // namespace gp
