#pragma once
// Zigbee Green Power proxy: protocol logic without any ESP-IDF or ZBOSS dependency
// (only mbedTLS), so that test/gp_proxy runs exactly this code on a PC.
//
// A Green Power device (GPD, e.g. a battery-less switch) never joins; it broadcasts
// short frames (GPDFs). A proxy checks them and passes them on to a sink. The sink is
// the host (zigbee-herdsman), so pairing decisions stay there; this module only
// receives, verifies, de-duplicates and forwards.
//
// "A.x" numbers are sections of the Green Power Basic specification 14-0563-18.
//
// Scope: devices with a 4-byte SrcID that sign their frames (security level 2) and do
// not listen for replies. Others are refused while pairing, because the host would
// list a device whose presses then never get through.

#include <cstddef>
#include <cstdint>

namespace gp {

constexpr uint8_t  ENDPOINT = 242;
constexpr uint16_t PROFILE_ID = 0xA1E0;
constexpr uint16_t CLUSTER_ID = 0x0021;
constexpr uint16_t GROUP_ID = 0x0B84;
constexpr uint16_t COORDINATOR_ADDR = 0x0000;

constexpr size_t KEY_SIZE = 16;
constexpr size_t MAX_DEVICES = 32;

struct device {
    uint32_t src_id;         // 0 = free slot (0 is never a valid SrcID, A.1.4.1.4)
    uint32_t frame_counter;  // last accepted
    uint8_t  key[KEY_SIZE];
    bool     individual_key; // expected SecurityKey bit (Table 12)
};

// What the proxy needs from its surroundings.
struct platform {
    // ZCL frame for the host, to be delivered as if received from `src_addr`.
    virtual void forward(uint16_t src_addr, uint8_t lqi, int8_t rssi, const uint8_t* zcl, size_t len) = 0;
    // Persistence; false = not stored.
    virtual bool store_device(const device& d) = 0;
    virtual bool store_counter(uint32_t src_id, uint32_t counter) = 0;
    virtual void erase_device(uint32_t src_id) = 0;

protected:
    ~platform() = default;
};

enum class host_result : uint8_t {
    not_handled,  // not for the proxy
    ok,
    invalid,
    no_space,
};

// Not thread-safe: the caller serialises (in the firmware: the ZBOSS lock).
class proxy {
public:
    explicit proxy(platform& p) : m_platform(p) {}

    // A device loaded from storage at start-up.
    bool restore_device(const device& d);

    // MAC frame without FCS, as received. Returns true if the proxy took
    // responsibility for it, false if it is none of its business.
    bool on_mac_frame(const uint8_t* frame, size_t len, uint8_t lqi, int8_t rssi, uint32_t now_ms);

    // ZCL frame the host sends to the Green Power endpoint of all proxies or of this one.
    host_result on_host_command(const uint8_t* zcl, size_t len, uint32_t now_ms);

    // The host formed a new network: all pairings are gone.
    void forget_all();

    size_t device_count() const;
    bool commissioning(uint32_t now_ms);

private:
    struct gpdf;

    device* find(uint32_t src_id);
    bool on_commissioning(const gpdf& f, uint32_t now_ms);
    void on_secured(const gpdf& f, device& d);
    void forward(const gpdf& f, bool commissioning_notification);
    host_result on_pairing(const uint8_t* p, size_t len, uint32_t now_ms);
    host_result on_commissioning_mode(const uint8_t* p, size_t len, uint32_t now_ms);
    void remove(device& d);

    platform& m_platform;
    device m_devices[MAX_DEVICES] = {};

    bool     m_open = false;
    bool     m_close_on_pairing = false;
    uint32_t m_opened_ms = 0;
    uint32_t m_window_ms = 0;

    // Last accepted Commissioning GPDF. Its key was checked against the check value in
    // the frame, so it takes precedence over the copy the host sends back.
    struct {
        device   dev;
        uint32_t seen_ms;
        uint8_t  mac_seq;
        bool     pending;  // the host has not answered yet
    } m_candidate = {};
};

}  // namespace gp
