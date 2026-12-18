#include "gp_proxy.h"
#include "sdkconfig.h"

#if CONFIG_NCP_GREEN_POWER

#include "commands.h"
#include "zb_ncp.h"

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <esp_log.h>
#include <esp_timer.h>
#include <nvs.h>

// Never log keys or Commissioning frames here: the key in such a frame is wrapped with
// a public key only.
static const char* TAG = "GP";

namespace {

// Per switch: blob "d<SrcID>" and counter "c<SrcID>". The counter is written on every
// press. That takes one 32-byte NVS entry, so each flash page is erased once in several
// hundred presses, which is far from wearing it out.
constexpr char NVS_NAMESPACE[] = "gp_proxy";
constexpr uint8_t RECORD_VERSION = 1;

struct record_t {
    uint8_t version;
    uint8_t individual_key;
    uint8_t key[gp::KEY_SIZE];
} __attribute__((packed));

struct nvs_key {
    char name[10];
    nvs_key(char type, uint32_t src_id) { snprintf(name, sizeof(name), "%c%08" PRIx32, type, src_id); }
};

uint32_t now_ms() { return static_cast<uint32_t>(esp_timer_get_time() / 1000); }

class esp_platform final : public gp::platform {
public:
    void load(gp::proxy& proxy) {
        esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &m_nvs);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "nvs_open: %s", esp_err_to_name(err));
            m_nvs = 0;
            return;
        }
        nvs_iterator_t it = nullptr;
        err = nvs_entry_find(NVS_DEFAULT_PART_NAME, NVS_NAMESPACE, NVS_TYPE_BLOB, &it);
        for (; err == ESP_OK; err = nvs_entry_next(&it)) {
            nvs_entry_info_t info;
            if (nvs_entry_info(it, &info) == ESP_OK && info.key[0] == 'd') {
                load_device(proxy, info.key);
            }
        }
        nvs_release_iterator(it);
        ESP_LOGI(TAG, "%u switches", unsigned(proxy.device_count()));
    }

    void forward(uint16_t src_addr, uint8_t lqi, int8_t rssi, const uint8_t* zcl, size_t len) override {
        // APSDE_DATA_IND, see data_indication() in zb_ncp.cpp for the fields.
        struct header_t {
            uint8_t  param_length;
            uint16_t data_length;
            uint8_t  aps_fc;
            uint16_t src_nwk, dst_nwk, grp_nwk;
            uint8_t  dst_endpoint, src_endpoint;
            uint16_t cluster_id, profile_id;
            uint8_t  aps_counter;
            uint16_t src_mac, dst_mac;
            uint8_t  lqi;
            int8_t   rssi;
            uint8_t  aps_key;
        } __attribute__((packed));
        static_assert(sizeof(header_t) == 24);

        uint8_t out[sizeof(header_t) + 127];
        if (len < 2 || len > sizeof(out) - sizeof(header_t)) {
            ESP_LOGE(TAG, "frame for the host too long: %u", unsigned(len));
            return;
        }
        header_t h = {};
        h.data_length = static_cast<uint16_t>(len);
        h.src_nwk = src_addr;
        h.dst_nwk = gp::COORDINATOR_ADDR;
        h.grp_nwk = gp::GROUP_ID;
        h.dst_endpoint = gp::ENDPOINT;
        h.src_endpoint = gp::ENDPOINT;
        h.cluster_id = gp::CLUSTER_ID;
        h.profile_id = gp::PROFILE_ID;
        h.aps_counter = zcl[1];
        h.src_mac = src_addr;
        h.dst_mac = gp::COORDINATOR_ADDR;
        h.lqi = lqi;
        h.rssi = rssi;
        memcpy(out, &h, sizeof(h));
        memcpy(out + sizeof(h), zcl, len);
        zb_ncp::indication(APSDE_DATA_IND, out, sizeof(h) + len);
    }

    bool store_device(const gp::device& d) override {
        record_t r = {};
        r.version = RECORD_VERSION;
        r.individual_key = d.individual_key;
        memcpy(r.key, d.key, sizeof(r.key));
        // Counter first: a record without its counter would accept old frames.
        esp_err_t err = nvs_set_u32(m_nvs, nvs_key('c', d.src_id).name, d.frame_counter);
        if (err == ESP_OK) err = nvs_set_blob(m_nvs, nvs_key('d', d.src_id).name, &r, sizeof(r));
        if (err == ESP_OK) err = nvs_commit(m_nvs);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "storing %08" PRIx32 ": %s", d.src_id, esp_err_to_name(err));
            return false;
        }
        ESP_LOGI(TAG, "paired %08" PRIx32, d.src_id);
        return true;
    }

    bool store_counter(uint32_t src_id, uint32_t counter) override {
        esp_err_t err = nvs_set_u32(m_nvs, nvs_key('c', src_id).name, counter);
        if (err == ESP_OK) err = nvs_commit(m_nvs);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "storing counter of %08" PRIx32 ": %s", src_id, esp_err_to_name(err));
        }
        return err == ESP_OK;
    }

    void erase_device(uint32_t src_id) override {
        nvs_erase_key(m_nvs, nvs_key('d', src_id).name);
        nvs_erase_key(m_nvs, nvs_key('c', src_id).name);
        nvs_commit(m_nvs);
        ESP_LOGI(TAG, "removed %08" PRIx32, src_id);
    }

private:
    void load_device(gp::proxy& proxy, const char* name) {
        gp::device d = {};
        d.src_id = strtoul(name + 1, nullptr, 16);
        record_t r;
        size_t size = sizeof(r);
        if (nvs_get_blob(m_nvs, name, &r, &size) != ESP_OK || size != sizeof(r) || r.version != RECORD_VERSION ||
            nvs_get_u32(m_nvs, nvs_key('c', d.src_id).name, &d.frame_counter) != ESP_OK) {
            ESP_LOGE(TAG, "unusable record %s, pair that switch again", name);
            return;
        }
        d.individual_key = r.individual_key;
        memcpy(d.key, r.key, sizeof(d.key));
        proxy.restore_device(d);
    }

    nvs_handle_t m_nvs = 0;
};

esp_platform s_platform;
gp::proxy s_proxy(s_platform);

}  // namespace

void gp_proxy::init() { s_platform.load(s_proxy); }
void gp_proxy::forget_all() { s_proxy.forget_all(); }
gp_proxy::result gp_proxy::on_host_command(const uint8_t* zcl, size_t len) {
    return s_proxy.on_host_command(zcl, len, now_ms());
}

// Called by the stack's network layer (ZBOSS task, lock held) with a received GP frame:
// MAC frame without FCS, then LQI and RSSI. The stack's own GP code drops frames of
// switches it has not paired itself, before any of its application hooks, hence the
// linker wrap. The buffer belongs to the callee.
extern "C" void __real_zb_gp_mcps_data_indication(zb_uint8_t param);
extern "C" void __wrap_zb_gp_mcps_data_indication(zb_uint8_t param) {
    const auto frame = static_cast<const uint8_t*>(zb_buf_begin(param));
    const size_t len = zb_buf_len(param);
    if (len > 2 && s_proxy.on_mac_frame(frame, len - 2, frame[len - 2], static_cast<int8_t>(frame[len - 1]), now_ms())) {
        zb_buf_free(param);
        return;
    }
    __real_zb_gp_mcps_data_indication(param);
}

#else

void gp_proxy::init() {}
void gp_proxy::forget_all() {}
gp_proxy::result gp_proxy::on_host_command(const uint8_t*, size_t) { return result::not_handled; }

#endif
