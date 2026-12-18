#pragma once
// Connects the Green Power proxy (gp_core) to the ZBOSS stack, the host link and NVS.
// All functions must be called with the ZBOSS lock held, or before the stack starts.
#include "gp_core.h"

namespace gp_proxy {

using result = gp::host_result;
constexpr uint16_t CLUSTER_ID = gp::CLUSTER_ID;
constexpr uint8_t  ENDPOINT = gp::ENDPOINT;

void init();        // after nvs_flash_init()
void forget_all();  // a new network was formed
result on_host_command(const uint8_t* zcl, size_t len);

}  // namespace gp_proxy
