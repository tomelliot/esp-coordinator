# Green Power proxy tests

Run `main/gp_core.cpp` on a PC, with address and undefined-behaviour sanitizers:

    IDF_PATH=/path/to/esp-idf make check

Check the frames against an installed zigbee-herdsman (11.3.0 or later):

    build/gp_core_test --dump | node host_check.js /path/to/node_modules/zigbee-herdsman

Replay recorded frames: `build/gp_core_test --replay FILE`. **A recorded pairing frame reveals the key of that switch** (it is wrapped with a public key only), so never commit recordings. All switches in the tests are made up.
