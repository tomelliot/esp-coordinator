# Runs main/gp_core.cpp on the PC. Needs g++ and ESP-IDF's copy of mbedTLS.
#   IDF_PATH=... make check
IDF_PATH ?= $(error set IDF_PATH)
MBEDTLS  := $(IDF_PATH)/components/mbedtls/mbedtls
BUILD    ?= build
SAN      := -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all
LIB_OBJ  := $(addprefix $(BUILD)/,aes.o ccm.o cipher.o cipher_wrap.o constant_time.o platform_util.o block_cipher.o)
CPPFLAGS := -I$(MBEDTLS)/include -I../../main '-DMBEDTLS_CONFIG_FILE="mbedtls_config_test.h"' -I.

check: $(BUILD)/gp_core_test
	$<

$(BUILD)/gp_core_test: gp_core_test.cpp ../../main/gp_core.cpp ../../main/gp_core.h $(LIB_OBJ)
	$(CXX) -std=c++20 -Wall -Wextra -Werror $(SAN) $(CPPFLAGS) -o $@ gp_core_test.cpp ../../main/gp_core.cpp $(LIB_OBJ)

$(BUILD)/%.o: $(MBEDTLS)/library/%.c mbedtls_config_test.h
	@mkdir -p $(BUILD)
	$(CC) -O2 $(CPPFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD)

.PHONY: check clean
