CC ?= cc
# WALLY_ABI_NO_ELEMENTS changes libwally's struct layouts, so libwally and
# every test must agree on it, as on the device.
CFLAGS = -Wall -Wextra -g -DWALLY_ABI_NO_ELEMENTS

# SANITIZE=1 builds every test, libwally included, with ASan and UBSan (see
# `just test-asan`); `make clean` when toggling. libwally then avoids the
# unaligned loads UBSan reports, which the device does by design.
ifeq ($(SANITIZE),1)
  CFLAGS += -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
	-fno-sanitize-recover=undefined
  SANITIZE_WALLY_DEFS = -DAVOID_UNALIGNED_ACCESS
endif

ROOT = ../../..
WALLY_DIR = $(ROOT)/components/libwally-core
WALLY_SRC = $(WALLY_DIR)/kern_combined.c
WALLY_INC = $(WALLY_DIR)/upstream/include
WALLY_DEPS := $(WALLY_DIR)/config.h $(WALLY_DIR)/kern_bech32.h $(wildcard $(WALLY_INC)/*.h) \
	$(shell find $(WALLY_DIR)/upstream/src -name '*.[ch]' -o -name '*.inl' 2>/dev/null)

WALLY_PRIV_INCS = \
	-I$(WALLY_DIR) \
	-I$(WALLY_DIR)/upstream \
	-I$(WALLY_DIR)/upstream/src \
	-I$(WALLY_DIR)/upstream/src/ccan \
	-I$(WALLY_DIR)/upstream/src/secp256k1/include

# HAVE_PSA_CRYPTO_H: hash through PSA like the device build, so its glue and
# the uncached BIP341 path are what the tests run. Every libwally link line
# then needs -lmbedcrypto.
WALLY_DEFS = -DBUILD_MINIMAL=1 -DECMULT_WINDOW_SIZE=8 \
	-DHAVE_PSA_CRYPTO_H $(SANITIZE_WALLY_DEFS)

WALLY_CFLAGS = $(WALLY_PRIV_INCS) $(WALLY_DEFS)

# ESP-IDF stubs (esp_log.h etc.)
ESP_STUBS_INC = stubs

# Test includes: wally public headers + esp stubs + main source tree
TEST_INCS = -I$(ROOT)/components/bip138/include -I$(WALLY_INC) \
	-I$(WALLY_DIR)/upstream/src/secp256k1/include -I$(WALLY_DIR) -I$(ROOT)/components/secure_memory/include -I$(ESP_STUBS_INC) -I$(ROOT)/main

# KEF pulls in crypto_utils/entropy_pool/deflate_codec, which need a handful of
# ESP-IDF headers.  Reuse the simulator's stub headers instead of a second copy;
# the implementations they declare live in stubs/esp_hw_stub.c.
SIM_STUBS_INC = $(ROOT)/simulator/platform/esp_idf_stubs/include
SIM_SDKCONFIG_INC = $(ROOT)/simulator/platform
DEFLATE_DIR = $(ROOT)/components/deflate_codec/src
KEF_INCS = $(TEST_INCS) -I$(SIM_STUBS_INC) -I$(SIM_SDKCONFIG_INC) -I$(DEFLATE_DIR) \
	-include mbedtls_compat.h

MBEDTLS_COMPAT_H = $(SIM_STUBS_INC)/mbedtls_compat.h
# The host mbedTLS predates the PSA key derivation pbkdf2.c uses, so every test
# linking crypto_utils.c but not pbkdf2.c takes the simulator's PBKDF2.
HOST_PBKDF2 = $(ROOT)/simulator/platform/esp_idf_stubs/pbkdf2_sim.c

LIBWALLY = libwally.a

# test_sp_keys decodes BIP 377 requests
BIP377_INCS = -I$(ROOT)/components/bip377/include
BIP377_SRCS = $(wildcard $(ROOT)/components/bip377/src/*.c)

# bip_nonces_cache, the firmware's Rust staticlib, built for the host: the
# MuSig2 signer reaches its nonce cache sessions through it.
NONCES_CACHE_INCS = -I$(ROOT)/components/bip_nonces_cache/upstream/bip-nonces-cache-ll/include
NONCES_CACHE_DIR = kern_bip_nonces_cache
NONCES_CACHE_LIB = $(NONCES_CACHE_DIR)/release/libkern_bip_nonces_cache.a
NONCES_CACHE_LIBS = $(NONCES_CACHE_LIB) -lpthread -ldl
# The simulator's NVS, kept in files under the data dir a test sets
NVS_SIM_SRC = $(ROOT)/simulator/platform/esp_idf_stubs/nvs_sim.c
NONCE_CACHE_SRC = ../nonce_cache.c ../nonce_cache.h

# Headers outside main/core that the tests compile, over-approximated: a full
# rebuild takes seconds.
COMMON_H = descriptor_helpers.h ../../utils/attributes.h $(shell find stubs $(SIM_STUBS_INC) -name '*.h') \
	$(SIM_SDKCONFIG_INC)/sdkconfig.h \
	$(DEFLATE_DIR)/deflate_codec.h $(SD_CARD_INC)/sd_card.h \
	$(wildcard $(BIP138_DIR)/include/*.h $(BIP138_DIR)/src/*.h)

# Each *_H is a header plus the main/core headers it includes.
SS_H = ../ss_whitelist.h ../bip32_path.h ../script_templates.h
REGISTRY_H = ../registry.h ../storage.h ../wallet.h $(SS_H)
PSBT_H = ../psbt.h $(REGISTRY_H)

SRCS_DERIV = test_derivation_path.c
TARGET_DERIV = test_derivation_path

SRCS_SS_PARSE = test_ss_whitelist_parse.c
TARGET_SS_PARSE = test_ss_whitelist_parse

SRCS_SS_WHITELISTED = test_ss_whitelist_is_whitelisted.c
TARGET_SS_WHITELISTED = test_ss_whitelist_is_whitelisted

SRCS_SS_REGEN = test_ss_whitelist_regen.c
TARGET_SS_REGEN = test_ss_whitelist_regen

SRCS_PSB = test_purpose_binding.c
TARGET_PSB = test_purpose_binding

SRCS_REG_MATCH = test_registry_match.c
TARGET_REG_MATCH = test_registry_match
REGISTRY_SRC = ../registry.c $(REGISTRY_H) ../descriptor_validator.h ../miniscript_policy.h \
	../bip138_backup.h ../bip138_keys.h ../descriptor_checksum.h $(DESCRIPTOR_TYPE_SRC) ../key.h ../../utils/secure_mem.h \
	../descriptor_keys.c ../descriptor_keys.h ../silent_payments.h

DESCRIPTOR_CHECKSUM_SRC = ../descriptor_checksum.c ../descriptor_checksum.h
DESCRIPTOR_TYPE_SRC = ../descriptor_type.c ../descriptor_type.h
# Kern's libwally descriptor parse flags and its musig() leaf rewrite, linked
# by every test that parses; the rewrite needs descriptor_checksum.c too.
DESCRIPTOR_PARSE_SRC = ../descriptor_parse.c ../wallet.h ../musig_leaves.c ../musig_leaves.h ../descriptor_checksum.c

BIP32_PATH_SRC = ../bip32_path.c $(SS_H)
SCRIPT_TEMPLATE_SRC = ../script_templates.c ../script_templates.h
REGISTRY_STUB_SRC = stubs/registry_stub.c
REGISTRY_PERSIST_STUB_SRC = stubs/registry_persist_stub.c
VALIDATOR_KEYED_STUB_SRC = stubs/validator_keyed_stub.c

SRCS_REG_PARSE = test_registry_parse.c
TARGET_REG_PARSE = test_registry_parse

PSBT_C_SRCS = ../psbt_audit.c ../psbt_classify.c ../psbt_sign.c
PSBT_SRC = $(PSBT_C_SRCS) ../psbt_internal.h ../key.h $(PSBT_H) ../musig_psbt.c ../musig_psbt.h
SRCS_PSBT_CLASSIFY = test_psbt_classify.c
TARGET_PSBT_CLASSIFY = test_psbt_classify
PSBT_KEY_OBJ = test_psbt_key.o

SRCS_MS_POLICY = test_miniscript_policy.c
TARGET_MS_POLICY = test_miniscript_policy
MS_POLICY_SRC = ../miniscript_policy.c ../miniscript_policy.h

SRCS_BIP322 = test_bip322.c
TARGET_BIP322 = test_bip322
BIP322_SRC = ../bip322.c ../bip322.h ../message_sign.c ../message_sign.h \
	../message_validation.h ../key.h ../../utils/secure_mem.h $(PSBT_H)

SRCS_ESTIMATED_ENTROPY = test_estimated_entropy.c
TARGET_ESTIMATED_ENTROPY = test_estimated_entropy
ESTIMATED_ENTROPY_SRC = ../../utils/estimated_entropy.c ../../utils/estimated_entropy.h
DICE_QUALITY_SRC = ../../utils/dice_quality.c ../../utils/dice_quality.h

SRCS_UTF8 = test_utf8.c
TARGET_UTF8 = test_utf8
UTF8_SRC = ../../utils/utf8.c ../../utils/utf8.h

SRCS_PIN_ATTEMPT = test_pin_attempt.c
TARGET_PIN_ATTEMPT = test_pin_attempt

SRCS_PSBT_PARSE = test_psbt_parse.c
TARGET_PSBT_PARSE = test_psbt_parse

SRCS_FW_UPDATE = test_fw_update.c
TARGET_FW_UPDATE = test_fw_update
FW_UPDATE_SRC = ../fw_update.c ../fw_update.h
FW_UPDATE_LIBS = -lmbedcrypto

SRCS_DESC_VALIDATOR = test_descriptor_validator.c
TARGET_DESC_VALIDATOR = test_descriptor_validator
DESC_VALIDATOR_SRC = ../descriptor_validator.c ../descriptor_validator.h \
	../wallet.c ../wallet.h ../miniscript_policy.c ../miniscript_policy.h \
	../descriptor_checksum.h $(DESCRIPTOR_TYPE_SRC) ../key.h ../psbt_internal.h $(PSBT_H)

SRCS_STORAGE = test_storage.c
TARGET_STORAGE = test_storage
STORAGE_OBJ = test_storage_core.o
SD_CARD_INC = $(ROOT)/components/sd_card/include

SRCS_KEY = test_key.c
TARGET_KEY = test_key

SRCS_CRYPTO_UTILS = test_crypto_utils.c
TARGET_CRYPTO_UTILS = test_crypto_utils
CRYPTO_UTILS_SRC = ../crypto_utils.c ../crypto_utils.h ../entropy_pool.c \
	../entropy_pool.h ../pbkdf2.h ../../utils/secure_mem.h stubs/esp_hw_stub.c \
	$(HOST_PBKDF2) $(MBEDTLS_COMPAT_H)

SRCS_PBKDF2 = test_pbkdf2.c
TARGET_PBKDF2 = test_pbkdf2
PBKDF2_OBJ = test_pbkdf2_core.o

# crypto_init() with the crypto it sets up, for tests built without KEF_INCS.
CRYPTO_INIT_LIB = test_crypto_init.a
CRYPTO_INIT_OBJS = crypto_init.o secp_hardening.o crypto_utils.o entropy_pool.o \
	esp_hw_stub.o pbkdf2_sim.o

SRCS_KEF = test_kef.c
TARGET_KEF = test_kef
KEF_SRC = ../kef.c ../kef.h ../base43.c ../base43.h $(CRYPTO_UTILS_SRC) \
	$(DEFLATE_DIR)/deflate_codec.c

KEF_LIBS = -lmbedcrypto -lz

SS_SRC = ../ss_whitelist.c $(SS_H) ../key.h ../miniscript_policy.h $(DESCRIPTOR_TYPE_SRC) $(SCRIPT_TEMPLATE_SRC)
KEY_SRC = ../key.c ../key.h $(BIP32_PATH_SRC) ../../utils/secure_mem.h

BIP138_DIR = $(ROOT)/components/bip138
BIP138_SRCS = $(wildcard $(BIP138_DIR)/src/*.c)
BIP138_INCS = -I$(BIP138_DIR)/include -I$(BIP138_DIR)/test
SRCS_BIP138_KEYS = test_bip138_keys.c
TARGET_BIP138_KEYS = test_bip138_keys
SRCS_BIP138_BACKUP = test_bip138_backup.c
TARGET_BIP138_BACKUP = test_bip138_backup
KEY_STUB_SRC = stubs/key_stub.c

SRCS_ADDRESS_MATCH = test_address_match.c
TARGET_ADDRESS_MATCH = test_address_match
ADDRESS_MATCH_SRC = ../address_match.c ../address_match.h ../descriptor_branch.c ../descriptor_branch.h ../psbt_internal.h $(PSBT_H) $(DESCRIPTOR_PARSE_SRC)

SRCS_DESCRIPTOR_TEXT = test_descriptor_text.c
TARGET_DESCRIPTOR_TEXT = test_descriptor_text
DESCRIPTOR_TEXT_SRC = ../descriptor_text.c ../descriptor_text.h

SRCS_MESSAGE_SIGN = test_message_sign.c
TARGET_MESSAGE_SIGN = test_message_sign

SRCS_SBV2 = test_sbv2.c
TARGET_SBV2 = test_sbv2
SBV2_SRC = ../sbv2.c ../sbv2.h

SRCS_SELF_TEST = test_self_test.c
TARGET_SELF_TEST = test_self_test
SELF_TEST_SRC = ../self_test.c ../self_test.h ../crypto_init.c ../crypto_init.h \
	../secp_hardening.c ../secp_hardening.h ../message_sign.c ../message_sign.h \
	../dice_mnemonic.c ../dice_mnemonic.h ../descriptor_parse.c ../musig_leaves.c ../descriptor_checksum.c ../wallet.h \
	$(KEY_SRC) $(SCRIPT_TEMPLATE_SRC) $(CRYPTO_UTILS_SRC)

# libwally's own descriptor vectors (taptrees, multi_a), against the library
# exactly as Kern builds it.
SRCS_WALLY_DESCRIPTOR = $(WALLY_DIR)/upstream/src/ctest/test_descriptor.c
TARGET_WALLY_DESCRIPTOR = test_wally_descriptor

SRCS_SEEDQR = test_seedqr.c
TARGET_SEEDQR = test_seedqr
SRCS_MNEMONIC_WORDS = test_mnemonic_words.c
TARGET_MNEMONIC_WORDS = test_mnemonic_words
SRCS_DESCRIPTOR_BRANCH = test_descriptor_branch.c
TARGET_DESCRIPTOR_BRANCH = test_descriptor_branch

SRCS_SILENTPAYMENTS = test_silentpayments.c
TARGET_SILENTPAYMENTS = test_silentpayments

SRCS_DLEQ = test_dleq.c
TARGET_DLEQ = test_dleq
DLEQ_SRC = ../dleq.c ../dleq.h

SRCS_SP_KEYS = test_sp_keys.c
TARGET_SP_KEYS = test_sp_keys
SP_SRC = ../silent_payments.c ../silent_payments.h

SRCS_SP_PSBT = test_sp_psbt.c
TARGET_SP_PSBT = test_sp_psbt
# The BIP375 signer and what it pulls in, past key.c and its helpers
SP_PSBT_SRC = ../sp_psbt.c ../sp_psbt.h $(SP_SRC) $(DLEQ_SRC) $(CRYPTO_UTILS_SRC)
SP_PSBT_LINK = ../sp_psbt.c ../silent_payments.c ../dleq.c ../crypto_utils.c \
	../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2)

SRCS_MUSIG_PSBT = test_musig_psbt.c
TARGET_MUSIG_PSBT = test_musig_psbt

SRCS_NONCE_CACHE = test_nonce_cache.c
TARGET_NONCE_CACHE = test_nonce_cache

SRCS_MULTISIG_SETUP = test_multisig_setup.c
TARGET_MULTISIG_SETUP = test_multisig_setup
MULTISIG_SETUP_SRC = ../multisig_setup.c ../multisig_setup.h

SRCS_PSBT_REVIEW = test_psbt_review.c
TARGET_PSBT_REVIEW = test_psbt_review
PSBT_REVIEW_SRC = ../psbt_review.c ../psbt_review.h $(PSBT_H)

SRCS_PAYLOAD_CLASSIFY = test_payload_classify.c
TARGET_PAYLOAD_CLASSIFY = test_payload_classify
PAYLOAD_CLASSIFY_SRC = ../payload_classify.c ../payload_classify.h \
	../message_sign.c ../message_sign.h ../message_validation.h \
	../../qr/seedqr.c ../../qr/seedqr.h \
	../../utils/text_file.c ../../utils/text_file.h \
	../../utils/secure_mem.h $(KEF_SRC)

all: $(TARGET_DERIV) $(TARGET_SS_PARSE) $(TARGET_SS_WHITELISTED) $(TARGET_SS_REGEN) $(TARGET_PSB) $(TARGET_REG_MATCH) $(TARGET_REG_PARSE) $(TARGET_PSBT_CLASSIFY) $(TARGET_MS_POLICY) $(TARGET_BIP322) $(TARGET_ESTIMATED_ENTROPY) $(TARGET_UTF8) $(TARGET_PIN_ATTEMPT) $(TARGET_KEF) $(TARGET_PSBT_PARSE) $(TARGET_FW_UPDATE) $(TARGET_DESC_VALIDATOR) $(TARGET_STORAGE) $(TARGET_KEY) $(TARGET_CRYPTO_UTILS) $(TARGET_PBKDF2) $(TARGET_BIP138_KEYS) $(TARGET_BIP138_BACKUP) $(TARGET_MULTISIG_SETUP) $(TARGET_ADDRESS_MATCH) $(TARGET_DESCRIPTOR_TEXT) $(TARGET_MESSAGE_SIGN) $(TARGET_WALLY_DESCRIPTOR) $(TARGET_SEEDQR) $(TARGET_MNEMONIC_WORDS) $(TARGET_DESCRIPTOR_BRANCH) $(TARGET_SELF_TEST) $(TARGET_SBV2) $(TARGET_PSBT_REVIEW) $(TARGET_PAYLOAD_CLASSIFY) $(TARGET_SILENTPAYMENTS) $(TARGET_DLEQ) $(TARGET_SP_KEYS) $(TARGET_SP_PSBT) $(TARGET_MUSIG_PSBT) $(TARGET_NONCE_CACHE)

$(LIBWALLY): $(WALLY_SRC) $(WALLY_DEPS) $(WALLY_DIR)/kern_wally.c $(WALLY_DIR)/kern_wally.h $(ROOT)/components/secure_memory/secret_alloc.c $(ROOT)/components/secure_memory/include/secure_memory.h Makefile
	$(CC) $(CFLAGS) $(WALLY_CFLAGS) -c -o combined.o $<
	$(CC) $(CFLAGS) -I$(WALLY_INC) -I$(ROOT)/components/secure_memory/include -c -o kern_wally.o $(WALLY_DIR)/kern_wally.c
	$(CC) $(CFLAGS) -I$(ROOT)/components/secure_memory/include -c -o secret_alloc.o $(ROOT)/components/secure_memory/secret_alloc.c
	ar rcs $@ combined.o kern_wally.o secret_alloc.o

$(TARGET_DERIV) $(TARGET_SS_PARSE) $(TARGET_SS_WHITELISTED) $(TARGET_SS_REGEN) $(TARGET_PSB) $(TARGET_REG_MATCH) $(TARGET_REG_PARSE) $(TARGET_PSBT_CLASSIFY) $(TARGET_MS_POLICY) $(TARGET_BIP322) $(TARGET_ESTIMATED_ENTROPY) $(TARGET_UTF8) $(TARGET_PIN_ATTEMPT) $(TARGET_KEF) $(TARGET_PSBT_PARSE) $(TARGET_FW_UPDATE) $(TARGET_DESC_VALIDATOR) $(TARGET_STORAGE) $(TARGET_KEY) $(TARGET_CRYPTO_UTILS) $(TARGET_PBKDF2) $(TARGET_BIP138_KEYS) $(TARGET_BIP138_BACKUP) $(TARGET_MULTISIG_SETUP) $(TARGET_ADDRESS_MATCH) $(TARGET_DESCRIPTOR_TEXT) $(TARGET_MESSAGE_SIGN) $(TARGET_WALLY_DESCRIPTOR) $(TARGET_SEEDQR) $(TARGET_MNEMONIC_WORDS) $(TARGET_DESCRIPTOR_BRANCH) $(TARGET_SELF_TEST) $(TARGET_SBV2) $(TARGET_PSBT_REVIEW) $(TARGET_PAYLOAD_CLASSIFY) $(TARGET_SILENTPAYMENTS) $(TARGET_DLEQ) $(TARGET_SP_KEYS) $(TARGET_SP_PSBT) $(TARGET_MUSIG_PSBT) $(TARGET_NONCE_CACHE) $(PSBT_KEY_OBJ) $(STORAGE_OBJ) $(PBKDF2_OBJ) $(CRYPTO_INIT_LIB): $(COMMON_H)

$(TARGET_DERIV): $(SRCS_DERIV) $(BIP32_PATH_SRC)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_DERIV) ../bip32_path.c

$(TARGET_SS_PARSE): $(SRCS_SS_PARSE) $(SS_SRC) $(KEY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_SS_PARSE) ../ss_whitelist.c ../descriptor_type.c ../script_templates.c $(KEY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_SS_WHITELISTED): $(SRCS_SS_WHITELISTED) $(SS_SRC) $(KEY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_SS_WHITELISTED) ../ss_whitelist.c ../descriptor_type.c ../script_templates.c $(KEY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_SS_REGEN): $(SRCS_SS_REGEN) $(SS_SRC) $(KEY_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_SS_REGEN) ../key.c ../ss_whitelist.c ../descriptor_type.c ../bip32_path.c ../script_templates.c $(LIBWALLY) -lmbedcrypto

$(TARGET_PSB): $(SRCS_PSB) $(SS_SRC) $(KEY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_PSB) ../ss_whitelist.c ../descriptor_type.c ../script_templates.c $(KEY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_REG_MATCH): $(SRCS_REG_MATCH) $(REGISTRY_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) $(BIP32_PATH_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(REGISTRY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_REG_MATCH) ../registry.c ../descriptor_keys.c $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) ../bip32_path.c ../descriptor_checksum.c ../descriptor_type.c ../descriptor_parse.c ../musig_leaves.c $(REGISTRY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_REG_PARSE): $(SRCS_REG_PARSE) $(REGISTRY_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) $(BIP32_PATH_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(REGISTRY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_REG_PARSE) ../registry.c ../descriptor_keys.c $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) ../bip32_path.c ../descriptor_checksum.c ../descriptor_type.c ../descriptor_parse.c ../musig_leaves.c $(REGISTRY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(PSBT_KEY_OBJ): $(KEY_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -Dkey_get_fingerprint=key_get_fingerprint_raw -c -o $@ ../key.c

$(TARGET_PSBT_CLASSIFY): $(SRCS_PSBT_CLASSIFY) sp_fixture.h ../settings.h $(PSBT_SRC) ../psbt_gate.c ../psbt_gate.h ../psbt_parse.c ../psbt_review.h $(SS_SRC) $(KEY_SRC) $(REGISTRY_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(SP_PSBT_SRC) $(NONCE_CACHE_SRC) $(LIBWALLY) $(PSBT_KEY_OBJ) $(CRYPTO_INIT_LIB) $(NONCES_CACHE_LIB)
	$(CC) $(CFLAGS) $(KEF_INCS) $(NONCES_CACHE_INCS) -DPSBT_TESTING -Wl,--wrap=malloc -Wl,--wrap=wally_psbt_signing_cache_disable -Wl,--wrap=wally_descriptor_to_script -Wl,--wrap=key_get_derived_key_components -Wl,--wrap=wally_psbt_sign_bip32 -o $@ $(SRCS_PSBT_CLASSIFY) $(PSBT_KEY_OBJ) ../ss_whitelist.c ../registry.c ../descriptor_keys.c $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) $(PSBT_C_SRCS) ../psbt_gate.c ../psbt_parse.c ../musig_psbt.c ../nonce_cache.c $(NVS_SIM_SRC) ../bip32_path.c ../script_templates.c ../descriptor_checksum.c ../descriptor_type.c ../descriptor_parse.c ../musig_leaves.c $(SP_PSBT_LINK) $(CRYPTO_INIT_LIB) $(LIBWALLY) $(NONCES_CACHE_LIBS) -lmbedcrypto

$(TARGET_PSBT_PARSE): $(SRCS_PSBT_PARSE) ../psbt_parse.c $(PSBT_H) $(KEY_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(SP_PSBT_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_PSBT_PARSE) ../psbt_parse.c ../key.c ../bip32_path.c ../descriptor_checksum.c ../musig_leaves.c $(SP_PSBT_LINK) $(LIBWALLY) -lmbedcrypto

$(TARGET_MS_POLICY): $(SRCS_MS_POLICY) $(MS_POLICY_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_MS_POLICY) ../miniscript_policy.c $(LIBWALLY) -lmbedcrypto

$(TARGET_BIP322): $(SRCS_BIP322) $(BIP322_SRC) $(SCRIPT_TEMPLATE_SRC) $(KEY_STUB_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_BIP322) ../bip322.c ../message_sign.c ../bip32_path.c ../script_templates.c $(KEY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_ESTIMATED_ENTROPY): $(SRCS_ESTIMATED_ENTROPY) $(ESTIMATED_ENTROPY_SRC) $(DICE_QUALITY_SRC)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_ESTIMATED_ENTROPY) ../../utils/estimated_entropy.c ../../utils/dice_quality.c -lm

$(TARGET_UTF8): $(SRCS_UTF8) $(UTF8_SRC)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_UTF8) ../../utils/utf8.c

$(TARGET_PIN_ATTEMPT): $(SRCS_PIN_ATTEMPT) ../pin_attempt.h ../pin.h
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_PIN_ATTEMPT)

$(TARGET_KEF): $(SRCS_KEF) $(KEF_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_KEF) ../kef.c ../base43.c \
		../crypto_utils.c ../entropy_pool.c $(HOST_PBKDF2) \
		$(DEFLATE_DIR)/deflate_codec.c \
		stubs/esp_hw_stub.c $(KEF_LIBS)

$(TARGET_FW_UPDATE): $(SRCS_FW_UPDATE) $(FW_UPDATE_SRC) $(wildcard stubs/*.h)
	$(CC) $(CFLAGS) $(TEST_INCS) -DCONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT=1 \
		-o $@ $(SRCS_FW_UPDATE) ../fw_update.c $(FW_UPDATE_LIBS)

# The host compiler flags the %zu session-id suffix as truncatable; the
# firmware build carries -Wno-format for the same reason.
$(TARGET_DESC_VALIDATOR): $(SRCS_DESC_VALIDATOR) $(DESC_VALIDATOR_SRC) $(KEY_SRC) $(REGISTRY_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(SS_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -Wl,--wrap=wally_descriptor_parse -Wno-format-truncation -o $@ $(SRCS_DESC_VALIDATOR) \
		../descriptor_validator.c ../wallet.c ../descriptor_parse.c ../musig_leaves.c ../key.c ../registry.c ../descriptor_keys.c $(REGISTRY_PERSIST_STUB_SRC) \
		../descriptor_checksum.c ../descriptor_type.c ../bip32_path.c ../script_templates.c \
		../ss_whitelist.c ../miniscript_policy.c $(LIBWALLY) -lmbedcrypto

# storage.c is built unchanged with its POSIX file calls redirected (see
# stubs/storage_host_hooks.h) so /spiffs and /sdcard resolve under a temp dir.
$(STORAGE_OBJ): ../storage.c ../storage.h ../crypto_utils.h ../kef.h stubs/storage_host_hooks.h $(MBEDTLS_COMPAT_H)
	$(CC) $(CFLAGS) $(KEF_INCS) -I$(SD_CARD_INC) -include stubs/storage_host_hooks.h \
		-c -o $@ ../storage.c

$(TARGET_STORAGE): $(SRCS_STORAGE) $(STORAGE_OBJ) $(KEF_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -I$(SD_CARD_INC) -o $@ $(SRCS_STORAGE) $(STORAGE_OBJ) \
		../kef.c ../base43.c ../crypto_utils.c ../entropy_pool.c $(HOST_PBKDF2) \
		$(DEFLATE_DIR)/deflate_codec.c stubs/esp_hw_stub.c $(KEF_LIBS)

$(TARGET_KEY): $(SRCS_KEY) $(KEY_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -pthread -Wl,--wrap=kern_secret_strdup -Wl,--wrap=kern_secret_alloc -Wl,--wrap=free -o $@ $(SRCS_KEY) ../key.c ../bip32_path.c $(LIBWALLY) -lmbedcrypto

$(TARGET_CRYPTO_UTILS): $(SRCS_CRYPTO_UTILS) $(CRYPTO_UTILS_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_CRYPTO_UTILS) ../crypto_utils.c \
		../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2) -lmbedcrypto

# pbkdf2.c is built unchanged with its PSA key-derivation calls routed to the
# test (see stubs/pbkdf2_host_hooks.h): the host mbedTLS has no PSA PBKDF2.
$(PBKDF2_OBJ): ../pbkdf2.c ../pbkdf2.h ../crypto_utils.h ../../utils/secure_mem.h stubs/pbkdf2_host_hooks.h stubs/sha/sha_core.h stubs/hal/sha_types.h $(MBEDTLS_COMPAT_H)
	$(CC) $(CFLAGS) $(KEF_INCS) -include stubs/pbkdf2_host_hooks.h -c -o $@ ../pbkdf2.c

$(CRYPTO_INIT_LIB): ../crypto_init.c ../crypto_init.h ../secp_hardening.c ../secp_hardening.h $(CRYPTO_UTILS_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -c ../crypto_init.c ../secp_hardening.c ../crypto_utils.c \
		../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2)
	ar rcs $@ $(CRYPTO_INIT_OBJS)

$(TARGET_PBKDF2): $(SRCS_PBKDF2) $(PBKDF2_OBJ) $(CRYPTO_UTILS_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_PBKDF2) $(PBKDF2_OBJ) ../crypto_utils.c \
		../entropy_pool.c stubs/esp_hw_stub.c -lmbedcrypto

$(TARGET_BIP138_KEYS): $(SRCS_BIP138_KEYS) ../bip138_keys.c ../bip138_keys.h $(BIP32_PATH_SRC) ../storage.h ../wallet.h $(DESCRIPTOR_PARSE_SRC) $(REGISTRY_STUB_SRC) $(BIP138_DIR)/test/vectors.h $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) $(BIP138_INCS) -o $@ $(SRCS_BIP138_KEYS) ../bip138_keys.c ../descriptor_keys.c ../bip32_path.c ../descriptor_parse.c ../musig_leaves.c ../descriptor_checksum.c $(REGISTRY_STUB_SRC) $(LIBWALLY) -lmbedcrypto

$(TARGET_BIP138_BACKUP): $(SRCS_BIP138_BACKUP) ../bip138_backup.c ../bip138_backup.h ../bip138_keys.c ../bip138_keys.h ../bip138_crypto.c ../bip138_crypto.h $(CRYPTO_UTILS_SRC) $(KEY_SRC) $(REGISTRY_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(SS_SRC) $(DESC_VALIDATOR_SRC) $(BIP138_SRCS) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) $(BIP138_INCS) -DBIP138_BACKUP_TESTING -Wl,--wrap=wally_descriptor_parse -Wno-format-truncation -o $@ $(SRCS_BIP138_BACKUP) \
		../bip138_backup.c ../bip138_keys.c ../bip138_crypto.c \
		../crypto_utils.c ../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2) \
		../wallet.c ../descriptor_parse.c ../musig_leaves.c ../key.c ../registry.c ../descriptor_keys.c ../descriptor_validator.c ../descriptor_checksum.c ../descriptor_type.c ../bip32_path.c \
		../script_templates.c ../ss_whitelist.c ../miniscript_policy.c ../silent_payments.c \
		$(BIP138_SRCS) $(LIBWALLY) -lmbedcrypto $(KEF_LIBS)

$(TARGET_ADDRESS_MATCH): $(SRCS_ADDRESS_MATCH) $(ADDRESS_MATCH_SRC) $(SS_SRC) $(KEY_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -Wl,--wrap=wally_descriptor_to_script -o $@ $(SRCS_ADDRESS_MATCH) ../address_match.c ../descriptor_branch.c ../descriptor_parse.c ../musig_leaves.c ../descriptor_checksum.c ../ss_whitelist.c ../descriptor_type.c ../key.c ../bip32_path.c ../script_templates.c $(LIBWALLY) -lmbedcrypto

$(TARGET_DESCRIPTOR_TEXT): $(SRCS_DESCRIPTOR_TEXT) $(DESCRIPTOR_TEXT_SRC) $(DESCRIPTOR_CHECKSUM_SRC) ../../utils/text_file.c ../../utils/text_file.h $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_DESCRIPTOR_TEXT) ../descriptor_text.c ../descriptor_checksum.c ../musig_leaves.c ../../utils/text_file.c $(LIBWALLY) -lmbedcrypto

$(TARGET_MESSAGE_SIGN): $(SRCS_MESSAGE_SIGN) ../message_sign.c ../message_sign.h ../message_validation.h ../crypto_init.c ../crypto_init.h ../secp_hardening.c ../secp_hardening.h $(KEY_SRC) $(SCRIPT_TEMPLATE_SRC) $(CRYPTO_UTILS_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_MESSAGE_SIGN) ../message_sign.c ../crypto_init.c ../secp_hardening.c ../key.c ../bip32_path.c ../script_templates.c \
		../crypto_utils.c ../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2) $(LIBWALLY) -lmbedcrypto

$(TARGET_SBV2): $(SRCS_SBV2) $(SBV2_SRC) fixtures/sbv2_signed.bin fixtures/sbv2_key_digests.bin
	$(CC) $(CFLAGS) -I$(ROOT)/main -o $@ $(SRCS_SBV2) ../sbv2.c -lmbedcrypto -lz

$(TARGET_SELF_TEST): $(SRCS_SELF_TEST) $(SELF_TEST_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_SELF_TEST) ../self_test.c ../crypto_init.c \
		../secp_hardening.c ../message_sign.c ../dice_mnemonic.c ../descriptor_parse.c ../musig_leaves.c ../descriptor_checksum.c \
		../key.c ../bip32_path.c ../script_templates.c ../crypto_utils.c ../entropy_pool.c \
		stubs/esp_hw_stub.c $(HOST_PBKDF2) $(LIBWALLY) -lmbedcrypto

$(TARGET_WALLY_DESCRIPTOR): $(SRCS_WALLY_DESCRIPTOR) $(LIBWALLY)
	$(CC) $(CFLAGS) -I$(WALLY_DIR) -I$(WALLY_INC) -I$(WALLY_DIR)/upstream/src $(WALLY_DEFS) -o $@ $(SRCS_WALLY_DESCRIPTOR) $(LIBWALLY) -lmbedcrypto

$(TARGET_SEEDQR): $(SRCS_SEEDQR) ../../qr/seedqr.c ../../qr/seedqr.h $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_SEEDQR) ../../qr/seedqr.c $(LIBWALLY) -lmbedcrypto

$(TARGET_MNEMONIC_WORDS): $(SRCS_MNEMONIC_WORDS) ../../utils/bip39_filter.c ../../utils/bip39_filter.h ../dice_mnemonic.c ../dice_mnemonic.h $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_MNEMONIC_WORDS) ../../utils/bip39_filter.c ../dice_mnemonic.c $(LIBWALLY) -lmbedcrypto

$(TARGET_DESCRIPTOR_BRANCH): $(SRCS_DESCRIPTOR_BRANCH) ../descriptor_branch.c ../descriptor_branch.h ../psbt_internal.h $(PSBT_H) $(DESCRIPTOR_PARSE_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_DESCRIPTOR_BRANCH) ../descriptor_branch.c ../descriptor_parse.c ../musig_leaves.c ../descriptor_checksum.c $(LIBWALLY) -lmbedcrypto

$(TARGET_MULTISIG_SETUP): $(SRCS_MULTISIG_SETUP) $(MULTISIG_SETUP_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_MULTISIG_SETUP) ../multisig_setup.c $(LIBWALLY) -lmbedcrypto

$(TARGET_PSBT_REVIEW): $(SRCS_PSBT_REVIEW) $(PSBT_REVIEW_SRC) ../psbt_gate.c ../psbt_gate.h $(PSBT_SRC) $(SS_SRC) $(KEY_SRC) $(REGISTRY_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(SP_PSBT_SRC) $(NONCE_CACHE_SRC) $(CRYPTO_INIT_LIB) $(LIBWALLY) $(NONCES_CACHE_LIB)
	$(CC) $(CFLAGS) $(KEF_INCS) $(NONCES_CACHE_INCS) -Wl,--wrap=wally_tx_get_txid -o $@ $(SRCS_PSBT_REVIEW) ../psbt_review.c ../psbt_gate.c ../psbt_parse.c $(PSBT_C_SRCS) ../key.c ../ss_whitelist.c ../registry.c ../descriptor_keys.c ../musig_psbt.c ../nonce_cache.c $(NVS_SIM_SRC) $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) ../bip32_path.c ../script_templates.c ../descriptor_checksum.c ../descriptor_type.c ../descriptor_parse.c ../musig_leaves.c $(SP_PSBT_LINK) $(CRYPTO_INIT_LIB) $(LIBWALLY) $(NONCES_CACHE_LIBS) -lmbedcrypto

$(TARGET_PAYLOAD_CLASSIFY): $(SRCS_PAYLOAD_CLASSIFY) $(PAYLOAD_CLASSIFY_SRC) $(KEY_SRC) $(SCRIPT_TEMPLATE_SRC) ../psbt_parse.c $(SP_PSBT_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_PAYLOAD_CLASSIFY) ../payload_classify.c ../psbt_parse.c ../sp_psbt.c ../silent_payments.c ../dleq.c ../message_sign.c ../key.c ../bip32_path.c ../script_templates.c ../../qr/seedqr.c ../../utils/text_file.c ../descriptor_checksum.c ../musig_leaves.c ../kef.c ../base43.c ../crypto_utils.c ../entropy_pool.c $(HOST_PBKDF2) $(DEFLATE_DIR)/deflate_codec.c stubs/esp_hw_stub.c $(LIBWALLY) $(KEF_LIBS)

$(TARGET_SILENTPAYMENTS): $(SRCS_SILENTPAYMENTS) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_SILENTPAYMENTS) $(LIBWALLY) -lmbedcrypto

$(TARGET_DLEQ): $(SRCS_DLEQ) $(DLEQ_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) -o $@ $(SRCS_DLEQ) ../dleq.c $(LIBWALLY) -lmbedcrypto

$(TARGET_SP_KEYS): $(SRCS_SP_KEYS) $(SP_SRC) $(KEY_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(BIP377_SRCS) $(LIBWALLY)
	$(CC) $(CFLAGS) $(TEST_INCS) $(BIP377_INCS) -o $@ $(SRCS_SP_KEYS) ../silent_payments.c ../key.c ../bip32_path.c ../descriptor_checksum.c ../musig_leaves.c $(BIP377_SRCS) $(LIBWALLY) -lmbedcrypto

$(TARGET_SP_PSBT): $(SRCS_SP_PSBT) sp_fixture.h bip375_fixture.h $(SP_PSBT_SRC) ../psbt_parse.c $(KEY_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(LIBWALLY)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(SRCS_SP_PSBT) ../psbt_parse.c ../key.c ../bip32_path.c ../descriptor_checksum.c ../musig_leaves.c $(SP_PSBT_LINK) $(LIBWALLY) -lmbedcrypto

$(TARGET_MUSIG_PSBT): $(SRCS_MUSIG_PSBT) $(PSBT_SRC) ../psbt_gate.c ../psbt_gate.h ../psbt_parse.c $(KEY_SRC) $(REGISTRY_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(DESCRIPTOR_PARSE_SRC) $(SS_SRC) $(SP_PSBT_SRC) $(NONCE_CACHE_SRC) $(LIBWALLY) $(NONCES_CACHE_LIB)
	$(CC) $(CFLAGS) $(KEF_INCS) $(NONCES_CACHE_INCS) -o $@ $(SRCS_MUSIG_PSBT) ../musig_psbt.c $(PSBT_C_SRCS) ../psbt_gate.c ../psbt_parse.c ../registry.c ../descriptor_keys.c ../key.c ../wallet.c ../descriptor_parse.c ../musig_leaves.c $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) ../bip32_path.c ../descriptor_checksum.c ../descriptor_type.c ../ss_whitelist.c ../script_templates.c $(SP_PSBT_LINK) ../nonce_cache.c $(NVS_SIM_SRC) $(LIBWALLY) $(NONCES_CACHE_LIBS) -lmbedcrypto

$(TARGET_NONCE_CACHE): $(SRCS_NONCE_CACHE) $(NONCE_CACHE_SRC) $(KEY_SRC) $(CRYPTO_UTILS_SRC) $(LIBWALLY) $(NONCES_CACHE_LIB)
	$(CC) $(CFLAGS) $(KEF_INCS) $(NONCES_CACHE_INCS) -o $@ $(SRCS_NONCE_CACHE) ../nonce_cache.c ../key.c ../bip32_path.c ../crypto_utils.c ../entropy_pool.c stubs/esp_hw_stub.c $(HOST_PBKDF2) $(NVS_SIM_SRC) $(LIBWALLY) $(NONCES_CACHE_LIBS) -lmbedcrypto

# Always runs: cargo tracks the crate sources and only relinks on a change
$(NONCES_CACHE_LIB):
	CARGO_TARGET_DIR=$(NONCES_CACHE_DIR) cargo build --release --manifest-path $(ROOT)/components/bip_nonces_cache/Cargo.toml

# Fuzz targets for the glue around libwally that handles untrusted QR and SD
# payloads (`just fuzz`). gcc builds link fuzz/fuzz_driver.c, a coverage-blind
# mutation driver; with clang, LIBFUZZER=1 links libFuzzer instead.
FUZZ_DIR = fuzz
ifeq ($(LIBFUZZER),1)
  FUZZ_MAIN = -fsanitize=fuzzer
else
  FUZZ_MAIN = $(FUZZ_DIR)/fuzz_driver.c
endif
FUZZ_DEPS = $(FUZZ_DIR)/fuzz.h $(FUZZ_DIR)/fuzz_driver.c $(LIBWALLY)
FUZZ_TARGETS = fuzz_psbt fuzz_descriptor fuzz_text
FUZZ_ITERATIONS ?= 20000

fuzz_psbt: $(FUZZ_DIR)/fuzz_psbt.c $(FUZZ_DIR)/fuzz_stubs.c $(FUZZ_DEPS) $(PSBT_SRC) $(REGISTRY_SRC) $(SS_SRC) $(KEY_SRC) $(BIP322_SRC) ../psbt_parse.c $(SP_PSBT_SRC) $(NONCE_CACHE_SRC) $(NONCES_CACHE_LIB)
	$(CC) $(CFLAGS) $(KEF_INCS) $(NONCES_CACHE_INCS) -o $@ $(FUZZ_DIR)/fuzz_psbt.c $(FUZZ_DIR)/fuzz_stubs.c $(FUZZ_MAIN) \
		$(PSBT_C_SRCS) ../psbt_parse.c ../bip322.c ../message_sign.c ../key.c ../registry.c ../descriptor_keys.c \
		../ss_whitelist.c ../bip32_path.c ../script_templates.c ../descriptor_checksum.c \
		../descriptor_type.c ../descriptor_parse.c ../musig_leaves.c $(REGISTRY_PERSIST_STUB_SRC) $(VALIDATOR_KEYED_STUB_SRC) \
		../musig_psbt.c ../nonce_cache.c $(NVS_SIM_SRC) $(SP_PSBT_LINK) $(LIBWALLY) $(NONCES_CACHE_LIBS) -lmbedcrypto

fuzz_descriptor: $(FUZZ_DIR)/fuzz_descriptor.c $(FUZZ_DIR)/fuzz_stubs.c $(FUZZ_DEPS) $(DESC_VALIDATOR_SRC) $(REGISTRY_SRC) $(SS_SRC) $(KEY_SRC)
	$(CC) $(CFLAGS) $(TEST_INCS) -Wno-format-truncation -o $@ $(FUZZ_DIR)/fuzz_descriptor.c $(FUZZ_DIR)/fuzz_stubs.c $(FUZZ_MAIN) \
		../descriptor_validator.c ../wallet.c ../descriptor_parse.c ../musig_leaves.c ../key.c ../registry.c ../descriptor_keys.c \
		$(REGISTRY_PERSIST_STUB_SRC) ../descriptor_checksum.c ../descriptor_type.c ../bip32_path.c \
		../script_templates.c ../ss_whitelist.c ../miniscript_policy.c $(LIBWALLY) -lmbedcrypto

fuzz_text: $(FUZZ_DIR)/fuzz_text.c $(FUZZ_DEPS) $(PAYLOAD_CLASSIFY_SRC) $(KEY_SRC) $(MULTISIG_SETUP_SRC) $(DESCRIPTOR_TEXT_SRC) $(DESCRIPTOR_CHECKSUM_SRC) $(SCRIPT_TEMPLATE_SRC)
	$(CC) $(CFLAGS) $(KEF_INCS) -o $@ $(FUZZ_DIR)/fuzz_text.c $(FUZZ_MAIN) \
		../payload_classify.c ../message_sign.c ../key.c \
		../bip32_path.c ../script_templates.c ../multisig_setup.c ../descriptor_text.c \
		../descriptor_checksum.c ../musig_leaves.c ../../qr/seedqr.c ../../utils/text_file.c \
		../kef.c ../base43.c ../crypto_utils.c ../entropy_pool.c $(HOST_PBKDF2) \
		$(DEFLATE_DIR)/deflate_codec.c stubs/esp_hw_stub.c $(LIBWALLY) $(KEF_LIBS)

fuzz: $(FUZZ_TARGETS)
	./fuzz_psbt -n $(FUZZ_ITERATIONS) @json:$(WALLY_DIR)/upstream/src/data/psbt.json
	./fuzz_descriptor -n $(FUZZ_ITERATIONS) $(FUZZ_DIR)/corpus/text
	./fuzz_text -n $(FUZZ_ITERATIONS) $(FUZZ_DIR)/corpus/text

run: $(TARGET_DERIV) $(TARGET_SS_PARSE) $(TARGET_SS_WHITELISTED) $(TARGET_SS_REGEN) $(TARGET_PSB) $(TARGET_REG_MATCH) $(TARGET_REG_PARSE) $(TARGET_PSBT_CLASSIFY) $(TARGET_MS_POLICY) $(TARGET_BIP322) $(TARGET_ESTIMATED_ENTROPY) $(TARGET_UTF8) $(TARGET_PIN_ATTEMPT) $(TARGET_KEF) $(TARGET_PSBT_PARSE) $(TARGET_FW_UPDATE) $(TARGET_DESC_VALIDATOR) $(TARGET_STORAGE) $(TARGET_KEY) $(TARGET_CRYPTO_UTILS) $(TARGET_PBKDF2) $(TARGET_BIP138_KEYS) $(TARGET_BIP138_BACKUP) $(TARGET_MULTISIG_SETUP) $(TARGET_ADDRESS_MATCH) $(TARGET_DESCRIPTOR_TEXT) $(TARGET_MESSAGE_SIGN) $(TARGET_WALLY_DESCRIPTOR) $(TARGET_SEEDQR) $(TARGET_MNEMONIC_WORDS) $(TARGET_DESCRIPTOR_BRANCH) $(TARGET_SELF_TEST) $(TARGET_SBV2) $(TARGET_PSBT_REVIEW) $(TARGET_PAYLOAD_CLASSIFY) $(TARGET_SILENTPAYMENTS) $(TARGET_DLEQ) $(TARGET_SP_KEYS) $(TARGET_SP_PSBT) $(TARGET_MUSIG_PSBT) $(TARGET_NONCE_CACHE)
	./$(TARGET_DERIV)
	./$(TARGET_SS_PARSE)
	./$(TARGET_SS_WHITELISTED)
	./$(TARGET_SS_REGEN)
	./$(TARGET_PSB)
	./$(TARGET_REG_MATCH)
	./$(TARGET_REG_PARSE)
	./$(TARGET_PSBT_CLASSIFY)
	./$(TARGET_MS_POLICY)
	./$(TARGET_BIP322)
	./$(TARGET_ESTIMATED_ENTROPY)
	./$(TARGET_UTF8)
	./$(TARGET_PIN_ATTEMPT)
	./$(TARGET_KEF)
	./$(TARGET_PSBT_PARSE)
	./$(TARGET_FW_UPDATE)
	./$(TARGET_DESC_VALIDATOR)
	./$(TARGET_STORAGE)
	./$(TARGET_KEY)
	./$(TARGET_CRYPTO_UTILS)
	./$(TARGET_PBKDF2)
	./$(TARGET_BIP138_KEYS)
	./$(TARGET_BIP138_BACKUP)
	./$(TARGET_MULTISIG_SETUP)
	./$(TARGET_ADDRESS_MATCH)
	./$(TARGET_DESCRIPTOR_TEXT)
	./$(TARGET_MESSAGE_SIGN)
	./$(TARGET_WALLY_DESCRIPTOR)
	./$(TARGET_SEEDQR)
	./$(TARGET_MNEMONIC_WORDS)
	./$(TARGET_DESCRIPTOR_BRANCH)
	./$(TARGET_SELF_TEST)
	./$(TARGET_SBV2)
	./$(TARGET_PSBT_REVIEW)
	./$(TARGET_PAYLOAD_CLASSIFY)
	./$(TARGET_SILENTPAYMENTS)
	./$(TARGET_DLEQ)
	./$(TARGET_SP_KEYS)
	./$(TARGET_SP_PSBT)
	./$(TARGET_MUSIG_PSBT)
	./$(TARGET_NONCE_CACHE)

clean:
	rm -f $(TARGET_DERIV) $(TARGET_SS_PARSE) $(TARGET_SS_WHITELISTED) $(TARGET_SS_REGEN) $(TARGET_PSB) $(TARGET_REG_MATCH) $(TARGET_REG_PARSE) $(TARGET_PSBT_CLASSIFY) $(TARGET_MS_POLICY) $(TARGET_BIP322) $(TARGET_ESTIMATED_ENTROPY) $(TARGET_UTF8) $(TARGET_PIN_ATTEMPT) $(TARGET_KEF) $(TARGET_PSBT_PARSE) $(TARGET_FW_UPDATE) $(TARGET_DESC_VALIDATOR) $(TARGET_STORAGE) $(TARGET_KEY) $(TARGET_CRYPTO_UTILS) $(TARGET_PBKDF2) $(TARGET_BIP138_KEYS) $(TARGET_BIP138_BACKUP) $(TARGET_MULTISIG_SETUP) $(TARGET_ADDRESS_MATCH) $(TARGET_DESCRIPTOR_TEXT) $(TARGET_MESSAGE_SIGN) $(TARGET_WALLY_DESCRIPTOR) $(TARGET_SEEDQR) $(TARGET_MNEMONIC_WORDS) $(TARGET_DESCRIPTOR_BRANCH) $(TARGET_SELF_TEST) $(TARGET_SBV2) $(TARGET_PSBT_REVIEW) $(TARGET_PAYLOAD_CLASSIFY) $(TARGET_SILENTPAYMENTS) $(TARGET_DLEQ) $(TARGET_SP_KEYS) $(TARGET_SP_PSBT) $(TARGET_MUSIG_PSBT) $(TARGET_NONCE_CACHE) $(FUZZ_TARGETS) $(LIBWALLY) combined.o kern_wally.o secret_alloc.o $(PSBT_KEY_OBJ) $(STORAGE_OBJ) $(PBKDF2_OBJ) $(CRYPTO_INIT_LIB) $(CRYPTO_INIT_OBJS)
	rm -rf $(NONCES_CACHE_DIR)

.PHONY: all run clean fuzz $(NONCES_CACHE_LIB)
