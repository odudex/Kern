#ifndef WALLET_H
#define WALLET_H

#include "../utils/attributes.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  WALLET_NETWORK_MAINNET = 0,
  WALLET_NETWORK_TESTNET = 1,
  // Testnet in all but the segwit address prefix
  WALLET_NETWORK_REGTEST = 2,
} wallet_network_t;

/* Network a device starts on when nothing has been stored yet. Kern is a
 * research platform, so experimentation is the out-of-box state. */
#define WALLET_NETWORK_DEFAULT WALLET_NETWORK_TESTNET

/* Maximum descriptor/miniscript nesting depth accepted when parsing. The
 * descriptor-string parser is the one unbounded-recursion path, so every parse
 * bounds it (BIP-341 allows up to 128 taptree levels; real policies nest far
 * less). Tunable: raise if a legitimate descriptor ever fails to parse. */
#define KERN_DESCRIPTOR_MAX_DEPTH 32

struct wally_descriptor;
struct wally_map;

/* Parse an output descriptor with Kern's standard flags. Identical to
 * wally_descriptor_parse() except the recursion depth is capped at
 * KERN_DESCRIPTOR_MAX_DEPTH and a musig() in a tapscript leaf is first
 * rewritten into the key it stands for (musig_leaves.h). Returns the libwally
 * result code (WALLY_OK on success); on success *output owns the descriptor
 * (free with wally_descriptor_free). */
KERN_WARN_UNUSED_RESULT int
wallet_descriptor_parse(const char *descriptor, const struct wally_map *vars_in,
                        uint32_t network, struct wally_descriptor **output);

/* libwally's WALLY_NETWORK_BITCOIN_* constant for a wallet network, for the
 * loaded wallet's network, and for one whose keys have the other version:
 * mainnet for a test network, testnet for mainnet. */
KERN_WARN_UNUSED_RESULT uint32_t
wallet_wally_network_of(wallet_network_t network);
KERN_WARN_UNUSED_RESULT uint32_t wallet_wally_network(void);
KERN_WARN_UNUSED_RESULT uint32_t wallet_wally_other_network(uint32_t network);

KERN_WARN_UNUSED_RESULT bool wallet_init(wallet_network_t network);
KERN_WARN_UNUSED_RESULT bool wallet_is_initialized(void);
wallet_network_t wallet_get_network(void);
// "Mainnet", "Testnet" or "Regtest"
const char *wallet_network_name(wallet_network_t network);
// Segwit address prefix on mainnet or, for is_testnet, on the wallet's chain
static inline const char *wallet_segwit_hrp(bool is_testnet) {
  if (!is_testnet)
    return "bc";
  return wallet_get_network() == WALLET_NETWORK_REGTEST ? "bcrt" : "tb";
}
// False for a path of the other network: one with its hardened coin type
KERN_WARN_UNUSED_RESULT bool wallet_path_on_network(const uint32_t *path,
                                                    size_t depth);
void wallet_cleanup(void);
void wallet_unload(void);

/* Watch-only session: a keyless mode for viewing a descriptor's addresses
 * without a loaded master key. Independent of wallet_is_initialized() (which
 * still implies a loaded key); only the addresses page honors it. */
void wallet_set_watch_only(wallet_network_t network);
KERN_WARN_UNUSED_RESULT bool wallet_is_watch_only(void);
void wallet_clear_watch_only(void);

#endif // WALLET_H
