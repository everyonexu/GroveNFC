#ifndef NESTED_H
#define NESTED_H

/*
 * nested.h - Mifare Classic nested attack (key recovery from multiple
 *            (nt_enc, nr_enc, parity) triples).
 *
 * Ported from the ChameleonUltra "nested" tool to RP2040/RP2350.
 *
 * The original crapto1.c lfsr_recovery32() allocates ~50 MB of RAM which
 * is unavailable on a microcontroller. This port replaces it with the
 * memory-optimized meet-in-the-middle search used by FlipperZero's
 * mfkey32, which fits in ~112 KB. Multi-threading (pthread) is replaced
 * by single-threaded execution with cross-nonce verification.
 *
 * Memory budget (MSB_LIMIT = 16):
 *   odd_msbs / even_msbs : ~49 KB each  (struct Msb[16])
 *   temp_states_odd/even  : 5 KB each
 *   states_buffer         : 4 KB
 *   --------------------- : ~112 KB - fits in RP2040's 264 KB SRAM.
 */

#include <stdint.h>
#include <stdbool.h>
//#include "crypto1.h"


/* Maximum number of (ntp, ks1) pairs the attack can handle. */
#define NESTED_MAX_PAIRS 16

/* Maximum number of candidate keys returned. */
#define NESTED_MAX_KEYS 64

/** */
#define NESTED_DISTANCE_MARGIN 14

/* A single recovered (plaintext nonce xor uid, keystream) pair. */
typedef struct {
    uint32_t ntp;   /* plaintext tag nonce XOR uid  */
    uint32_t ks1;   /* keystream word (nr_enc ^ nt) */
    uint8_t  group; /* which nonce triple (0, 1, 2...) this pair came from */
} NtpKs1;

/* Input parameters for the nested attack. */
typedef struct {
    uint32_t authuid;            /* card UID */
    uint32_t dist;               /* PRNG distance between auth and nested */
    uint32_t num_pairs;          /* number of valid (ntp, ks1) pairs */
    uint32_t num_groups;         /* number of nonce triples provided */
    NtpKs1   pairs[NESTED_MAX_PAIRS];
    /* Internal: index of the pair currently used as the LFSR search target */
    uint32_t search_idx;
    /* Per-key match count (parallel to keys[]). Set by check_state(). */
    uint8_t  key_matches[NESTED_MAX_KEYS];
    uint8_t  key_groups[NESTED_MAX_KEYS];  /* bitmask of groups matched */
    /* Output */
    uint64_t keys[NESTED_MAX_KEYS];
    uint32_t key_count;
} NestedCtx;

/* Run the nested attack. Returns true if at least one key was found.
 * Recovered keys are written to ctx->keys[0..ctx->key_count-1]. */
bool nested_recover(NestedCtx* ctx);

/* Validate a candidate plaintext nonce against the encrypted nonce and
 * parity bits. Returns 1 if valid, 0 otherwise.
 *   Nt    - candidate plaintext nonce
 *   NtEnc - encrypted nonce (nr from the reader)
 *   Ks1   - keystream = NtEnc ^ Nt
 *   parity - 3 parity bits (parity[0..2]) */
uint8_t valid_nonce(uint32_t Nt, uint32_t NtEnc, uint32_t Ks1, uint8_t* parity);

#endif /* NESTED_H */
