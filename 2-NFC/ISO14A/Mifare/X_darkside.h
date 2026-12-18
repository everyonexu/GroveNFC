#ifndef DARKSIDE_H
#define DARKSIDE_H

/*
 * darkside.h - Mifare Classic darkside attack (key recovery from a single
 *              authentication attempt with known/guessed parity).
 *
 * Ported from the ChameleonUltra "darkside" tool to RP2040/RP2350.
 *
 * The original crapto1.c lfsr_common_prefix() allocates ~128 MB of RAM
 * for the candidate state list, which is unavailable on a microcontroller.
 * This port streams candidate states through a small fixed-size buffer
 * instead, keeping peak memory to a few KB.
 *
 * Memory budget:
 *   odd / even prefix candidate lists : ~4 KB each (lfsr_prefix_ks)
 *   candidate state output buffer      : up to 32 KB (DARKSIDE_MAX_STATES)
 *   key output buffer                  : DARKSIDE_MAX_KEYS * 8 bytes
 *   --------------------------------- : ~40 KB - fits in RP2040's 264 KB SRAM.
 */

#include <stdint.h>
#include <stdbool.h>
#include "X_Crypto1.h"

/* Maximum number of (nt, nr, ar, par, ks) parameter sets the attack can
 * handle. Multiple sets are used for the parity-zero intersection attack. */
#define DARKSIDE_MAX_PARAMS 16

/* Maximum number of candidate states that lfsr_common_prefix can return.
 * 4096 states * 8 bytes = 32 KB. In practice far fewer are produced. */
#define DARKSIDE_MAX_STATES 4096

/* Maximum number of candidate keys returned. */
#define DARKSIDE_MAX_KEYS 128

/* A single darkside attack parameter set, corresponding to one reader
 * nonce variation observed during the "hf mf mifare" darkside probe. */
typedef struct {
    uint32_t nt;        /* encrypted tag nonce (nt_enc)            */
    uint32_t nr;        /* reader challenge (nr_enc)               */
    uint32_t ar;        /* reader response (ar_enc)                */
    uint64_t par_list;  /* packed parity bytes (8 bytes, 1 each)   */
    uint64_t ks_list;   /* packed keystream nibbles (8 nibbles)    */
} DarksideParam;

/* Input parameters and output buffers for the darkside attack. */
typedef struct {
    uint32_t uid;                   /* card UID                          */
    uint32_t num_params;            /* number of valid DarksideParam sets */
    DarksideParam params[DARKSIDE_MAX_PARAMS];

    /* Output */
    uint64_t keys[DARKSIDE_MAX_KEYS];
    uint32_t key_count;
} DarksideCtx;

/* Run the darkside attack. Returns true if at least one key was found.
 * Recovered keys are written to ctx->keys[0..ctx->key_count-1].
 *
 * For parity-zero attacks (par_list == 0), the key lists from all
 * parameter sets are intersected; the final intersection is returned. */
bool darkside_recover(DarksideCtx* ctx);

#endif /* DARKSIDE_H */
