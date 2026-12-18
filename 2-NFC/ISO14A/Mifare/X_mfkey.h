#ifndef MFKEY32_H
#define MFKEY32_H

/*
 * mfkey32.h - Mifare Classic key recovery (mfkey32 + mfkey64 + static nested).
 *
 * Ported from FlipperMfkey-noproto (fap_plugin/mfkey.c + init_plugin.c)
 * to RP2040/RP2350. All Flipper OS dependencies (furi, storage, gui,
 * keys_dict) have been removed. Nonces are supplied by the caller and
 * recovered keys are returned as uint64_t values.
 */

#include <stdint.h>
#include <stdbool.h>
#include "X_Crapto1.h"
#include "X_Crypto1.h"


typedef enum {
    ATTACK_MFKEY32 = 0,
    ATTACK_MFKEY64 = 1,
    ATTACK_STATIC_NESTED = 2,  /* static nonce card: two (nt, ks1) pairs */
} AttackType;

/* A single nonce captured from a reader. Fields match the Flipper log format. */
typedef struct {
    AttackType attack;
    uint64_t key;          /* recovered key (filled by recover()) */
    uint32_t uid;          /* serial number */
    uint32_t nt0;          /* tag challenge (mfkey32: first; mfkey64: single) */
    uint32_t nt1;          /* tag challenge second (mfkey32 / static nested) */
    uint32_t uid_xor_nt0;  /* uid ^ nt0 */
    uint32_t uid_xor_nt1;  /* uid ^ nt1 */
    /* Mfkey32 fields */
    uint32_t p64;          /* 64th successor of nt0 */
    uint32_t p64b;         /* 64th successor of nt1 */
    uint32_t nr0_enc;      /* first encrypted reader challenge */
    uint32_t ar0_enc;      /* first encrypted reader response */
    uint32_t nr1_enc;      /* second encrypted reader challenge */
    uint32_t ar1_enc;      /* second encrypted reader response */
    /* Mfkey64 fields (single auth session) */
    uint32_t p96;          /* 96th successor of nt0; tag response plaintext (at = ks3 ^ p96) */
    uint32_t at_enc;       /* encrypted tag response */
    /* Static nested fields (two sessions with known/predictable plaintext nt) */
    uint32_t ks1_1_enc;    /* session 0 keystream: nt0_enc ^ nt0_plain */
    uint32_t ks1_2_enc;    /* session 1 keystream: nt1_enc ^ nt1_plain */
    /* Collected candidate keys (for static nested: two-session intersection) */
    uint64_t found_keys[32];
    int found_count;
} MfClassicNonce;

/* Recover the key for the given nonce. Returns true on success; the
 * recovered key is written to nonce->key. */
bool mfkey32_recover(MfClassicNonce* nonce);


#endif /* MFKEY32_H */
