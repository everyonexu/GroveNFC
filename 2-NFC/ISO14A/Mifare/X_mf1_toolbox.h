#ifndef MF1_TOOLBOX
#define MF1_TOOLBOX

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "X_Mifare.h"
#include "X_Crapto1.h"
#include "X_Crypto1.h"

#define U8ARR_BIT_LEN(src) ((sizeof(src)) * (8))

#define SETS_NR         2       // Using several sets of random number probes, at least two can ensure that there are two sets of random number combinations for intersection inquiries. The larger the value, the easier it is to succeed.
#define DIST_NR         3       // The more distance the distance can accurately judge the communication stability of the current card

// mifare authentication
#define CRYPT_NONE      0
#define CRYPT_ALL       1
#define CRYPT_REQUEST   2
#define AUTH_FIRST      0
#define AUTH_NESTED     2

typedef enum {
    PRNG_STATIC        = 0u, // the random number of the card response is fixed
    PRNG_WEAK          = 1u, // the random number of the card response is weak
    PRNG_HARD          = 2u, // the random number of the card response is unpredictable
} mf1_prng_type_t;

typedef struct {  //input para: keyKnown, blkKnown, typKnown, targetBlock, targetType; output para: keyUnknown
    uint8_t  u8Mf1ToolBoxUidArray[10];//UID+BCC, so 4B will to 5B and 7B will to 10B
    uint64_t keyKnown;
    uint8_t  blkKnown; 
    uint8_t  typKnown;
    uint64_t keyUnknown; 
    uint8_t  targetBlock;
    uint8_t  targetType;
    mf1_prng_type_t prng_type;
    uint32_t distance;
} mf1_attack_core_t;
extern mf1_attack_core_t mf1_attack_core;

#ifdef __cplusplus
extern "C" {
#endif

int authex(struct Crypto1State *pcs, uint32_t uid, uint8_t blockNo, uint8_t keyType, uint64_t ui64Key, uint8_t isNested, uint32_t *ntptr);
uint8_t send_cmd(struct Crypto1State *pcs, uint8_t encrypted, uint8_t cmd, uint8_t data, uint8_t *status, uint8_t *answer, uint8_t *answer_parity, uint16_t answer_max_bit);

void nonce_distance(uint32_t *msb, uint32_t *lsb);
uint32_t measure_nonces(uint32_t from, uint32_t to);
uint32_t measure_median(uint32_t *src, uint32_t length);
uint8_t measure_distance(uint64_t u64Key, uint8_t block, uint8_t type, uint32_t *distance);

uint8_t check_prng_type(mf1_prng_type_t *prng_type);

#ifdef __cplusplus
}
#endif

#endif
