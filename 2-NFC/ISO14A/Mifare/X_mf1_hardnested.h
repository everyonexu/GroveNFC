#ifndef MF1_HARDNESTED
#define MF1_HARDNESTED

#define Attack_HardNested_EN

typedef struct {            //Answer the random number parameters required for Nested attack
    uint8_t nt1[4];         //Unblocked explicitly random number
    uint8_t nt2[4];         //Random number of nested verification encryption
    uint8_t par;            //
} mf1_hardnested_core_t;

extern mf1_hardnested_core_t hardnested_core;

#endif