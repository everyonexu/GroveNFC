#ifndef MF1_NESTED
#define MF1_NESTED

#define Attack_Nested_EN

typedef struct {            //Answer the random number parameters required for Nested attack
    uint8_t nt1[4];         //Unblocked explicitly random number
    uint8_t nt2[4];         //Random number of nested verification encryption
    uint8_t par;            //The puppet test of the communication process of nested verification encryption, only the "low 3 digits', that is, the right 3
} mf1_nested_core_t;

extern mf1_nested_core_t test_ncs[SETS_NR];

//暂时未实现的函数
uint8_t nested_distance_detect(
    uint8_t block,
    uint8_t type,
    uint8_t *key,
    uint8_t *uid,
    uint32_t *distance
);

#endif