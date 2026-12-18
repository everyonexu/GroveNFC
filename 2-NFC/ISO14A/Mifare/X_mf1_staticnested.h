#ifndef MF1_STATICNESTED
#define MF1_STATICNESTED

#define Attack_StaticNested_EN

typedef struct {
    uint32_t uid;
    uint32_t nt0;
    uint32_t nr0;
    uint32_t nt1;
    uint32_t nr1;
    //uint8_t uid[4];
    //struct {
    //    uint8_t nt1[4];
    //    uint8_t nt2[4];
    //} core[2];
} mf1_staticnested_core_t;

extern mf1_staticnested_core_t staticnested_core;

#endif