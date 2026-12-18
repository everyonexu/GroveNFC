#ifndef __X_MIFARESIM_H__
#define __X_MIFARESIM_H__

//#define M1_DATA_FROM_CONST  //const uint8_t Mifare1_Sim_Data[], else from flash

//./mfkey32v2 <uid> <nt> <nr_0> <ar_0> <nt1> <nr_1> <ar_1>
typedef struct {
    uint32_t cuid;
    uint32_t nonce;
    uint32_t nr;
    uint32_t ar;
    uint8_t  sector;
    uint8_t  keytype;
} nonces_mfkey32v2;

//./mfkey64 <uid> <nt> <{nr}> <{ar}> <{at}> [enc...]
typedef struct {
    uint32_t cuid;
    uint32_t nonce;
    uint32_t nr;
    uint32_t ar;
    uint32_t at;
    uint8_t  sector;
    uint8_t  keytype;
} nonces_mfkey64;

//int __not_in_flash_func(Mifare1_Emul)(uint16_t len, uint8_t tagtype, uint8_t sniffmode);

#define TAG_MIFARE1_4B1K            0x0004
#define TAG_MIFARE1_7B1K            0x0005
#define TAG_MIFARE1_4B4K            0x0006
#define TAG_MIFARE1_7B4K            0x0007


#define TAG_MIFARE1_SNIFF_NONE      0x00
#define TAG_MIFARE1_SNIFF_TAGOFF    0x01
#define TAG_MIFARE1_SNIFF_TAGON     0x02

extern uint8_t u8TagMf1Mode;
extern uint8_t u8SniffNonceCounter;
// Here, we collect UID,sector,keytype,NT,AR,NR,NT2,AR2,NR2
// This will be used in the reader-only attack.
// allow collecting up to 7 sets of nonces to allow recovery of up to 7 keys
#define ATTACK_KEY_COUNT 4// PS-20240302         7 // keep same as define in cmdhfmf.c -> readerAttack() (Cannot be more than 7)
extern nonces_mfkey32v2 ar_nr_resp[ATTACK_KEY_COUNT * 2]; // *2 for 2 separate attack types (nml, moebius) 36 * 7 * 2 bytes = 504 bytes
extern nonces_mfkey64 ar_nr_all[ATTACK_KEY_COUNT];

#endif
