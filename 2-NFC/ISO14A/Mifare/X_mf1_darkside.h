#ifndef MF1_DARKSIDE
#define MF1_DARKSIDE

#define Attack_Darkside_EN

#define PACKED __attribute__((packed))

typedef enum {
    DARKSIDE_OK               = 0u, // normal process
    DARKSIDE_CANT_FIX_NT      = 1u, // the random number cannot be fixed, this situation may appear on some UID card
    DARKSIDE_LUCKY_AUTH_OK    = 2u, // the direct authentification is successful, maybe the key is just the default one
    DARKSIDE_NO_NAK_SENT      = 3u, // the card does not respond to NACK, it may be a card that fixes Nack logic vulnerabilities
    DARKSIDE_TAG_CHANGED      = 4u, // card change while running DARKSIDE
} mf1_darkside_status_t;


// this struct is also used in the fw/cli protocol, therefore PACKED
typedef struct {
    uint8_t uid[4];
    uint8_t nt[4];
    uint8_t par_list[8];
    uint8_t ks_list[8];
    uint8_t nr[4];
    uint8_t ar[4];
} PACKED DarksideCore_t;

uint8_t darkside_recover_key(
    uint8_t targetBlk,
    uint8_t targetTyp,
    uint8_t firstRecover,
    uint8_t ntSyncMax,
    DarksideCore_t *dc,
    mf1_darkside_status_t *darkside_status
);

typedef struct {
    uint16_t loop;  //total loop
    uint16_t nt;  //nt same
    uint16_t nack;  //receive nack
} DarksideCounter;
extern DarksideCounter nDarksideCounter;

#endif