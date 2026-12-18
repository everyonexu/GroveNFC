
#include <stdlib.h>  	//PS-20240806
#include <string.h>  	//PS-20240806
#include <stdio.h>  	//PS-20240806
#include <stdbool.h>	//PS-20241123
#include "pico/stdlib.h"

#include "libNFC/X_Core0.h"
#include "libNFC/ISO14A/X_14443A_HW.h"
#include "2-NFC/ISO14A/X_ISO14A_App.h"

#include "X_Mifare.h"
#include "X_Crapto1.h"
#include "X_Crypto1.h"
#include "X_Mifare_Sim.h"

#define ISO14443A_CMD_REQA                      0x26
#define ISO14443A_CMD_WUPA                      0x52
#define ISO14443A_CMD_ANTICOLL_OR_SELECT        0x93
#define ISO14443A_CMD_ANTICOLL_OR_SELECT_2      0x95
#define ISO14443A_CMD_ANTICOLL_OR_SELECT_3      0x97
#define ISO14443A_CMD_HALT                      0x50
#define ISO14443A_CMD_RATS                      0xE0

#define MIFARE_CMD_READBLOCK     0x30
#define MIFARE_CMD_WRITEBLOCK    0xA0
#define MIFARE_AUTH_KEYA         0x60
#define MIFARE_AUTH_KEYB         0x61
#define MIFARE_MAGICWUPC1        0x40
#define MIFARE_MAGICWUPC2        0x43
#define MIFARE_MAGICWIPEC        0x41
#define MIFARE_CMD_INC           0xC0
#define MIFARE_CMD_DEC           0xC1
#define MIFARE_CMD_RESTORE       0xC2
#define MIFARE_CMD_TRANSFER      0xB0

// mifare 4bit card answers
#define CARD_ACK                 0x0A  // 1010 - ACK
#define CARD_NACK_NA             0x04  // 0100 - NACK, not allowed (command not allowed)
#define CARD_NACK_TR             0x05  // 0101 - NACK, transmission error
/////////////////////////////////////////////////////////////////////////////////////////////////////

//extern uint8_t u8TagRecvCmd[];
//extern uint8_t u8TagSimData[];

const uint8_t Mifare1_Sim_Data[] = {
	//sector 0
	0x34,0x5D,0x80,0xC4,0x2D,0x88,0x04,0x00,0xC1,0x85,0x14,0x98,0x5D,0x80,0x34,0x12,
	0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
	0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 1
	0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,
	0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,0x05,
	0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,0x06,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 2
	0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,
	0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,0x09,
	0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,0x0A,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 3
	0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,
	0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,0x0D,
	0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,0x0E,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 4
	0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,
	0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
	0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 5
	0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,
	0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,0x15,
	0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,0x16,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 6
	0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,
	0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,0x19,
	0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,0x1A,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 7
	0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,0x1C,
	0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,0x1D,
	0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,0x1E,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 8
	0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
	0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,0x21,
	0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 9
	0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,0x24,
	0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,0x25,
	0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,0x26,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 10
	0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,0x28,
	0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,0x29,
	0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,0x2A,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 11
	0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,0x2C,
	0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,
	0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,0x2E,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 12
	0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,
	0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,0x31,
	0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,0x32,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 13
	0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,0x34,
	0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,
	0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x36,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 14
	0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,0x38,
	0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,0x39,
	0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,0x3A,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
	//sector 15
	0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,0x3C,
	0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,0x3D,
	0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,0x3E,
	0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x07,0x80,0x69,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};

//mifare emulator states
#define MFEMUL_NOFIELD           0
#define MFEMUL_IDLE              1
#define MFEMUL_SELECT1           2
#define MFEMUL_SELECT2           3
#define MFEMUL_SELECT3           4
#define MFEMUL_AUTH1             5
#define MFEMUL_AUTH2             6
#define MFEMUL_WORK              7
#define MFEMUL_WRITEBL2          8
#define MFEMUL_INTREG_INC        9
#define MFEMUL_INTREG_DEC       10
#define MFEMUL_INTREG_REST      11
#define MFEMUL_HALTED           12

#define AC_DATA_READ             0
#define AC_DATA_WRITE            1
#define AC_DATA_INC              2
#define AC_DATA_DEC_TRANS_REST   3
#define AC_KEYA_READ             0
#define AC_KEYA_WRITE            1
#define AC_KEYB_READ             2
#define AC_KEYB_WRITE            3
#define AC_AC_READ               4
#define AC_AC_WRITE              5
#define AUTHKEYA                 0
#define AUTHKEYB                 1
#define AUTHKEYNONE              0xFF

struct Crypto1State mpcs = {0, 0};
struct Crypto1State *pcs = &mpcs;

#define MAX_MIFARE_FRAME_SIZE   18  //18 biggest Mifare frame is answer to a read (one block = 16 Bytes) + 2 Bytes CRC
#define MAX_MIFARE_PARITY_SIZE	3	// need 18 parity bits for the 18 Byte above. 3 Bytes are enough to store these

uint8_t receivedCmd_dec[MAX_MIFARE_FRAME_SIZE];
uint8_t receivedCmd_par[MAX_MIFARE_PARITY_SIZE];

uint8_t response[MAX_MIFARE_FRAME_SIZE];
uint8_t response_par[MAX_MIFARE_PARITY_SIZE];
uint32_t cuid;  //UID byte to number

// Authenticate response - nonce
uint8_t rAUTH_NT[4] = {0, 0, 0, 1};
uint8_t rAUTH_NT_keystream[4];
uint32_t nonce = 0;

uint8_t cardSTATE;      //work state
uint8_t cardAUTHKEY;    //authentication mode
uint8_t cardAUTHSC;     //authentication sector
uint8_t cardWRBL;
uint32_t cardRr;
uint32_t ans;
bool encrypted_data;

uint8_t u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
uint8_t u8SniffNonceCounter = 0;  //low 4-bits for counter, bit7 is 1 means GroveNFC finished collectting nonces
nonces_mfkey32v2 ar_nr_resp[ATTACK_KEY_COUNT * 2]; // *2 for 2 separate attack types (nml, moebius) 36 * 7 * 2 bytes = 504 bytes
nonces_mfkey64 ar_nr_all[ATTACK_KEY_COUNT];

extern uint64_t bytes_to_num(uint8_t *src, uint32_t len);  //X_Mifare.c  
extern int filter(uint32_t const x);  //X_crapto1.c

/*
const uint8_t OddByteParity[256] = {
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1
};
static inline bool oddparity8(const uint8_t x) {
	return OddByteParity[x];
}*/

//crypto1
//crypto1 helpers
void __not_in_flash_func(mf_crypto1_decryptEx)(struct Crypto1State *pcs, uint8_t *data_in, int len, uint8_t *data_out){
	uint8_t bt = 0;
	int i;

	if (len != 1) {
		for (i = 0; i < len; i++)
			data_out[i] = crypto1_byte(pcs, 0x00, 0) ^ data_in[i];
	} else {
		bt = 0;
		for (i = 0; i < 4; i++)
			bt |= (crypto1_bit(pcs, 0, 0) ^ BIT(data_in[0], i)) << i;

		data_out[0] = bt;
	}
	return;
}

void __not_in_flash_func(mf_crypto1_decrypt)(struct Crypto1State *pcs, uint8_t *data, int len){
	mf_crypto1_decryptEx(pcs, data, len, data);
}

void __not_in_flash_func(mf_crypto1_encryptEx)(struct Crypto1State *pcs, const uint8_t *data_in, uint8_t *keystream, uint8_t *data_out, uint16_t len, uint8_t *par) {
    int i;  //Test speed up, PS-20231108
    par[0] = 0;

    for (i = 0; i < len; i++) {
        uint8_t bt = data_in[i];
        data_out[i] = crypto1_byte(pcs, keystream ? keystream[i] : 0x00, 0) ^ data_in[i];
        if ((i & 0x0007) == 0)
            par[ i >> 3 ] = 0;
        par[ i >> 3 ] |= (((filter(pcs->odd) ^ oddparity8(bt)) & 0x01) << (7 - (i & 0x0007)));
    }
}

void __not_in_flash_func(mf_crypto1_encrypt)(struct Crypto1State *pcs, uint8_t *data, uint16_t len, uint8_t *par) {
    mf_crypto1_encryptEx(pcs, data, NULL, data, len, par);
}

uint8_t __not_in_flash_func(mf_crypto1_encrypt4bit)(struct Crypto1State *pcs, uint8_t data) {
	uint8_t bt = 0;
	int i;

	for (i = 0; i < 4; i++)
		bt |= (crypto1_bit(pcs, 0, 0) ^ BIT(data, i)) << i;

	return bt;
}

void num_to_bytes(uint64_t n, size_t len, uint8_t* dest)
{
	while (len--) {
		dest[len] = (uint8_t) n;
		n >>= 8;
	}
}
/////////////////////////////////////////////////////////////////////////////////////////////////////////

#ifdef M1_1K_ONLY
    static bool IsKeyBReadable(uint8_t blockNo) {
        uint8_t sector_trailer[16];
        memcpy(sector_trailer, u8TagSimData + ((blockNo|0x03)*16), 16);  //sector trailer

        uint8_t AC = ((sector_trailer[7] >> 5) & 0x04)
                    | ((sector_trailer[8] >> 2) & 0x02)
                    | ((sector_trailer[8] >> 7) & 0x01);

        return (AC == 0x00 || AC == 0x01 || AC == 0x02);
    }
    static bool IsTrailerAccessAllowed(uint8_t blockNo, uint8_t keytype, uint8_t action) {
        uint8_t sector_trailer[16];
        memcpy(sector_trailer, u8TagSimData + ((blockNo|0x03)*16), 16);

        uint8_t AC = ((sector_trailer[7] >> 5) & 0x04)
                    | ((sector_trailer[8] >> 2) & 0x02)
                    | ((sector_trailer[8] >> 7) & 0x01);

        switch (action) {
            case AC_KEYA_READ: {
                return false;
            }
            case AC_KEYA_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x01))
                        || (keytype == AUTHKEYB && (AC == 0x04 || AC == 0x03)));
            }
            case AC_KEYB_READ: {
                return (keytype == AUTHKEYA && (AC == 0x00 || AC == 0x02 || AC == 0x01));
            }
            case AC_KEYB_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x01))
                        || (keytype == AUTHKEYB && (AC == 0x04 || AC == 0x03)));
            }
            case AC_AC_READ: {
                return ((keytype == AUTHKEYA)
                        || (keytype == AUTHKEYB && !(AC == 0x00 || AC == 0x02 || AC == 0x01)));
            }
            case AC_AC_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x01))
                        || (keytype == AUTHKEYB && (AC == 0x03 || AC == 0x05)));
            }
            default:
                return false;
        }
    }
    static bool IsDataAccessAllowed(uint8_t blockNo, uint8_t keytype, uint8_t action) {

        uint8_t sector_trailer[16];
        memcpy(sector_trailer, u8TagSimData + ((blockNo|0x03)*16), 16);

        uint8_t sector_block;
        sector_block = blockNo & 0x03;


        uint8_t AC;
        switch (sector_block) {
            case 0x00: {
                AC = ((sector_trailer[7] >> 2) & 0x04)
                    | ((sector_trailer[8] << 1) & 0x02)
                    | ((sector_trailer[8] >> 4) & 0x01);
                break;
            }
            case 0x01: {
                AC = ((sector_trailer[7] >> 3) & 0x04)
                    | ((sector_trailer[8] >> 0) & 0x02)
                    | ((sector_trailer[8] >> 5) & 0x01);
                break;
            }
            case 0x02: {
                AC = ((sector_trailer[7] >> 4) & 0x04)
                    | ((sector_trailer[8] >> 1) & 0x02)
                    | ((sector_trailer[8] >> 6) & 0x01);
                break;
            }
            default:
                return false;
        }

        switch (action) {
            case AC_DATA_READ: {
                return ((keytype == AUTHKEYA && !(AC == 0x03 || AC == 0x05 || AC == 0x07))
                        || (keytype == AUTHKEYB && !(AC == 0x07)));
            }
            case AC_DATA_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00))
                        || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x04 || AC == 0x06 || AC == 0x03)));
            }
            case AC_DATA_INC: {
                return ((keytype == AUTHKEYA && (AC == 0x00))
                        || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x06)));
            }
            case AC_DATA_DEC_TRANS_REST: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x06 || AC == 0x01))
                        || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x06 || AC == 0x01)));
            }
        }

        return false;
    }
    static bool IsAccessAllowed(uint8_t blockNo, uint8_t keytype, uint8_t action) {
        if ((blockNo&0x03) == 0x03)  //sector trailer
        {
            return IsTrailerAccessAllowed(blockNo, keytype, action);
        } else {
            return IsDataAccessAllowed(blockNo, keytype, action);
        }
    }

#else

//1K and 4K
    static uint8_t __not_in_flash_func(SectorTrailer)(uint8_t blockNo)
    {
        if (blockNo < 32*4) {
            return (blockNo | 0x03);  //00-7F
        } else {
            return (blockNo | 0x0f);  //80-FF
        }
    }
    static bool __not_in_flash_func(IsSectorTrailer)(uint8_t blockNo)
    {
        return (blockNo == SectorTrailer(blockNo));
    }
    static bool __not_in_flash_func(IsTrailerAccessAllowed)(uint8_t blockNo, uint8_t keytype, uint8_t action) 
    {
        uint8_t sector_trailer[16];
        if (blockNo < 32*4) {
            memcpy(sector_trailer, u8TagSimData + ((blockNo|0x03)*16), 16);
        } else {
            memcpy(sector_trailer, u8TagSimData + ((blockNo|0x0F)*16), 16);
        }
        
        uint8_t AC = ((sector_trailer[7] >> 5) & 0x04)
                | ((sector_trailer[8] >> 2) & 0x02)
                | ((sector_trailer[8] >> 7) & 0x01);
        switch (action) {
            case AC_KEYA_READ: {
                return false;
                break;
            }
            case AC_KEYA_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x01))
                    || (keytype == AUTHKEYB && (AC == 0x04 || AC == 0x03)));
                break;
            }
            case AC_KEYB_READ: {
                return (keytype == AUTHKEYA && (AC == 0x00 || AC == 0x02 || AC == 0x01));
                break;
            }
            case AC_KEYB_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x01))
                    || (keytype == AUTHKEYB && (AC == 0x04 || AC == 0x03)));
                break;
            }
            case AC_AC_READ: {
                return ((keytype == AUTHKEYA)
                    || (keytype == AUTHKEYB && !(AC == 0x00 || AC == 0x02 || AC == 0x01)));
                break;
            }
            case AC_AC_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x01))
                    || (keytype == AUTHKEYB && (AC == 0x03 || AC == 0x05)));
                break;
            }
            default: return false;
        }
    }
    static bool __not_in_flash_func(IsDataAccessAllowed)(uint8_t blockNo, uint8_t keytype, uint8_t action)
    {
        uint8_t sector_trailer[16];
        if (blockNo < 32*4) {
            memcpy(sector_trailer, u8TagSimData + ((blockNo|0x03)*16), 16);
        } else {
            memcpy(sector_trailer, u8TagSimData + ((blockNo|0x0F)*16), 16);
        }

        uint8_t sector_block;
        if (blockNo < 32*4) {
            sector_block = blockNo & 0x03;
        } else {
            sector_block = (blockNo & 0x0f) / 5;
        }

        uint8_t AC;
        switch (sector_block) {
            case 0x00: {
                AC = ((sector_trailer[7] >> 2) & 0x04)
                | ((sector_trailer[8] << 1) & 0x02)
                | ((sector_trailer[8] >> 4) & 0x01);
                break;
            }
            case 0x01: {
                AC = ((sector_trailer[7] >> 3) & 0x04)
                | ((sector_trailer[8] >> 0) & 0x02)
                | ((sector_trailer[8] >> 5) & 0x01);
                break;
            }
            case 0x02: {
                AC = ((sector_trailer[7] >> 4) & 0x04)
                | ((sector_trailer[8] >> 1) & 0x02)
                | ((sector_trailer[8] >> 6) & 0x01);
                break;
            }
            default:
                return false;
        }

        switch (action) {
            case AC_DATA_READ: {
                return ((keytype == AUTHKEYA && !(AC == 0x03 || AC == 0x05 || AC == 0x07))
                    || (keytype == AUTHKEYB && !(AC == 0x07)));
                break;
            }
            case AC_DATA_WRITE: {
                return ((keytype == AUTHKEYA && (AC == 0x00))
                    || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x04 || AC == 0x06 || AC == 0x03)));
                break;
            }
            case AC_DATA_INC: {
                return ((keytype == AUTHKEYA && (AC == 0x00))
                    || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x06)));
                break;
            }
            case AC_DATA_DEC_TRANS_REST: {
                return ((keytype == AUTHKEYA && (AC == 0x00 || AC == 0x06 || AC == 0x01))
                    || (keytype == AUTHKEYB && (AC == 0x00 || AC == 0x06 || AC == 0x01)));
                break;
            }
        }

        return false;
    }
    static bool __not_in_flash_func(IsAccessAllowed)(uint8_t blockNo, uint8_t keytype, uint8_t action) 
    {
        if (IsSectorTrailer(blockNo)) {
            return IsTrailerAccessAllowed(blockNo, keytype, action);
        } else {
            return IsDataAccessAllowed(blockNo, keytype, action);
        }
    }

#endif

int __not_in_flash_func(Mifare1_Emul)(uint16_t len, uint8_t tagtype, uint8_t sniffmode)
{
    uint16_t crc,i;
    static uint32_t noncetimer;
    static uint8_t step;  //sniff data with card

    if (u8TagMf1Mode  == TAG_MIFARE1_SNIFF_TAGON)
    {
        int16_t tag_resp_len;
        uint8_t response[18];

        tag_resp_len = RF14443A_Reader_RecvData(response, 9, 1, 200);
        //printf("TagOn recv: %d %d\n", len, tag_resp_len);
        //52 or 26
        if ( (len == 1) && (tag_resp_len == 2) ){
            if (u8SniffNonceCounter < ATTACK_KEY_COUNT ){
                if (u8SniffNonceCounter == 0){
                    memset(ar_nr_all,0x00,sizeof(ar_nr_all));
                }
            }
            step = 0;
        }

        //93 20
        if ( (len == 2) && (tag_resp_len == 5) && (u8TagRecvCmd[0] == 0x93) && (step == 0) ){
            step = 1;
        }

        //93 70
        if ( (len == 9) && (tag_resp_len == 3) && (u8TagRecvCmd[0] == 0x93) ){//&& (step == 1) ){
            if (u8SniffNonceCounter < ATTACK_KEY_COUNT ){
                ar_nr_all[u8SniffNonceCounter].cuid = bytes_to_num(&u8TagRecvCmd[2], 4);
            }
            step = 2;
        }

        //60/61 xx, auth block -- return Nt
        if ( (len == 4) && (tag_resp_len == 4) && (step == 2) ){
            if (u8SniffNonceCounter < ATTACK_KEY_COUNT ){
                ar_nr_all[u8SniffNonceCounter].keytype = u8TagRecvCmd[0];
                ar_nr_all[u8SniffNonceCounter].sector = (u8TagRecvCmd[1]>>2);
                ar_nr_all[u8SniffNonceCounter].nonce = bytes_to_num(response, 4);
            }
            step = 3;
        }
        //Reader send NrAr, Tag return At
        if ( (len == 8) && (tag_resp_len == 4) && (step == 3) ){
            if (u8SniffNonceCounter < ATTACK_KEY_COUNT ){
                ar_nr_all[u8SniffNonceCounter].nr = bytes_to_num(u8TagRecvCmd, 4);
                ar_nr_all[u8SniffNonceCounter].ar = bytes_to_num(&u8TagRecvCmd[4], 4);
                ar_nr_all[u8SniffNonceCounter].at = bytes_to_num(response, 4);
            }
            step = 4;
        }

        if ( (step >= 4) && (tag_resp_len == -1) ){
            //printf("cuid: %08x",ar_nr_all[0].cuid);
            //printf("nonce: %08x",ar_nr_all[0].nonce);
            //printf("nr: %08x",ar_nr_all[0].nr);
            //printf("ar: %08x",ar_nr_all[0].ar);
            //printf("at: %08x",ar_nr_all[0].at);
            //printf("sector: %02x",ar_nr_all[0].sector);
            //printf("keytype: %02x",ar_nr_all[0].keytype);
            if (u8SniffNonceCounter < ATTACK_KEY_COUNT)
            {
                u8SniffNonceCounter ++;
                IOO_NFC_LED_ON;
            }
            step = 0;
        }
    }
    else
    {
        noncetimer++;

        // WUPA in HALTED state or REQA or WUPA in any other state
        if (len == 1 && ((u8TagRecvCmd[0] == ISO14443A_CMD_REQA && cardSTATE != MFEMUL_HALTED) || u8TagRecvCmd[0] == ISO14443A_CMD_WUPA))
        {
            if (tagtype == TAG_MIFARE1_4B1K)    response[0] = 0x04;
            if (tagtype == TAG_MIFARE1_7B1K)    response[0] = 0x44;
            if (tagtype == TAG_MIFARE1_4B4K)    response[0] = 0x02;
            if (tagtype == TAG_MIFARE1_7B4K)    response[0] = 0x42;

            response[1] = 0x00;
            X_14443A_Tag_SendData(response, 2, 0, response);//0400

            #ifdef  M1_DATA_FROM_CONST
                memcpy(u8TagSimData, Mifare1_Sim_Data, sizeof(Mifare1_Sim_Data));  //init sim data, PS-20231001
            #endif

            if ((tagtype == TAG_MIFARE1_7B1K) || (tagtype == TAG_MIFARE1_7B4K)) 
                cuid = bytes_to_num(&u8TagSimData[3],4);  //init 7B cuid, PS-20250131
            if ((tagtype == TAG_MIFARE1_4B1K) || (tagtype == TAG_MIFARE1_4B4K))  
                cuid = bytes_to_num(u8TagSimData,4);  //init cuid, PS-20231002
            // init crypto block
            crypto1_deinit(pcs);
            cardAUTHKEY = AUTHKEYNONE;
            nonce = prng_successor(0x546F6E79+noncetimer, 32);  //Tony -- random
            //printf("nonce: %08x\n",nonce);

            //PS-20240302
            // Collect cuid&onoce per keytype & sector
            if (sniffmode == TAG_MIFARE1_SNIFF_TAGOFF)
            {
                if (u8SniffNonceCounter < (ATTACK_KEY_COUNT * 2)){
                    if (u8SniffNonceCounter == 0){
                        memset(ar_nr_resp,0x00,sizeof(ar_nr_resp));
                    }
                    ar_nr_resp[u8SniffNonceCounter].cuid = cuid;
                    ar_nr_resp[u8SniffNonceCounter].nonce = nonce;
                }
            }

            // prepare NT for nested authentication
            num_to_bytes(nonce, 4, rAUTH_NT);
            num_to_bytes(cuid ^ nonce, 4, rAUTH_NT_keystream);

            cardSTATE = MFEMUL_SELECT1;

            return 1;
        }

        switch (cardSTATE)
        {
            case MFEMUL_NOFIELD:
            case MFEMUL_HALTED:
            case MFEMUL_IDLE:
                {
                    break;
                }

            //select1
            case MFEMUL_SELECT1:
                {
                    // select all - 0x93 0x20
                    if (len == 2 && (u8TagRecvCmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT && u8TagRecvCmd[1] == 0x20))
                    {
                        if ((tagtype == TAG_MIFARE1_7B1K) || (tagtype == TAG_MIFARE1_7B4K)) 
                        {
                            response[0] = 0x88;
                            response[1] = u8TagSimData[0];
                            response[2] = u8TagSimData[1];
                            response[3] = u8TagSimData[2];

                            response[4] = (response[0] ^ response[1] ^ response[2] ^response[3]);
                        }
                        if ((tagtype == TAG_MIFARE1_4B1K) || (tagtype == TAG_MIFARE1_4B4K)) 
                            memcpy(response, u8TagSimData, 5);

                        X_14443A_Tag_SendData(response, 5, 0, response);//UID

                        break;
                    }
                    // select all - 0x95 0x20, PS-20250131
                    if (len == 2 && (u8TagRecvCmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT_2 && u8TagRecvCmd[1] == 0x20))
                    {
                        //if (uidlen == 7)
                        {
                            response[0] = u8TagSimData[3];
                            response[1] = u8TagSimData[4];
                            response[2] = u8TagSimData[5];
                            response[3] = u8TagSimData[6];

                            response[4] = (response[0] ^ response[1] ^ response[2] ^response[3]);
                        }

                        X_14443A_Tag_SendData(response, 5, 0, response);//UID

                        break;
                    }
                    // select card - 0x93 0x70 ...
                    if (len == 9 && (u8TagRecvCmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT && u8TagRecvCmd[1] == 0x70 ))
                    {
                        if (tagtype == TAG_MIFARE1_4B1K)
                        {
                            response[0] = 0x08;
                            cardSTATE = MFEMUL_WORK;
                        }
                        if (tagtype == TAG_MIFARE1_4B4K)
                        {
                            response[0] = 0x18;
                            cardSTATE = MFEMUL_WORK;
                        }
                        if ((tagtype == TAG_MIFARE1_7B1K) || (tagtype == TAG_MIFARE1_7B4K)) 
                            response[0] = 0x0C;

                        AppendCrcA(response, 1);
                        X_14443A_Tag_SendData(response, 3, 0, response);//08+CRC
                        break;
                    }
                    // select card - 0x95 0x70 ... PS-20250131
                    if (len == 9 && (u8TagRecvCmd[0] == ISO14443A_CMD_ANTICOLL_OR_SELECT_2 && u8TagRecvCmd[1] == 0x70 ))
                    {
                        if (memcmp(&u8TagRecvCmd[2], &u8TagSimData[3], 4) == 0)
                        {
                            if (tagtype == TAG_MIFARE1_7B1K) 
                                response[0] = 0x08;
                            if (tagtype == TAG_MIFARE1_7B4K)
                                response[0] = 0x18;
                            cardSTATE = MFEMUL_WORK;
                            AppendCrcA(response, 1);
                            X_14443A_Tag_SendData(response, 3, 0, response);//08+CRC
                        }
                        break;
                    }

                    cardSTATE = MFEMUL_IDLE;
                    break;
                }
            /////////////////////////////////////////

            //work
            case MFEMUL_WORK:
                {
                    if (len != 4) { // all commands must have exactly 4 bytes
                        break;
                    }

                    encrypted_data = (cardAUTHKEY != AUTHKEYNONE) ;
                    if (encrypted_data) {
                        // decrypt sequence
                        mf_crypto1_decryptEx(pcs, u8TagRecvCmd, len, receivedCmd_dec);
                    } else {
                        // Data in clear
                        memcpy(receivedCmd_dec, u8TagRecvCmd, len);
                    }

                    if (!HasValidCrcA(receivedCmd_dec, len)) { // all commands must have a valid CRC
                        X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_TR));
                        break;
                    }

                    if(receivedCmd_dec[0] == MIFARE_CMD_READBLOCK
                        || receivedCmd_dec[0] == MIFARE_CMD_WRITEBLOCK)  //disable next command
                        //|| receivedCmd_dec[0] == MIFARE_CMD_INC
                        //|| receivedCmd_dec[0] == MIFARE_CMD_DEC
                        //|| receivedCmd_dec[0] == MIFARE_CMD_RESTORE
                        //|| receivedCmd_dec[0] == MIFARE_CMD_TRANSFER)
                    {
                        //if (receivedCmd_dec[1] >= num_blocks)
                        //if (receivedCmd_dec[1] >= 64)  //Mifare-1 block0-63 PS-20231001
                        //{
                        //    X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                        //    break;
                        //}
                        //if (BlockToSector(receivedCmd_dec[1]) != cardAUTHSC)  //block is not in the sector--PS-20231003
                        uint8_t opSector;
                        if (receivedCmd_dec[1] < 0x80)  //1K
                            opSector = (receivedCmd_dec[1]/4);  
                        else  //4K
                            opSector = (receivedCmd_dec[1]-0x80)/16 + 0x20;
                          
                        if (opSector != cardAUTHSC)
                        {
                            X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                            break;
                        } 
                    }

                    if (receivedCmd_dec[0] == MIFARE_CMD_READBLOCK)
                    {
                        uint8_t blockNo = receivedCmd_dec[1];
                        memcpy(response, u8TagSimData + blockNo*16, 16);                            
                        /*
                        // Access permission management:
                        //
                        // Sector Trailer:
                        // - KEY A access
                        // - KEY B access
                        // - AC bits access
                        //
                        // Data block:
                        // - Data access

                        // If permission is not allowed, data is cleared (00) in emulator memory.
                        // ex: a0a1a2a3a4a561e789c1b0b1b2b3b4b5 => 00000000000061e789c1b0b1b2b3b4b5

                        // Check if selected Block is a Sector Trailer
                        // Mask it, FDT 4-->3, PS-20240106
                        */
                        {
                            if (IsSectorTrailer(blockNo))  //sector trailer
                            {
                                memset(response, 0x00, 6);  // keyA can never be read
                                if (!IsAccessAllowed(blockNo, cardAUTHKEY, AC_KEYB_READ))
                                {
                                    memset(response+10, 0x00, 6);   // keyB cannot be read
                                }
                                if (!IsAccessAllowed(blockNo, cardAUTHKEY, AC_AC_READ))
                                {
                                    memset(response+6, 0x00, 4);    // AC bits cannot be read
                                }
                            }
                            else
                            {
                                if (!IsAccessAllowed(blockNo, cardAUTHKEY, AC_DATA_READ))
                                {
                                    memset(response, 0x00, 16);     // datablock cannot be read
                                }
                            }                            
                        }

                        AppendCrcA(response, 16);
                        mf_crypto1_encrypt(pcs, response, 18, response_par);

                        X_14443A_Tag_SendData(response, 18, 1, response_par);

                        break;
                    }

                    if (receivedCmd_dec[0] == MIFARE_CMD_WRITEBLOCK)
                    {
                        uint8_t blockNo = receivedCmd_dec[1];

                        X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK));

                        cardWRBL = blockNo;
                        cardSTATE = MFEMUL_WRITEBL2;
                        break;
                    }

                    if (receivedCmd_dec[0] == MIFARE_AUTH_KEYA || receivedCmd_dec[0] == MIFARE_AUTH_KEYB)
                    {
                        // if authenticating to a block that shouldn't exist - as long as we are not doing the reader attack
                        //if (receivedCmd_dec[1] >= num_blocks && !(flags & FLAG_NR_AR_ATTACK))
                        //if (receivedCmd_dec[1] >= 64)  //Mifare-1 block0-63 PS-20231001
                        //{
                        //    //is this the correct response to an auth on a out of range block? marshmellow
                        //    X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                        //    break;
                        //}
                        if (receivedCmd_dec[1] < 0x80)  //1K
                            cardAUTHSC = (receivedCmd_dec[1]/4);//BlockToSector(receivedCmd_dec[1]);  // received block num
                        else  //4K
                            cardAUTHSC = (receivedCmd_dec[1]-0x80)/16 + 0x20;

                        cardAUTHKEY = receivedCmd_dec[0] & 0x01;

                        //PS-20240302
                        // Collect per keytype & sector
                        if (sniffmode == TAG_MIFARE1_SNIFF_TAGOFF)
                        {
                            if (u8SniffNonceCounter < (ATTACK_KEY_COUNT * 2)){
                                ar_nr_resp[u8SniffNonceCounter].sector = cardAUTHSC;
                                ar_nr_resp[u8SniffNonceCounter].keytype = receivedCmd_dec[0];
                            }
                        }

                        // first authentication
                        crypto1_deinit(pcs);
                        // Load key into crypto
                        //crypto1_init(pcs, 0xFFFFFFFFFFFF);  //default key, PS-20231001
                        //get key from CardData, PS-20231003
                        uint8_t keytemp[6];
                        if (receivedCmd_dec[1] < 0x80)  //1K
                            memcpy(keytemp, u8TagSimData + (receivedCmd_dec[1]|0x03)*16 + cardAUTHKEY*10, 6);
                        else  //4K
                            memcpy(keytemp, u8TagSimData + 128*16 + ((receivedCmd_dec[1]-0x80)|0x0F)*16 + cardAUTHKEY*10, 6);
                        //////////////////////
                        crypto1_init(pcs, bytes_to_num(keytemp,6));  //test key, PS-20231003
                        ////////////////////////////////////////////// Load key into crypto

                        if (!encrypted_data)
                        {   // first authentication
                            // Receive Cmd in clear txt
                            crypto1_word(pcs, cuid ^ nonce, 0); // Update crypto state
                            //num_to_bytes(nonce, 4, response);   // Send unencrypted nonce
                            // rAUTH_NT contains prepared nonce for authenticate
                            //printf("first: %2x %2x %2x %2x",rAUTH_NT[0],rAUTH_NT[1],rAUTH_NT[2],rAUTH_NT[3]);

                            X_14443A_Tag_SendData(rAUTH_NT, 4, 0, rAUTH_NT);
                        }
                        else
                        {
                            // nested authentication
                            /*
                            ans = nonce ^ crypto1_word(pcs, cuid ^ nonce, 0);
                            num_to_bytes(ans, 4, rAUTH_AT);
                            */
                            // rAUTH_NT, rAUTH_NT_keystream contains prepared nonce and keystream for nested authentication
                            // we need calculate parity bits for non-encrypted sequence
                            mf_crypto1_encryptEx(pcs, rAUTH_NT, rAUTH_NT_keystream, response, 4, response_par);

                            X_14443A_Tag_SendData(response, 4, 1, response_par); // send encrypted nonce
                        }
                        cardSTATE = MFEMUL_AUTH1;
                        break;
                    }

                    // halt can be sent encrypted or in clear
                    if (receivedCmd_dec[0] == ISO14443A_CMD_HALT && receivedCmd_dec[1] == 0x00) {
                        cardSTATE = MFEMUL_HALTED;
                        break;
                    }


                    /*
                    if (receivedCmd_dec[0] == MIFARE_CMD_WRITEBLOCK) {
                        uint8_t blockNo = receivedCmd_dec[1];
                        EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK));
                        FpgaDisableTracing();
                        if (MF_DBGLEVEL >= MF_DBG_EXTENDED) Dbprintf("RECV 0xA0 write block %d (%02x)", blockNo, blockNo);
                        cardWRBL = blockNo;
                        cardSTATE = MFEMUL_WRITEBL2;
                        break;
                    }

                    if (receivedCmd_dec[0] == MIFARE_CMD_INC || receivedCmd_dec[0] == MIFARE_CMD_DEC || receivedCmd_dec[0] == MIFARE_CMD_RESTORE) {
                        uint8_t blockNo = receivedCmd_dec[1];
                        if (emlCheckValBl(blockNo)) {
                            EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                            FpgaDisableTracing();
                            if (MF_DBGLEVEL >= MF_DBG_EXTENDED) {
                                Dbprintf("RECV 0x%02x inc(0xC1)/dec(0xC0)/restore(0xC2) block %d (%02x)",receivedCmd_dec[0], blockNo, blockNo);
                            }
                            if (MF_DBGLEVEL >= MF_DBG_EXTENDED) Dbprintf("Reader tried to operate on block, but emlCheckValBl failed, nacking");
                            break;
                        }
                        EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK));
                        FpgaDisableTracing();
                        if (MF_DBGLEVEL >= MF_DBG_EXTENDED) {
                            Dbprintf("RECV 0x%02x inc(0xC1)/dec(0xC0)/restore(0xC2) block %d (%02x)",receivedCmd_dec[0], blockNo, blockNo);
                        }
                        cardWRBL = blockNo;
                        if (receivedCmd_dec[0] == MIFARE_CMD_INC)
                            cardSTATE = MFEMUL_INTREG_INC;
                        if (receivedCmd_dec[0] == MIFARE_CMD_DEC)
                            cardSTATE = MFEMUL_INTREG_DEC;
                        if (receivedCmd_dec[0] == MIFARE_CMD_RESTORE)
                            cardSTATE = MFEMUL_INTREG_REST;
                        break;
                    }

                    if (receivedCmd_dec[0] == MIFARE_CMD_TRANSFER) {
                        uint8_t blockNo = receivedCmd_dec[1];
                        if (emlSetValBl(cardINTREG, cardINTBLOCK, receivedCmd_dec[1]))
                            EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                        else
                            EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK));
                        FpgaDisableTracing();
                        if (MF_DBGLEVEL >= MF_DBG_EXTENDED) Dbprintf("RECV 0x%02x transfer block %d (%02x)",receivedCmd_dec[0], blockNo, blockNo);
                        break;
                    }

                    */
                    // command not allowed
                    X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));

                    cardSTATE = MFEMUL_IDLE;
                    break;
                }
            ///////////////////////////////////////////////////////////

            //auth1
            case MFEMUL_AUTH1:
                {
                    if (len != 8) {
                        cardSTATE = MFEMUL_IDLE;
                        break;
                    }
                    //printf("AUTH1:%02X,%02X,%02X,%02X,%02X,%02X,%02X,%02X",u8TagRecvCmd[0],u8TagRecvCmd[1],u8TagRecvCmd[2],u8TagRecvCmd[3],u8TagRecvCmd[4],u8TagRecvCmd[5],u8TagRecvCmd[6],u8TagRecvCmd[7]);
                    uint32_t nr = bytes_to_num(u8TagRecvCmd, 4);
                    uint32_t ar = bytes_to_num(&u8TagRecvCmd[4], 4);

                    //PS-20240220
                    // Collect AR/NR per keytype & sector
                    if (sniffmode == TAG_MIFARE1_SNIFF_TAGOFF)
                    {
                        if (u8SniffNonceCounter < (ATTACK_KEY_COUNT * 2)){
                            ar_nr_resp[u8SniffNonceCounter].nr = nr;
                            ar_nr_resp[u8SniffNonceCounter].ar = ar;

                            u8SniffNonceCounter ++;
                            IOO_NFC_LED_ON;
                            //printf("u8SniffNonceCounter:%d",u8SniffNonceCounter);
                        }
                    }

                    // --- crypto
                    crypto1_word(pcs, nr , 1);
                    cardRr = ar ^ crypto1_word(pcs, 0, 0);

                    // test if auth OK
                    if (cardRr != prng_successor(nonce, 64)){
                        // Shouldn't we respond anything here?
                        // Right now, we don't nack or anything, which causes the
                        // reader to do a WUPA after a while. /Martin
                        // -- which is the correct response. /piwi
                        //printf("AUTH 8Bytes ERR");
                        cardAUTHKEY = AUTHKEYNONE;  // not authenticated
                        cardSTATE = MFEMUL_IDLE;
                        break;
                    }

                    ans = prng_successor(nonce, 96);
                    num_to_bytes(ans, 4, response);
                    mf_crypto1_encrypt(pcs, response, 4, response_par);

                    X_14443A_Tag_SendData(response, 4, 1, response_par);

                    cardSTATE = MFEMUL_WORK;
                    break;
                }
            ////////////////////////////////////////////////////////

            // WRITE BL2
            case MFEMUL_WRITEBL2:
                {
                    if (len == MAX_MIFARE_FRAME_SIZE)
                    {
                        mf_crypto1_decryptEx(pcs, u8TagRecvCmd, len, receivedCmd_dec);

                        if (HasValidCrcA(receivedCmd_dec, len))
                        {
                            //Step1, save the original data to response
                            memcpy(response,u8TagSimData + cardWRBL*16,16);

                            //Step2, check write access
                            {
                                // Check if selected Block is a Sector Trailer
                                if (IsSectorTrailer(cardWRBL))  //sector trailer
                                {
                                    if (!IsAccessAllowed(cardWRBL, cardAUTHKEY, AC_KEYA_WRITE)) {
                                            memcpy(receivedCmd_dec, response, 6); // don't change KeyA
                                        }
                                    if (!IsAccessAllowed(cardWRBL, cardAUTHKEY, AC_KEYB_WRITE)) {
                                            memcpy(receivedCmd_dec + 10, response + 10, 6); // don't change KeyA
                                        }
                                    if (!IsAccessAllowed(cardWRBL, cardAUTHKEY, AC_AC_WRITE)) {
                                            memcpy(receivedCmd_dec + 6, response + 6, 4); // don't change AC bits
                                        }
                                }
                                else
                                {
                                    if (!IsAccessAllowed(cardWRBL, cardAUTHKEY, AC_DATA_WRITE)) {
                                        memcpy(receivedCmd_dec, response, 16); // don't change anything
                                    }
                                }                                
                            }

                            //Block 0 dont allow to write, PS-20231122
                            if (cardWRBL == 0) X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_NACK_NA));
                            else
                            {
                                //Step3, fill data with receiveCmd_dec
                                memcpy(u8TagSimData + cardWRBL*16, receivedCmd_dec,16);
                                X_14443A_Tag_Send4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK)); // always ACK?
                                //Finally, write data to FLASH, PS-20231023
                                //Only set write flag,write data when powerdown or switch card, PS-20231122
                                bTagDataWrite = true; 
                            }

                            cardSTATE = MFEMUL_WORK;

                            break;
                        }
                    }
                cardSTATE = MFEMUL_IDLE;
                break;
            }

            default:
                break;
        }
        return 2;
    }
}

/////////////////////////////////////////////////////////////////


