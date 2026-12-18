#ifndef __X_MIFARE_H__
#define __X_MIFARE_H__


    //mifare 1 //////////////////////////////////////////////////
    #define     MIFARE1_AUTH_KEYA    0x60
    #define     MIFARE1_AUTH_KEYB    0x61
    #define     MIFARE1_READ         0x30
    #define     MIFARE1_WRITE        0xA0
    #define     MIFARE1_INCREMENT    0xC1
    #define     MIFARE1_DECREMENT    0xC0
    #define     MIFARE1_RESTORE      0xC2
    #define     MIFARE1_TRANSFER     0xB0
    #define     MIFARE1_ACK          0x0A

    #define     MIFARE1_HALT         0x50

    #define     DEFALUT_M1_KEYA   0xFFFFFFFFFFFF  //0x010200050204  //0xFFFFFFFFFFFF  //6bytes -- 48bit
    #define     DEFALUT_M1_KEYB   0xFFFFFFFFFFFF  //6bytes -- 48bit
    #define     TEST_M1_KEYB      0x010200050204  //block 60-63
    #define     TEST_M1_KEYA      0x50532D555342  //block 60-63
    /////////////////////////////////////////////////////////////

//basic opration function -- PS-20221004
uint8_t mifare_auth_func(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id);
uint8_t mifare_readblock_func(uint8_t block_id, uint8_t *read_buf);//block_id 0-63 for 1K, 0-255 for 4K
uint8_t mifare_writeblock_func(uint8_t block_id, uint8_t *write_buf);
uint8_t mifare_end_func(void);

//4B Mifare1 demo operation,it will be remove to user application program
uint8_t X_mifare_readblock(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id, uint8_t *read_buf);
uint8_t X_mifare_writeblock(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id, uint8_t *write_buf);

#endif

