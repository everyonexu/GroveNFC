#include <stdlib.h>  	//PS-20240806
#include <string.h>  	//PS-20240806
#include <stdio.h>  	//PS-20240806
#include <stdbool.h>	//PS-20241123
#include "pico/stdlib.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"
#include "libNFC/ISO14A/X_14443A_HW.h"
#include "2-NFC/ISO14A/X_ISO14A_App.h"

#include "X_Mifare.h"
#include "X_mf1_hardnested.h"

#define M1_Debug

    #include "X_Crapto1.h"
	#include "X_Crypto1.h"

    struct Crypto1State *pcs_state = NULL;

    uint8_t mifare_authblock(uint8_t AuthMode, uint8_t block_id, uint8_t *buffer);
    uint8_t mifare_auth_nrar(struct Crypto1State *pcs, uint32_t Nt, uint32_t uid);
    uint8_t mifare_readblock(struct Crypto1State *pcs, uint8_t block_id, uint8_t *buffer);
    uint8_t mifare_writeblock(struct Crypto1State *pcs, uint8_t block_id);
    uint8_t mifare_writeblockdata(struct Crypto1State *pcs, uint8_t block_id, uint8_t *wr_buf);
    uint8_t Halt_Func(uint8_t is_encry, struct Crypto1State *pcs);
    /////////////////////////////////////////////////////////////////////////////
/*
const uint8_t OddByteParity1[256] = {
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
	return OddByteParity1[x];
}
*/
void get_parity(uint8_t *par, uint8_t *buf, uint8_t len)
{
	uint8_t bit, i, j;
	for(i=0; i<len; i++){
		par[i] = 0;
		for(j=0; j<8; j++){
			bit = (buf[i] >> j)&0x01;
			if(bit == 0x01){
				par[i] ++;
			}
		}
		if((par[i] % 2) == 0)
			par[i] = 1;
		else
			par[i] = 0;
	}
}
uint64_t bytes_to_num(uint8_t *src, uint32_t len)
{
	uint64_t num = 0;
	while (len--) {
		num = (num << 8) | (*src);        src++;
	}
	return num;
}
uint8_t msgcheck(struct Crypto1State *pcs, uint8_t *abtRx)
{
    uint8_t ks_bit[1] = {0x00};
    uint8_t i;

    for(i=0;i<4;i++){
      ks_bit[0] |= (crypto1_bit(pcs, 0, 0) << (i));
    }
    if((ks_bit[0] ^ abtRx[0]) == 0xa)
	{
    	return 1;		
	}
    else if ((ks_bit[0] ^ abtRx[0]) == 0x4)
    {
        #ifdef M1_Debug
        printf("The Action is not allow\n");
        #endif // M1_Debug
    }
    else if((ks_bit[0] ^ abtRx[0]) == 0x5)
    {
        #ifdef M1_Debug
        printf("The Tag sent nack, parity right, but answer is wrong\n");
        #endif // M1_Debug
    }
    else
    {
        #ifdef M1_Debug
        printf("Unknown error\n");
        #endif // M1_Debug
    }

    return 0;
}
uint8_t mifare_authblock(uint8_t AuthMode, uint8_t block_id, uint8_t *buffer)
{
	uint8_t i;
	int16_t recv_len;
	uint16_t crc;

	uint8_t buf[4], Par[4];

	buf[0] = AuthMode;//0x60;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;
	for(i=0; i<4; i++)
		Par[i] = oddparity(buf[i]);

	#ifdef M1_Debug
		printf("authblock: %02X, %02X, %02X, %02X \n",buf[0], buf[1], buf[2], buf[3]);
	if (buf[0] == MIFARE1_AUTH_KEYA){
        printf("Auth KEY A: block %02d\n",buf[1]);
	}
    else if (buf[0] == MIFARE1_AUTH_KEYB){
        printf("Auth KEY B: block %02d\n",buf[1]);
    }
    else printf("Auth Mode error!\n");
	#endif // M1_Debug

	RF14443A_Reader_SendData(buf, Par, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(buffer, 9, 0, 200);

	#ifdef M1_Debug
		printf("nt recv: %d, %02X, %02X, %02X, %02X\n",recv_len, buffer[0], buffer[1], buffer[2], buffer[3]);
	#endif // M1_Debug

	return 0;  //return 1 will hangup,I dont konw why -- PS-20221005
}
int16_t mifare_authblock_encrypted(struct Crypto1State *pcs, uint8_t encrypted, uint8_t AuthMode, uint8_t block_id, uint8_t *buffer)
{
	uint8_t i;
	int16_t recv_len;
	uint16_t crc;

	uint8_t dbuf[4], ebuf[4], Par[4];

	dbuf[0] = AuthMode;//0x60;
	dbuf[1] = block_id; //block
	crc = crc16_A(dbuf, 2);
	dbuf[2] = (crc >> 8) & 0xff;
	dbuf[3] = crc & 0xff;

	for(i=0; i<4; i++)
		ebuf[i] = dbuf[i];

	if (pcs && encrypted)
	{
        for (i = 0; i < 4; i++) {
            ebuf[i] = crypto1_byte(pcs, 0x00, 0) ^ dbuf[i];
            Par[i] = filter(pcs->odd) ^ oddparity8(dbuf[i]);
        }
		RF14443A_Reader_SendData(ebuf, Par, 1, 4, 0);
		recv_len = RF14443A_Reader_RecvData(buffer, 9, 1, 200);
	}
	else
	{
		for(i=0; i<4; i++)
			Par[i] = oddparity(dbuf[i]);
		RF14443A_Reader_SendData(dbuf, Par, 1, 4, 0);
		recv_len = RF14443A_Reader_RecvData(buffer, 9, 0, 200);
	}

	//return 1;  //return 0 will hangup,I dont konw why -- PS-20221005
	return recv_len;
}
uint8_t mifare_auth_nrar(struct Crypto1State *pcs, uint32_t Nt, uint32_t uid)
{
    uint8_t buffer[20]={0};
	uint8_t i, ReadOK;
	int16_t recv_len;
	uint16_t crc;

	uint32_t Tick;
	uint8_t buf[20];
	uint32_t oldNt, At, eNt;
	uint8_t Nr[4], ArEnc[20], ArEncPar[20], Par[20];

	oldNt = Nt;
	crypto1_word(pcs, Nt ^ uid, 0);

	//Nr[3] = 1;//0xbe;
	//Nr[2] = 1;//0xb5;
	//Nr[1] = 1;//0x53;
	//Nr[0] = 1;//0x1b;
	//Tick = timer_get_ms();
	//memcpy(Nr, &Tick, 4);

	//random number, instead of pseudo random number -- xiaoyanan-20221004
	Nr[0] = 0xCA;//0x01;
	Nr[1] = 0xFE;//0x02;
	Nr[2] = 0xBA;//0x03;
	Nr[3] = 0xBE;//0x04;
	for (i = 0; i < 4; i++)
    {
		// Load in, and encrypt the reader nonce (Nr)
		ArEnc[i] = crypto1_byte(pcs, Nr[i], 0) ^ Nr[i];
		// ArEncPar[i] = filter(*pcs) ^ oddparity(Nr[i]);
		ArEncPar[i] = filter(pcs->odd)^ oddparity(Nr[i]); //encrypt parity
	}
	Nt = prng_successor(Nt, 32);

	for (i = 4; i < 8; i++)
	{
		// Get the next random byte
		Nt = prng_successor(Nt, 8);
		// Encrypt the reader-answer (Nt' = suc2(Nt))
		ArEnc[i] = crypto1_byte(pcs, 0x00, 0) ^(Nt & 0xff);
		ArEncPar[i] = filter(pcs->odd)^ oddparity(Nt); //encrypt parity
	}

    #ifdef M1_Debug
    	printf("NrAr: %02X %02X %02X %02X %02X %02X %02X %02X \n", ArEnc[0], ArEnc[1], ArEnc[2], ArEnc[3], ArEnc[4], ArEnc[5], ArEnc[6], ArEnc[7]);
    #endif // M1_Debug

    ReadOK = 0;
	RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 8, 0);
	recv_len = RF14443A_Reader_RecvData(buffer, 9, 1, 200);

	#ifdef M1_Debug
    	printf("NrAr recv_len: %d \n",recv_len);
    #endif // M1_Debug

	if(recv_len == 4)
    {
        #ifdef M1_Debug
        	printf("At: %02X %02X %02X %02X \n", buffer[0], buffer[1], buffer[2], buffer[3]);
        #endif // M1_Debug

		At = bytes_to_num(buffer, 4);
		//printf("At = 0x%08X\n", At);
		// Decrypt the tag answer and verify that suc3(Nt) is At
		Nt = prng_successor(Nt, 32);
        eNt = crypto1_word(pcs, 0x00, 0) ^At;
        //printf("eNt = 0x%08X\n", eNt);

		if (eNt != (Nt & 0xFFFFFFFF)) {
			#ifdef M1_Debug
			printf("Auth fail\n");
			#endif
			ReadOK = 1;
			//crypto1_destroy(pcs);
			//pcs = NULL;
		}
		else{
			#ifdef Attack_HardNested_EN
				hardnested_core.par = 0;
				printf("darkside nt1 : %02X, %02X, %02X, %02X\n", buffer[0], buffer[1], buffer[2], buffer[3]);
				printf("darkside nt1 par: %02X, %02X, %02X, %02X\n", u8MfPar[0], u8MfPar[1], u8MfPar[2], u8MfPar[3]);
				for (i=0;i<4;i++)
				{
					hardnested_core.nt1[i] = buffer[i];
					hardnested_core.par = hardnested_core.par << 1;
					if (u8MfPar[i]&0x01) hardnested_core.par |= 0x01;
				}
				printf("Nt1-par: %02x\n", hardnested_core.par);
			#endif

            #ifdef M1_Debug
            	printf("Auth ok\n");
            #endif // M1_Debug
		}
	}
	else{
		#ifdef M1_Debug
			printf("Auth error\n");
		#endif
		ReadOK = 2;
		//crypto1_destroy(pcs);
		//pcs = NULL;
	}

	return ReadOK;
}
uint8_t mifare_readblock(struct Crypto1State *pcs, uint8_t block_id, uint8_t *buffer)
{
	uint8_t i, ReadOK;
	int16_t recv_len;
	uint16_t crc;

	uint8_t buf[20], recv_buf[20];
	uint8_t ArEnc[20], ArEncPar[20];

	buf[0] = 0x30;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

	for (i = 0; i < 4; i++) {
		ArEnc[i] = crypto1_byte(pcs, 0, 0) ^ buf[i];
		ArEncPar[i] = filter(pcs->odd)^ oddparity(buf[i]); //encrypt parity
	}

	#ifdef M1_Debug
    	printf("Read Block Command: %02X %02X %02X %02X \n",ArEnc[0], ArEnc[1], ArEnc[2], ArEnc[3]);
    #endif // M1_Debug

    ReadOK = 0;
	RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(recv_buf, 9, 1, 200);

	#ifdef M1_Debug
    	printf("Read Block length: %02d \n",recv_len);
    #endif // M1_Debug

	if(recv_len == 18){
		for(i=0; i<18; i++){
			recv_buf[i] = crypto1_byte(pcs, 0, 0) ^ recv_buf[i];
			#ifdef M1_Debug
			//printf("0x%02X, ", recv_buf[i]);
			#endif // M1_Debug
		}

		crc = crc16_A(recv_buf, 16);
		buf[0] = (crc >> 8)&0xff;
		buf[1] = (crc)&0xff;

		if((recv_buf[16] == buf[0])&&(recv_buf[17] == buf[1])){
			memcpy(buffer, recv_buf, 16);
			#ifdef M1_Debug
			printf("Read Block:%02d\n",block_id);
			#endif // M1_Debug
		}
		else ReadOK = 1;
	}
	else ReadOK = 2;
	//if(ReadOK == 0)	printf("Read block %d error, %d\n", block_id, recv_len);

	return ReadOK;
}
uint8_t mifare_writeblock(struct Crypto1State *pcs, uint8_t block_id)
{
	uint8_t buffer[20];
	uint8_t i, ReadOK;
    int16_t recv_len, kkk;
	uint16_t crc;
	uint8_t buf[20];
	uint8_t ArEnc[20], ArEncPar[20];

	buf[0] = 0xa0;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

	for (i = 0; i < 4; i++) {
		ArEnc[i] = crypto1_byte(pcs, 0, 0) ^ buf[i];
		ArEncPar[i] = filter(pcs->odd)^ oddparity(buf[i]); //encrypt parity
	}

    ReadOK = 0;
	RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);  //receive 4 bit PS-20230120

	if(recv_len == 1){
		//printf("buffer = 0x%X\n", buffer[0]);
		if(msgcheck(pcs, buffer))
		{
			#ifdef M1_Debug
			printf("Write block %d, ready... \n", block_id);
			#endif // M1_Debug
		}
		else  ReadOK = 1;
	}
	else{
		#ifdef M1_Debug
		printf("Write block %d error, %d\n", block_id, recv_len);
		#endif
		ReadOK = 2;
	}

	return ReadOK;
}
uint8_t mifare_writeblockdata(struct Crypto1State *pcs, uint8_t block_id, uint8_t *wr_buf)
{
    uint8_t buffer[20];
	uint8_t i, ReadOK;
	int16_t recv_len;
	uint16_t crc;

	uint8_t ArEnc[20], ArEncPar[20];

	crc = crc16_A(wr_buf, 16);
	wr_buf[16] = (crc >> 8) & 0xff;
	wr_buf[17] = crc & 0xff;

	for (i = 0; i < 18; i++) {
		ArEnc[i] = crypto1_byte(pcs, 0, 0) ^ wr_buf[i];
		ArEncPar[i] = filter(pcs->odd)^ oddparity(wr_buf[i]); //encrypt parity
	}

	ReadOK = 0;
	RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 18, 0);
    recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);  //receive 4 bit PS-20230120

	if(recv_len == 1){
		//printf("buffer = 0x%X\n", buffer[0]);
		if(msgcheck(pcs, buffer))
		{
			#ifdef M1_Debug
			printf("Write block %d data, ready... \n", block_id);
			#endif // M1_Debug
		}
		else ReadOK = 1;
	}
	else{
		#ifdef M1_Debug
		printf("Write block data %d error, %d\n", block_id, recv_len);
		#endif
		ReadOK = 2;
	}

	return ReadOK;
}
uint8_t Halt_Func(uint8_t is_encry, struct Crypto1State *pcs)
{
	uint8_t ArEnc[20], ArEncPar[20], i, Par[20];
	uint8_t buf[20];
	uint16_t crc;

	int16_t recv_len;
	uint8_t buffer[20];
	//Halt
	buf[0] = 0x50;
	buf[1] = 00; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

	#ifdef M1_Debug
	printf("Halt...\n");
	#endif // M1_Debug

	if(is_encry == 0){
		for(i=0; i<4; i++)
			Par[i] = oddparity(buf[i]);
		RF14443A_Reader_SendData(buf, Par, 1, 4, 0);
		recv_len = RF14443A_Reader_RecvData(buffer, 9, 0, 18);
	}
	else{
		for (i = 0; i < 4; i++) {
			ArEnc[i] = crypto1_byte(pcs, 0, 0) ^ buf[i];
			ArEncPar[i] = filter(pcs->odd)^ oddparity(buf[i]); //encrypt parity
		}
		RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 4, 0);
		recv_len = RF14443A_Reader_RecvData(buffer, 9, 0, 18);
	}

	return 0;
}
uint8_t mifare_auth_func(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id)
{
	uint8_t ReadOK, buffer[20];
	uint32_t uid, oldNt;

	//AUTH
	ReadOK = mifare_authblock(AuthMode, block_id, buffer);  //success return 0

	if(ReadOK != 0){
        #ifdef M1_Debug
        printf("Authblock -->Halt..");
        #endif // M1_Debug
		//Halt_Func(0, NULL);
		return 4;
	}

	//NrAr
	oldNt = bytes_to_num(buffer, 4);
	uid = bytes_to_num(CardNo, 4);
	if(pcs_state != NULL){
		crypto1_destroy(pcs_state);
		pcs_state = NULL;
	}

	pcs_state = crypto1_create(known_key);

	ReadOK = mifare_auth_nrar(pcs_state, oldNt, uid);

	if(ReadOK != 0){
		//Halt_Func(1, pcs_state);
		if(pcs_state != NULL){
			crypto1_destroy(pcs_state);
			pcs_state = NULL;
		}
		#ifdef M1_Debug
		printf("Auth error...");
		#endif // M1_Debug
		return 5;
	}

	return 0;
}
uint8_t mifare_readblock_func(uint8_t block_id, uint8_t *read_buf)
{
	uint8_t ReadOK;

    if(pcs_state == NULL)
		return 100;

	ReadOK = mifare_readblock(pcs_state, block_id, read_buf);  //success return 0
	if(ReadOK != 0){
		//Halt_Func(1, pcs_state);  //No Halt then clear pcs_state to next read or write operation, PS-20240207
		//if(pcs_state != NULL){
		//	crypto1_destroy(pcs_state);
		//	pcs_state = NULL;
		//}
		return 6;
	}

	return 0;
}
uint8_t mifare_writeblock_func(uint8_t block_id, uint8_t *write_buf)
{
	uint8_t  ReadOK, buf[20];
	uint16_t crc;

    if(pcs_state == NULL)
		return 100;

	ReadOK = mifare_writeblock(pcs_state, block_id);

	if(ReadOK != 0){
		Halt_Func(1, pcs_state);
		if(pcs_state != NULL){
			crypto1_destroy(pcs_state);
			pcs_state = NULL;
		}
		return 7;
	}

	//Write Block	Data
	memcpy(buf, write_buf, 16);
	ReadOK = mifare_writeblockdata(pcs_state, block_id, buf);

	if(ReadOK != 0){
		Halt_Func(1, pcs_state);
		if(pcs_state != NULL){
			crypto1_destroy(pcs_state);
			pcs_state = NULL;
		}
		return 8;
	}

	return 0;
}
uint8_t mifare_end_func(void)
{
	//Halt
	Halt_Func(1, pcs_state);

	if(pcs_state != NULL){
		crypto1_destroy(pcs_state);
		pcs_state = NULL;
	}
	return 0;
}

/*Only for HardNested*/
uint8_t mifare_authblock_encryption(uint8_t AuthMode, uint8_t block_id)
{
	uint8_t i, ReadOK;
	int16_t recv_len;
	uint16_t crc;

	uint8_t buffer[4], buf[4], ArEnc[4], ArEncPar[4];

    if(pcs_state == NULL)
		return 100;

	buf[0] = AuthMode;//0x60;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

	for (i = 0; i < 4; i++) {
		ArEnc[i] = crypto1_byte(pcs_state, 0, 0) ^ buf[i];
		ArEncPar[i] = filter(pcs_state->odd)^ oddparity(buf[i]); //encrypt parity
	}

	ReadOK = 0;
	RF14443A_Reader_SendData(ArEnc, ArEncPar, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(buffer, 9, 1, 200);

	if (recv_len == 4)
    {
		#ifdef Attack_HardNested_EN        
			printf("darkside nt2 : %02X, %02X, %02X, %02X\n", buffer[0], buffer[1], buffer[2], buffer[3]);
			printf("darkside nt2 par: %02X, %02X, %02X, %02X\n", u8MfPar[0], u8MfPar[1], u8MfPar[2], u8MfPar[3]);
			for (i=0;i<4;i++)
			{
				hardnested_core.nt2[i] = buffer[i];
				hardnested_core.par = hardnested_core.par << 1;
				if (u8MfPar[i]&0x01) hardnested_core.par |= 0x01;
			}
			printf("Nt2-par: %02x\n", hardnested_core.par);
		#endif

        return 1;  //return 0 will hangup,I dong konw why -- xiaoyanan-20221005
    }

    return 0;
}

#define MF1_Demo_EN
#ifdef MF1_Demo_EN
////////////////////////////////////////////////////////////////////////////////////////
//4B Mifare1 demo funtion for user
uint8_t X_mifare_readblock(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id, uint8_t *read_buf)
{
        uint8_t ReadOK,i;

		ReadOK = X_RF14443A_GetUid(CardNo);
		if(ReadOK != 0){
			return 3;
		}

        //4.AUTH
		ReadOK = mifare_auth_func(CardNo, AuthMode, known_key, block_id);
		if(ReadOK != 0){
			return 4;
		}

		//5.READ
		ReadOK = mifare_readblock_func(block_id, read_buf);
        if(ReadOK != 0){
			return 5;
		}

		#ifdef M1_Debug
		printf("Read Block %02d: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X \n", block_id,\
                        read_buf[0], read_buf[1], read_buf[2], read_buf[3], \
                        read_buf[4], read_buf[5], read_buf[6], read_buf[7], \
                        read_buf[8], read_buf[9], read_buf[10], read_buf[11], \
                        read_buf[12], read_buf[13], read_buf[14], read_buf[15] );
		#endif // M1_Debug

        //6.READ block+1
		ReadOK = mifare_readblock_func(block_id+1, read_buf);
        if(ReadOK != 0){
			return 6;
		}

		#ifdef M1_Debug
		printf("Read Block %02d: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X \n", block_id+1,\
                        read_buf[0], read_buf[1], read_buf[2], read_buf[3], \
                        read_buf[4], read_buf[5], read_buf[6], read_buf[7], \
                        read_buf[8], read_buf[9], read_buf[10], read_buf[11], \
                        read_buf[12], read_buf[13], read_buf[14], read_buf[15] );
		#endif // M1_Debug

        //7.READ block+2
		ReadOK = mifare_readblock_func(block_id+2, read_buf);
        if(ReadOK != 0){
			return 7;
		}

		#ifdef M1_Debug
		printf("Read Block %02d: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X \n", block_id+2,\
                        read_buf[0], read_buf[1], read_buf[2], read_buf[3], \
                        read_buf[4], read_buf[5], read_buf[6], read_buf[7], \
                        read_buf[8], read_buf[9], read_buf[10], read_buf[11], \
                        read_buf[12], read_buf[13], read_buf[14], read_buf[15] );
		#endif // M1_Debug

        //8.READ block+3
		ReadOK = mifare_readblock_func(block_id+3, read_buf);
        if(ReadOK != 0){
			return 8;
		}

		#ifdef M1_Debug
		printf("Read Block %02d: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X \n", block_id+3,\
                        read_buf[0], read_buf[1], read_buf[2], read_buf[3], \
                        read_buf[4], read_buf[5], read_buf[6], read_buf[7], \
                        read_buf[8], read_buf[9], read_buf[10], read_buf[11], \
                        read_buf[12], read_buf[13], read_buf[14], read_buf[15] );
		#endif // M1_Debug
		
		mifare_end_func();
		return 0;
}
uint8_t X_mifare_writeblock(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id, uint8_t *write_buf)
{
        uint8_t ReadOK,i;

		ReadOK = X_RF14443A_GetUid(CardNo);
		if(ReadOK != 0){
			return 3;
		}

        //4.AUTH
		ReadOK = mifare_auth_func(CardNo, AuthMode, known_key, block_id);
		if(ReadOK != 0){
			return 4;
		}

		//5.WRITE
		ReadOK = mifare_writeblock_func(block_id, write_buf);
        if(ReadOK != 0){
			return 5;
		}

		mifare_end_func();
		return 0;
}

#define M1_FDT
uint8_t X_mifare_fdt_demo(uint64_t fdtkey, uint8_t fdtblock, uint8_t fdtauthmode)
{
	uint8_t res, ret;
	uint8_t CardNo[10];
	uint8_t AuthMode = fdtauthmode;//0x60;
	uint64_t known_key = fdtkey;//0x0000FFFFFFFFFFFF;
	uint8_t block_id = fdtblock;//0;
	uint8_t read_buf[20];

    RF14443A_Carrier_On_Delay(1000); //2.36ms   //32/fc
    X_PIOCapture1Init();

	ret = 0x10;
	res = X_RF14443A_GetUid(CardNo);
	if(res != 0){
		ret = 0xFF;
		goto __exit;
	}

	//4.AUTH
	res = mifare_auth_func(CardNo, AuthMode, known_key, block_id);
	if(res != 0){
		ret = 0x11;
		goto __exit;
	}

	//5.READ
	res = mifare_readblock_func(block_id, read_buf);
	if(res != 0){
		ret = 0x12;
		goto __exit;
	}
	
	#ifdef M1_FDT
	printf("Read Block %02d: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X \n", block_id,\
					read_buf[0], read_buf[1], read_buf[2], read_buf[3], \
					read_buf[4], read_buf[5], read_buf[6], read_buf[7], \
					read_buf[8], read_buf[9], read_buf[10], read_buf[11], \
					read_buf[12], read_buf[13], read_buf[14], read_buf[15] );

	printf("FDT: %d\n", u16TagRespFDT + 9);
	#endif // M1_Debug
	//mifare_end_func();

	__exit:
		X_PIOCapture1Deinit();
		X_NFCFiledOff();			

	return ret;
}
//////////////////////////////////////////////////////////////////////////////////////////////
#endif
