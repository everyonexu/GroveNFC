#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

//ISO14443 CRC_A
//00 00, crc=1EA0, first transmit A0
//12 34, crc=CF26, first transmit 26
uint16_t Iso14a_crc16(uint8_t *data, uint16_t len)
{
	uint32_t crc = 0x6363;
    uint8_t i;
    uint8_t bt;

	for(i=0; i<len; i++) {
		bt = data[i];

		bt = bt ^ ((uint16_t)crc);
		bt = bt ^ (bt << 4);

		crc = (crc >> 8) ^ ((((uint32_t)bt) << 8) ^ (((uint32_t)bt) << 3) ^ (((uint32_t)bt) >> 4));
	}

	return (((uint16_t)((crc & 0xFF)) << 8) | ((uint16_t)((crc >> 8) & 0xFF)));
}


//以下测试可以直接在exe之后跟输入数据
int main(int argc, char *argv[]) {

    uint8_t indata[1024], outdata[1024];
    uint16_t len, i;

    if (argc != 17) {
        printf("Invalid syntax. Usage: %s <hex_data1> <hex_data2> ... <hex_data16>\n", argv[0]);

        return 1;
    }

    len = 16;

    for (i=0;i<len;i++)
    {
        sscanf(argv[i+1], "%x", &indata[i]);   
    }

	//第一步，从UID计算出Flash OTP的数据
	
	uint8_t crc_in[18];  //16+2, 每次增加两字节进入计算
	uint8_t crc_out[18];
	uint16_t crc;
	uint8_t key[] = {'T', 'o', 'n', 'y', 'S', 'h', 'a', 'w', 'N', 'F', 'C', 'R', 'E', 'L','A', 'Y'}; 
	
	for(i=0;i<16;i++) crc_in[i] = indata[i]; 
	
	for(i=0;i<8;i++){
		crc_in[16] = key[i*2];
		crc_in[17] = key[i*2 + 1];
		crc = Iso14a_crc16(crc_in, 18);
		//printf("crc: %04x\n", crc);
		crc_out[i*2] = (crc >> 8)&0xFF;
		crc_out[i*2 + 1] = crc&0xFF;
	}
	printf("Flash OTP data output: ");
    for(i=0;i<16;i++)
        printf("%02X ", crc_out[i]);
    printf("\n");
	
	//第二步，从Flash OTP的数据，计算出README.TXT中的加密数据
	uint8_t crc2_in[18];  //16+2, 每次增加两字节进入计算
	uint8_t crc2_out[18];
	uint16_t crc2;
	uint8_t key2[] = {'G', 'r', 'o', 'v', 'e', 'N', 'F', 'C', 'T', 'o', 'n', 'y', 'S', 'h','a', 'w'}; 
	for(i=0;i<16;i++) crc2_in[i] = crc_out[i]; 
	
	for(i=0;i<8;i++){
		crc2_in[16] = key2[i*2];
		crc2_in[17] = key2[i*2 + 1];
		crc2 = Iso14a_crc16(crc2_in, 18);
		//printf("crc2: %04x\n", crc2);
		crc2_out[i*2] = (crc2 >> 8)&0xFF;
		crc2_out[i*2 + 1] = crc2&0xFF;
	}
	printf("Flash OTP crc data output: ");
    for(i=0;i<16;i++)
        printf("%02X ", crc2_out[i]);
    printf("\n");

	printf("Flash OTP crc data output without spaces: ");
	for(i=0;i<16;i++)
        printf("%02X", crc2_out[i]);
    printf("\n");

    /*
    if (argc < 2){
        printf("Invalid syntax.\n");
        return 1;    
    }

    len = argc - 1;

    for (i=0;i<len;i++)
    {
        sscanf(argv[i+1], "%x", &indata[i]);   
    }

    printf("crc16: 0x%04x", Iso15_crc16(indata, len));
    */
    return 0;
}
//////////////////////////////////////////
