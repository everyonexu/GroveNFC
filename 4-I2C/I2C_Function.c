#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"
#include "hardware/clocks.h"
#include "hardware/vreg.h"
#include "hardware/uart.h"
#include "hardware/flash.h"
#include "hardware/adc.h" 
#include "hardware/timer.h"

#include "X_I2c.h"
#include "X_RegPara.h"
#include "I2C_Function.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"

#include "libNFC/ISO14A/X_14443A_HW.h"
#include "libNFC/ISO14B/X_14443B_HW.h"
#include "libNFC/ISO15/X_15693_HW.h"
#include "libNFC/Felica/X_FELICA_HW.h"

#include "2-NFC/Felica/X_FELICA_App.h"
#include "2-NFC/ISO15/X_ISO15_App.h"
#include "2-NFC/ISO14B/X_ISO14B_App.h"
#include "2-NFC/ISO14A/X_ISO14A_App.h"

#include "2-NFC/ISO14A/Mifare/X_Mifare.h"
#include "2-NFC/ISO14A/Mifare/X_Mifare_Sim.h"
#include "2-NFC/ISO14A/Mifare/X_mf1_toolbox.h"

#include "5-PN532Killer/pn532cmd.h"
#include "5-PN532Killer/pn532cmdext.h"
#include "5-PN532Killer/pn532reg.h"
#include "5-PN532Killer/pn532killer.h"

#include "3-LCD/UI_Timer.h"

#include "1-USB/flash.h"
#include "1-USB/X_FAT12.h"
#include <ff.h>


extern void mfkey64_sniff_crack();
extern void mfkey32_sniff_crack();
extern bool staticnested_crack();
extern bool nested_crack();
extern bool darkside_crack();

const uint8_t *flash_target_contents = (const uint8_t *) (XIP_BASE + FLASH_TARGET_OFFSET);

uint32_t gSetWorkMode = 0;  //uart set work mode 
uint32_t gWriteToFile = 0;  //high 16bits -- file, low 16bits -- slot
extern uint16_t u16MfkeyTimerCounter;  //recorde mfkey32&64 time
extern uint16_t u16StaticNestedTimerCounter;  //recorde static_nested time
extern uint16_t u16DarkSideCollectStatus;  //recorde darkside collect status
extern uint16_t u16ScanMf1Status;  //recorde scan mf1 tag status

//////////////////////////////////////////////////////////////////////////////////////////////////////////

///////////////////////////////////////////////////////////////////////////////////////////////////////////

//void __not_in_flash_func(X_FlashWriteTagData)(uint16_t addr)
void X_FlashWriteTagData(uint16_t addr)
{
    printf("write to flash: %04X -- %02X %02X %02X %02X", addr, u8TagSimData[0], u8TagSimData[1], u8TagSimData[2], u8TagSimData[3]);
    //erase one sector -- 4096 bytes, 45-400ms
    flash_range_erase(FLASH_TARGET_OFFSET + addr, FLASH_SECTOR_SIZE);  //4096
    //write data to flash -- Must be a multiple of 256 bytes (one page). 0.4-3ms
    //flash_range_program(FLASH_TARGET_OFFSET + addr, u8TagSimData, FLASH_PAGE_SIZE);  //256
    flash_range_program(FLASH_TARGET_OFFSET + addr, u8TagSimData, FLASH_SECTOR_SIZE);  //4096
}
void X_FlashReadTagData(uint16_t addr)
{
    for (uint16_t i=0;i<FLASH_SECTOR_SIZE;i++)
        u8TagSimData[i] = flash_target_contents[i + addr];
    printf("read from flash: %04X -- %02X %02X %02X %02X\n", addr, u8TagSimData[0], u8TagSimData[1], u8TagSimData[2], u8TagSimData[3]);
    //for (uint16_t i=1;i<0x40;i++)
    //{
    //    printf(" %02X %02X %02X %02X\n", u8TagSimData[i*4 + 0], u8TagSimData[i*4 + 1], u8TagSimData[i*4 + 2], u8TagSimData[i*4 + 3]);
    //}
}

uint8_t u8M1GenType = 0;  //Mifare 1 -- gen1 gen2 gen3 gen4
//////////////////////////////////////////////////////////////////////////////////////////////////////////////
/*function for PN532Killer*/
#define PN532_14A_EN
#ifdef PN532_14A_EN
uint8_t u8CommInListPassiveTarget()
{
    u8M1GenType = 0x00;  //default: Classic
    return (X_RF14443A_GetUid(gISO14A_Uid));
}

uint8_t u8CommInCommunicateThru()
{
    //00 00 FF 04 FC D4 42 E0 50 BA 00
    uint8_t buf[18], Par[18], buffer[18];
    uint8_t len, i, TxLastBits;
    uint16_t crc;
    int16_t recv_len;

    //want to send data length
    len = u8I2cDataBuf[PN532Frame_LEN] - 2;  //
    //ptintf("InCommunicateThru DO: %d\n",len);
    for (i=0; i<len; i++)   buf[i] = u8I2cDataBuf[PN532Frame_DATA0 + i + 1];  //7+i
    for(i=0; i<len; i++)	Par[i] = oddparity(buf[i]);

    //PS-20260205
    crc = crc16_A(buf, len);
	buf[len] = (crc >> 8) & 0xff;
	buf[len+1] = crc & 0xff;
	Par[len] = oddparity(buf[len]);
	Par[len+1] = oddparity(buf[len+1]);

    //if ( (PN532RegCiu[PN53X_REG_CIU_TxMode - PN53X_CACHE_REGISTER_MIN_ADDRESS]&0x80) == 0x00 ){  //Tx Disable CRC
    if ( (PN532RegCiu[PN532Reg(PN53X_REG_CIU_TxMode)]&0x80) == 0x00 ){  //Tx Disable CRC

        if (len == 1)  //40-7bit, magic gen1, PS-20240421
        {
            TxLastBits = (PN532RegCiu[PN532Reg(PN53X_REG_CIU_BitFraming)]&0x07);

            if (TxLastBits)
            {
                if (buf[0] == 0x40) u8M1GenType |= 0x01;

                RF14443A_Reader_SendData(buf, buf, 0, 1, TxLastBits);
                recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);

                if (recv_len == 1) recv_len = -4;  //4bit OK

                //printf("7bit-rx %02d %02d %02d %02x\n",len,TxLastBits,recv_len,buffer[0]);
            }
            else
            {
                if (buf[0] == 0x43) u8M1GenType |= 0x02;

                RF14443A_Reader_SendData(buf, Par, 1, 1, 0);
                recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);

                if (recv_len == 1) recv_len = -4;  //4bit OK

                //printf("8bit-rx %02d %02d %02d %02x\n",len,TxLastBits,recv_len,buffer[0]);
            }

        }
        else
        {
            if((PN532RegCiu[PN532Reg(PN53X_REG_CIU_ManualRCV)]&0x10) == 0x10){  //ParityDisable
                TxLastBits = (PN532RegCiu[PN532Reg(PN53X_REG_CIU_BitFraming)]&0x07);

                RF14443A_Reader_SendData(buf, buf, 0, len, TxLastBits);
                recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);

                PN532RegCiu[PN532Reg(PN53X_REG_CIU_Control)] &= 0xF8;  //RxLastBits[2:0]
                PN532RegCiu[PN532Reg(PN53X_REG_CIU_Control)] |= ((recv_len - 1)%8);  //RxLastBits[2:0]

                //printf("NoPar-rx %02d %02d %02d\n", len, TxLastBits, recv_len);
            }
            else{
                RF14443A_Reader_SendData(buf, Par, 1, len, 0);
                recv_len = RF14443A_Reader_RecvData(buffer, 9, 0, 200);
                //printf("rx %02d %02d\n", len, recv_len);
            }
        }
    }
    else{  //Tx Enable CRC
        //PN532_RFCMD_InListPassiveTarget will fail, if no this action
        RF14443A_Reader_SendData(buf, Par, 1, len+2, 0);
        recv_len = RF14443A_Reader_RecvData(buffer, 8, 0, 200);
        printf("42 E0 50 BA: %d\n",recv_len);

        recv_len = -1;
    }

	//PS-20240210
	//00 44 DE 84 63 0E,    00 19 4A 19 B3 0A,
	//2 examples data from PN532 auth card
    //00--status 4bytes--cleartext Nt 1byte--unkown
    switch(recv_len)
    {
        case -1:  //no ack data,time out
            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = PN532_ERROR_TIMEOUT;  //0x01;
            //printf("InCommunicateThru ERROR_TIMEOUT\n");
            break;
        case -3:  //Parity error
            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = PN532_ERROR_PARITY;  //0x03;
            //printf("InCommunicateThru ERROR_PARITY\n");
            break;
        case -4:  //recv 4bit ok
            u8I2cDataBuf[PN532Frame_LEN] = 4;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status;
            u8I2cDataBuf[PN532Frame_DATA0 + 2] = buffer[0];
            //printf("InCommunicateThru recv-4bit\n");
            break;
        case 0:  //Framing error,at least 1byte data + 2bytes crc
        case 1:
        case 2:
            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = PN532_ERROR_MIFARE_FRAMING;  //0x05;
            //printf("InCommunicateThru ERROR_MIFARE_FRAMING\n");
            break;
        default:
            u8I2cDataBuf[PN532Frame_LEN] = (recv_len) + 2 + 1;  //1--status
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status;
            for(i=0;i<(recv_len);i++)
                u8I2cDataBuf[PN532Frame_DATA0 + 2 + i] = buffer[i];

            //printf("Thru %d\n",recv_len);
            break;
    }
    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
    IOO_BUSY_DESASSERT; 

    return 0;
}

uint8_t u8CommInDataExchangeAuth(uint8_t *CardNo, uint8_t AuthMode, uint64_t known_key, uint8_t block_id)
{
    return (mifare_auth_func(CardNo, AuthMode, known_key, block_id));
}

uint8_t u8CommInDataExchangeRead(uint8_t block_id, uint8_t *read_buf)
{
    return  (mifare_readblock_func(block_id, read_buf));
}

uint8_t u8M1UIDBackdoorRead(uint8_t block_id, uint8_t *read_buf)
{
    uint8_t i, res;
	int16_t recv_len;
	uint16_t crc;

	uint8_t buf[20], recv_buf[20], Par[4];

	buf[0] = 0x30;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

    for(i=0; i<4; i++)
        Par[i] = oddparity(buf[i]);

	RF14443A_Reader_SendData(buf, Par, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(recv_buf, 9, 1, 200);

	if(recv_len == 18){
		crc = crc16_A(recv_buf, 16);
		buf[0] = (crc >> 8)&0xff;
		buf[1] = (crc)&0xff;

		if((recv_buf[16] == buf[0])&&(recv_buf[17] == buf[1])){
			res = 0;
			memcpy(read_buf, recv_buf, 16);
		}
        else res = 1;
	}
    else res = 2;

	return res;
}

uint8_t u8CommInDataExchangeWrite(uint8_t block_id, uint8_t *write_buf)
{
    if (mifare_writeblock_func(block_id, write_buf) == 0)
    {
        mifare_end_func();
        return 0;
    }

    return 1;  //error
}

uint8_t u8M1UIDBackdoorWrite(uint8_t block_id, uint8_t *write_buf)
{
    uint8_t i, res;
	int16_t recv_len,recv_len1;
	uint16_t crc;

	uint8_t buf[20], recv_buf[20], Par[20];


    buf[0] = 0xA0;
	buf[1] = block_id; //block
	crc = crc16_A(buf, 2);
	buf[2] = (crc >> 8) & 0xff;
	buf[3] = crc & 0xff;

	for(i=0; i<4; i++)
        Par[i] = oddparity(buf[i]);

	res = 0;
	RF14443A_Reader_SendData(buf, Par, 1, 4, 0);
	recv_len = RF14443A_Reader_RecvData(recv_buf, 8, 0, 200);

	if(recv_len == 1)
    {
        for (i=0;i<16;i++)
            buf[i] = write_buf[i];
        crc = crc16_A(buf, 16);
        buf[16] = (crc >> 8) & 0xff;
        buf[17] = crc & 0xff;
        for(i=0; i<18; i++)
            Par[i] = oddparity(buf[i]);

        RF14443A_Reader_SendData(buf, Par, 1, 18, 0);
        recv_len1 = RF14443A_Reader_RecvData(recv_buf, 8, 0, 500);  //500*9.44us=4.77ms

        if (recv_len1 == 1) res = 0;
        else res = 2;
    }
    else res = 1;

	return res;
}

#endif

#define PN532_14B_EN
#ifdef PN532_14B_EN

#endif

#define PN532_15_EN
#ifdef PN532_15_EN
int16_t u8CommInListPassiveTarget15693()  //return recv data length
{
    return (X_15693_getuid(gISO15_Uid, 0));
}

// mode, don't care, PS-20260909
// (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
// (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
// (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
// (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
uint8_t u8CommInCommunicateThru15693(uint16_t mode)
{
    //00 00 FF 04 FC D4 42 E0 50 BA 00
    uint8_t buf[20], buffer[20], recv_buf[64];
    uint8_t len, i;
    uint16_t crc;
    int16_t recv_len, data_len;

    //want to send data length
    len = u8I2cDataBuf[PN532Frame_LEN]-2-2;  //2--D4 42, 2-req&type
    printf("InCommunicateThru15693 DO1: %d\n",len);

    for (i=0; i<len; i++)
    {
        buf[i] = u8I2cDataBuf[PN532Frame_DATA0 + i + 3];  //9+i
    }
    if ( (PN532RegCiu[PN532Reg(PN53X_REG_CIU_TxMode)]&0x80) == 0x80 )
    {  //Tx Enable CRC
        crc = crc16_V(buf, len);
        buf[len] = crc&0xFF;
        buf[len+1] = (crc>>8)&0xFF;
        len = len + 2;
    }
    printf("InCommunicateThru15693 DO2: %d\n",len);

    //transmite data
    {
        //type byte-8, byte-5 without frame start code
        if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x00)  //data
        {
            printf("15693 Data\n");
            RF15693_Reader_SendData(buf, len, 0);
        }
        else if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x01)  //SOF
        {
            //resume time slot
            //RF15693_Carrier_On_Delay(10);
            //Send15693_SOF();
        }
        else if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x02)  //EOF
        {
            printf("15693 EOF\n");
            RF15693_Reader_SendEOF(1);
        }

        if (u8I2cDataBuf[PN532Frame_DATA0 + 1] & 0x80) //req-ack
        {
            recv_len = RF15693_Reader_RecvData(recv_buf, 0);  //error -1 -xxx

            if (recv_len)
            {
                if ( (PN532RegCiu[PN532Reg(PN53X_REG_CIU_RxMode)]&0x80) == 0x80 )
                {   //Rx Enable CRC
                    data_len = recv_len - 2;
                }
                else
                {
                    data_len = recv_len;
                }
                printf("InCommunicateThru15693 rx %02d %02d\n", recv_len, data_len);

                u8I2cDataBuf[PN532Frame_LEN] = (data_len) + 2 + 1;  //1--status
                u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

                u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status;

                for(i=0;i<(data_len);i++)
                    u8I2cDataBuf[PN532Frame_DATA0 + 2 + i] = recv_buf[i];
            }
            else
            {
                if (recv_len == -1)  //no SOF
                {
                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = PN532_ERROR_RFPROTO;  //0x0B;
                }
                else  //time out
                {
                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InCommunicateThru+1;

                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = PN532_ERROR_TIMEOUT;  //0x01;
                }
            }
        }
        else  //must include req-ack
        {
            //;
        }

        X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
        IOO_BUSY_DESASSERT;
    }

    return 0;
}

#endif

#define PN532_FELICA_EN
#ifdef PN532_FEILICA_EN

#endif
//////////////////////////////////////////////////////////////////////////////////////////////////////////////
uint16_t u16TagMode = 0;  //record tag mode, remove pio when from tag mode to default mode

void X_AddReaderPIO()
{
    X_NFCFiledOn();
    switch(X_I2cSysReg.RfConfig)
    {
        case (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K):
            RF14443A_Carrier_On_Delay(1000); //2.36ms   //32/fc
            X_PIOCapture1Init();
            printf("Load Reader PIO--14A\n");
            break;
        case (SYS_REG_RFCONFIG_READER_ISO14B_106K|SYS_REG_RFCONFIG_TAG_ISO14443B_106K):
            RF14443B_Carrier_On_Delay(200); //1.88ms    //128/fc
            X_PIOCapture14bInit();
            printf("Load Reader PIO--14B\n");
            break; 
        case (SYS_REG_RFCONFIG_READER_FELICA_212K|SYS_REG_RFCONFIG_TAG_FELICA_212K):
            RFFelica_Carrier_On_Delay(1000); //2.36ms unit -- 32/fc
            X_PIOFelica1Init();
            printf("Load Reader PIO--Felica\n");
            break;
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
            RF15693_Carrier_On_Delay(200); //1.88ms unit -- 128/fc
            X_PIOCapture15Init();
            printf("Load Reader PIO--15\n");
            break;

        default:
            printf("Load Reader PIO--Unkown\n");
            break;
    }    
}
void X_RemoveReaderPIO()
{
    switch(X_I2cSysReg.RfConfig)
    {
        case (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K):
            X_PIOCapture1Deinit();
            printf("Remove Reader PIO--14A\n");
            break;
        case (SYS_REG_RFCONFIG_READER_ISO14B_106K|SYS_REG_RFCONFIG_TAG_ISO14443B_106K):
            X_PIOCapture14bDeinit();
            printf("Remove Reader PIO--14B\n");
            break; 
        case (SYS_REG_RFCONFIG_READER_FELICA_212K|SYS_REG_RFCONFIG_TAG_FELICA_212K):
            X_PIOFelica1Deinit();
            printf("Remove Reader PIO--Felica\n");
            break;
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
            X_PIOCapture15Deinit();
            printf("Remove Reader PIO--15\n");
            break;

        default:
            printf("Remove Unknown PIO--\n");
            break;
    }
    X_NFCFiledOff();
}

void X_RemoveTagPIO()
{
    X_NFCFiledOff();
    X_InitI2cReg();
    
    //remove pio of tag mode//////////////////////////
    switch(u16TagMode)
    {
        case SYS_REG_MODE_TAG_NTAG213:
        case SYS_REG_MODE_TAG_NTAG215:
        case SYS_REG_MODE_TAG_NTAG216:
        case SYS_REG_MODE_TAG_MIFARE1_4B1K:
        case SYS_REG_MODE_TAG_MIFARE1_4B4K:
        case SYS_REG_MODE_TAG_MIFARE1_7B1K:
        case SYS_REG_MODE_TAG_MIFARE1_7B4K:
            X_PIOCapture0filterDeinit();  //remove 14A emulator
            break;

        case SYS_REG_MODE_TAGIT_HF_I_Plus:
        case SYS_REG_MODE_TAG_ISO15:
            X_PIOCapture15filterDeinit();  //remove 15693 emulator
            break;
        case SYS_REG_MODE_TAG_CHINA_II:
            X_NFCSetRef(2048);
            X_PIOCapture14bfilterDeinit();  //remove 14B emulator
            //extern bool u8ISO14BTagEnable;
            //u8ISO14BTagEnable = false;
            break;
        default:
            break;
    }
    ///////////////////////////////////////////////////

    /////////trigger core0 write to file -- maybe there's no need to do
    /////////remove it, PS-20260913
    //if (bTagDataWrite)
    //{
    //    gWriteToFile = (uint32_t)(u16TagMode<<16) + (u16CurrentSim-1);
    //    bTagDataWrite = false;       
    //}
    //////////////////////////////////////////////////

    u16TagMode = 0;

    if(u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGON){  //Tag-on sniff mode
        X_PIOCapture1Deinit();  //remove Capture Tag responce data   
    }
    u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
    //////////////////////////////////////////////////
    printf("Set to default mode\n");    
}

void X_HandlePN532(uint16_t swaplen)
{
    uint32_t FileSize;
    FRESULT res;

    uint8_t i, buf[64];
    uint16_t len = u8I2cDataBuf[PN532Frame_LEN];

    switch(u8I2cDataBuf[PN532Frame_DATA0])
    {
        case PN532_MISCCMD_SAMConfiguration:  //00 00 FF 03 FD D4 14 01 17 00
        {
            printf("PN532_MISCCMD_SAMConfiguration\n");
            X_InitPN532Reg();
            X_InitI2cReg();

            //turn on RF?
            X_NFCFiledOn();

            u8I2cDataBuf[PN532Frame_LEN] = 0x02;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_SAMConfiguration+1;  
            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;         
        }
        break;

        case PN532_MISCCMD_Diagnose:   //00 00 FF 09 F7 D4 00 00 6C 69 62 6E 66 63 BE 00
        {
            switch(u8I2cDataBuf[PN532Frame_DATA0 + 1])
            {
                case 0x00:  //Communication Line Test   00 00 FF 09 F7 D5 01 00 6C 69 62 6E 66 63 BC 00
                    printf("Communication Line Test\n");
                    //u8I2cDataBuf[PN532Frame_LEN] ;  //not change
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //length from this field
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_Diagnose+1;

                    //the others not change
                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;

                    break;
                case 0x01:  //ROM Test
                case 0x02:  //RAM Test
                case 0x04:  //Polling Test to Target
                case 0x05:  //Echo Back Test
                case 0x06:  //Attention Request Test or ISO/IEC14443-4 card presence detection
                case 0x07:  //Self Antenna Test
                default:
                    X_I2cSysReg.RxLen = 0;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                    break;
            }            
        }
        break;

        case PN532_MISCCMD_GetFirmwareVersion:  //00 00 FF 02 FE D4 02 2A 00
        {
            printf("GetFirmwareVersion");  //00 00 FF 06 FA D5 03 32 01 06 07 E8 00

            u8I2cDataBuf[PN532Frame_LEN]  = 0x06;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_GetFirmwareVersion+1;
            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x32;  //Version of the IC. For PN532, the contain of this byte is 0x32
            u8I2cDataBuf[PN532Frame_DATA0 + 2] = 0x01;  //Version of the firmware
            u8I2cDataBuf[PN532Frame_DATA0 + 3] = 0x06;  //Revision of the firmware
            u8I2cDataBuf[PN532Frame_DATA0 + 4] = 0x07;  //indicates which are the functionalities supported by the firmware

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;    
        }
        break;

        case PN532_MISCCMD_SetParameters:  //00 00 FF 03 FD D4 12 14 06 00
        {
            printf("SetParameters\n");  //00 00 FF 02 FE D5 13 18 00
            //Parameters must be saved, PS-20240204
            u8I2cDataBuf[PN532Frame_LEN] = 0x02;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_SetParameters+1;

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;
        }
        break;

        case PN532_MISCCMD_ReadRegister:  //00 00 FF 0C F4 D4 06 63 02 63 03 63 0D 63 38 63 3D B0 00
        {
            //printf("ReadRegister, %02d\n",len);  //00 00 FF 07 F9 D5 07 00 00 00 00 00 24 00
            //SFR registers, 0xFF +
            //XRAM memory mapped registers, ADRH + ADRL
            //input: D4 06 ADR1H ADR1L … ADRnH ADRnL
            //output: D5 07 VAL1 … VALn
            u8I2cDataBuf[PN532Frame_LEN] = (len-2)/2 + 2;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadRegister+1;

            //fill with register value, (len-2)/2 registers
            for (i=0;i<(len-2)/2;i++)
            {
                //u8ArrayUartTransBuf[i+7] = PN532RegCiu[u8ArrayUartRecvBuf[7+i*2]*256 + u8ArrayUartRecvBuf[8+i*2] - PN53X_CACHE_REGISTER_MIN_ADDRESS];
                buf[i] = PN532RegCiu[PN532Reg(u8I2cDataBuf[4+i*2]*256 + u8I2cDataBuf[5+i*2])];
            }
            memcpy(&u8I2cDataBuf[PN532Frame_DATA0+1], buf, (len-2)/2);

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;   
        }
        break;

        case PN532_MISCCMD_WriteRegister:  //00 00 FF 08 F8 D4 08 63 02 80 63 03 80 59 00
        {
            //printf("WriteRegister\n");  //00 00 FF 02 FE D5 09 22 00
            //Register value must be saved, PS-20240204
            //input: D4 08 ADR1H ADR1L VAL1 … ADRnH ADRnL VALn
            //output: D5 09
            //fill with register value, (len-2)/3 registers
            for (i=0;i<(len-2)/3;i++)
            {
                //PN532RegCiu[u8ArrayUartRecvBuf[7+i*3]*256 + u8ArrayUartRecvBuf[8+i*3] - PN53X_CACHE_REGISTER_MIN_ADDRESS] = u8ArrayUartRecvBuf[i*3+9] ;
                PN532RegCiu[PN532Reg(u8I2cDataBuf[4+i*3]*256 + u8I2cDataBuf[5+i*3])] = u8I2cDataBuf[6+i*3] ;
            }

            u8I2cDataBuf[PN532Frame_LEN] = 2;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_WriteRegister+1;

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;  
        }
        break;

        case PN532_RFCMD_InRelease:  //00 00 FF 03 FD D4 52 00 DA 00
        {
            printf("InRelease\n");  //00 00 FF 03 FD D5 53 00 D8 00
            //u8M1Type = 0x00;
            //Action: Send RLS_REQ HALT or DESELECT, PS-20240204
            //then return status
            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InRelease+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;//Status is a byte indicating if the process has been terminated successfully or not

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;     
        }
        break;

        case PN532_RFCMD_RFConfiguration:  //00 00 FF 04 FC D4 32 01 00 F9 00
        {
            //printf("RFConfiguration\n");  //00 00 FF 02 FE D5 33 F8 00
            switch(u8I2cDataBuf[PN532Frame_DATA0 + 1])
            {
                case 0x01:  //RF field (1 byte)
                    //Action RF Config, PS-20240204
                    //then return OK
                    if (u8I2cDataBuf[PN532Frame_DATA0 + 2] &0x01)   X_NFCFiledOn();  //Only 13.56MHz output, not as function name, PS-20240502
                    else    X_NFCFiledOff();
                    //X_InitPN532Reg();  //move to PN532_MISCCMD_SAMConfiguration, PS-20240502
                    break;
                case 0x02:  //Various timings (3 bytes)
                    break;
                case 0x04:  //MaxRtyCOM (1 byte)
                    break;
                case 0x05:  //MaxRetries (3 bytes)
                    //u8ArrayUartRecvBuf[8]//MxRtyATR
                    //u8ArrayUartRecvBuf[9]//MxRtyPSL
                    //u8ArrayUartRecvBuf[10]//MxRtyPassiveActivation  InListPassiveTarget
                    break;
                case 0x0A:  //Analog settings for the baudrate 106 kbps type A (11 bytes)
                    break;
                case 0x0B:  //Analog settings for the baudrate 212/424 kbps (8 bytes)
                    break;
                case 0x0C:  //Analog settings for the type B (3 bytes)
                    break;
                case 0x0D:  //Analog settings for baudrates 212/424 and 848 kbps with ISO/IEC14443-4 protocol (9 bytes)
                    break;
                case 0x0E:  //15693, PS-20240720
                    break;
                case 0x0F:  //125K, PS-20240720
                    //if (u8ArrayUartRecvBuf[8] == 0x00)
                    break;
                default:
                    break;
            }

            u8I2cDataBuf[PN532Frame_LEN] = 2;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_RFConfiguration+1;

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;
        }
        break;

        case PN532_MISCCMD_PowerDown:  //00 00 FF 03 FD D4 16 F0 26 00
        {
            printf("PowerDown\n"); //00 00 FF 03 FD D5 17 00 14 00
            //intput: D4 16 WakeUpEnable [ GenerateIRQ ]
                //WakeUpEnable parameter: I2C GPIO SPI HSU RFLevelDetector RFU INT1 INT0
            //output: D5 17 Status
                //Status: Status indicates if the command is accepted or not
            X_RemoveReaderPIO();

            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_PowerDown+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status

            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;
        }
        break;

        case PN532_RFCMD_InListPassiveTarget:  //00 00 FF 04 FC D4 4A 01 00 E1 00
        {
            /*
            //input: D4 4A MaxTg BrTy [InitiatorData[ ]]
            //PN532Killer will support:
            //MaxTg--01,
            //Brty--0x00:106 kbps type A (ISO/IEC14443 Type A),
            //    --0x01:212 kbps (FeliCa polling),
            //    --0x02:424 kbps (FeliCa polling),
            //    --0x03:106 kbps type B (ISO/IEC14443-3B)
            //    --0x04:106 kbps Innovision Jewel tag.
            //    --0x05:26.48kbps 15693
            //    --0x06:LF 125KHz
            //InitiatorData[ ]
            //    --106 kbps type A: [CT] UID
            //    --106 kbps type B: AFI(1 byte) [Polling Method]
            //output:
            //D5 4B NbTg [TargetData1[ ]] [TargetData2[ ]]
            //TargetData[ ]
            //    --106 kbps Type A: Tg SENS_RES(2 bytes) SEL_RES (1 byte) NFCIDLength(1 byte) NFCID1[](NFCIDLength bytes) [ATS[]](ATSLength bytes)
            //    --106 kbps Type B: Tg ATQB Response(12 bytes) ATTRIB_RESLength(1 byte) ATTRIB_RES[](ATTRIB_RESLength)
            */
            //printf("InListPassiveTarget: %02x\n", u8I2cDataBuf[PN532Frame_DATA0 + 2]);  //00 00 FF 0C F4 D5 4B 01 01 00 04 08 04 2D 21 12 4F 1F 00
            if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x00)
            {
                X_I2cSysReg.RfConfig = (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K);
                X_PIOCapture1Init();

                if (u8I2cDataBuf[PN532Frame_LEN] == 0x04)  //exclude UID
                {
                    //Action: reqa-0004,selall-uid,seluid-08
                    if (u8CommInListPassiveTarget() == 0)  //read uid is ok
                    {
                        if (gISO14A_Uid[0] != 0x88)  //4B
                        {
                            u8I2cDataBuf[PN532Frame_LEN] = 0x0C;
                            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InListPassiveTarget+1;

                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //NbTg, PN532Killer ONLY support 1 tag

                            //TargetData[ ]
                            u8I2cDataBuf[PN532Frame_DATA0 + 2] = 0x01;  //Tg
                            u8I2cDataBuf[PN532Frame_DATA0 + 3] = gISO14A_Atqa[0];//0x00;  //SENS_RES MSB,ATQA
                            u8I2cDataBuf[PN532Frame_DATA0 + 4] = gISO14A_Atqa[1];//0x04;  //SENS_RES LSB
                            u8I2cDataBuf[PN532Frame_DATA0 + 5] = gISO14A_Sak;//0x08;  //SEL_RES,SAK
                            u8I2cDataBuf[PN532Frame_DATA0 + 6] = 4;  //UID length
                            u8I2cDataBuf[PN532Frame_DATA0 + 7] = gISO14A_Uid[0];
                            u8I2cDataBuf[PN532Frame_DATA0 + 8] = gISO14A_Uid[1];
                            u8I2cDataBuf[PN532Frame_DATA0 + 9] = gISO14A_Uid[2];
                            u8I2cDataBuf[PN532Frame_DATA0 +10] = gISO14A_Uid[3];    
                        }
                        else  //7B
                        {
                            u8I2cDataBuf[PN532Frame_LEN] = 0x0C + 3;
                            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                            u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InListPassiveTarget+1;

                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //NbTg, PN532Killer ONLY support 1 tag

                            //TargetData[ ]
                            u8I2cDataBuf[PN532Frame_DATA0 + 2] = 0x01;  //Tg
                            u8I2cDataBuf[PN532Frame_DATA0 + 3] = gISO14A_Atqa[0];//0x00;  //SENS_RES MSB,ATQA
                            u8I2cDataBuf[PN532Frame_DATA0 + 4] = gISO14A_Atqa[1];//0x04;  //SENS_RES LSB
                            u8I2cDataBuf[PN532Frame_DATA0 + 5] = gISO14A_Sak;//0x08;  //SEL_RES,SAK
                            u8I2cDataBuf[PN532Frame_DATA0 + 6] = 7;  //UID length
                            u8I2cDataBuf[PN532Frame_DATA0 + 7] = gISO14A_Uid[1];
                            u8I2cDataBuf[PN532Frame_DATA0 + 8] = gISO14A_Uid[2];
                            u8I2cDataBuf[PN532Frame_DATA0 + 9] = gISO14A_Uid[3];
                            u8I2cDataBuf[PN532Frame_DATA0 +10] = gISO14A_Uid[5];
                            u8I2cDataBuf[PN532Frame_DATA0 +11] = gISO14A_Uid[6];
                            u8I2cDataBuf[PN532Frame_DATA0 +12] = gISO14A_Uid[7];
                            u8I2cDataBuf[PN532Frame_DATA0 +13] = gISO14A_Uid[8];    
                        }
                    }
                    else
                    {
                        u8I2cDataBuf[PN532Frame_LEN] = 0x03;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InListPassiveTarget+1;

                        u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //NbTg, PN532Killer ONLY support 1 tag    
                    }

                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                }
                if (u8I2cDataBuf[PN532Frame_LEN] == 0x08)  //include UID(4 bytes)
                {
                    //Action: seluid-08, quick select -- PS-20260909

                }
            }
            if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x03)
            {
                //Action:
            }
            if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x05)  //15693
            {
                //Action:
                X_I2cSysReg.RfConfig = (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK);
                X_PIOCapture15Init();

                if (u8CommInListPassiveTarget15693() == 8)  //recv 8 bytes uid
                {
                        u8I2cDataBuf[PN532Frame_LEN] = 0x0C;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InListPassiveTarget+1;

                        u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //NbTg, PN532Killer ONLY support 1 tag

                        //TargetData[ ]
                        u8I2cDataBuf[PN532Frame_DATA0 + 2] = 0x01;  //Tg
                        u8I2cDataBuf[PN532Frame_DATA0 + 3] = gISO15_Uid[7];
                        u8I2cDataBuf[PN532Frame_DATA0 + 4] = gISO15_Uid[6];
                        u8I2cDataBuf[PN532Frame_DATA0 + 5] = gISO15_Uid[5];
                        u8I2cDataBuf[PN532Frame_DATA0 + 6] = gISO15_Uid[4];
                        u8I2cDataBuf[PN532Frame_DATA0 + 7] = gISO15_Uid[3];
                        u8I2cDataBuf[PN532Frame_DATA0 + 8] = gISO15_Uid[2];
                        u8I2cDataBuf[PN532Frame_DATA0 + 9] = gISO15_Uid[1];
                        u8I2cDataBuf[PN532Frame_DATA0 +10] = gISO15_Uid[0];  //E0       
                }
                else
                {
                    u8I2cDataBuf[PN532Frame_LEN] = 0x03;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InListPassiveTarget+1;

                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //NbTg, PN532Killer ONLY support 1 tag    
                }

                X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                IOO_BUSY_DESASSERT;
            }
            if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x06)  //00 00 FF 04 FC D4 4A 01 06 DB 00
            {
                //Action:

            }

        }
        break;

        case PN532_RFCMD_InCommunicateThru:  //00 00 FF 04 FC D4 42 E0 50 BA 00
        {
            printf("InCommunicateThru\n");  //00 00 FF 03 FD D5 43 02 E6 00  -- 02:CRC error
            //This command is used to support basic data exchanges between the PN532 and target.
            //input: D4 42 [DataOut[ ]]
            //output: D5 43 Status [DataIn[ ]]
            //E0 50, this command that I dont konw, PS-20240205
            switch(X_I2cSysReg.RfConfig)
            {
                case (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K):
                    u8CommInCommunicateThru();
                    break;
                case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
                    u8CommInCommunicateThru15693(SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK);
                    break;
                default:
                    break;
            }
        }
        break;

        case PN532_RFCMD_InDataExchange:  //00 00 FF 0F F1 D4 40 01 60 03 FF FF FF FF FF FF 2D 21 12 4F DF 00
        {
            printf("PN532_RFCMD_InDataExchange\n");
            switch(X_I2cSysReg.RfConfig)
            {
                case (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K):
                {
                    //This command is used to support protocol data exchanges between the PN532 as initiator and a target.
                    //mifare 1, PS-20240207
                    uint8_t MIFARE1_UID[4], MIFARE1_READ_BUFFER[18], MIFARE1_WRITE_BUFFER[18];
                    uint64_t u64hostkey;
                    uint8_t u8M1Block;
                    uint8_t u8M1Auth;

                    switch(u8I2cDataBuf[PN532Frame_DATA0 + 2])
                    {
                        case MIFARE1_AUTH_KEYA:
                        case MIFARE1_AUTH_KEYB:
                        {
                            printf("Ex--auth\n");
                            if (u8CommInListPassiveTarget() == 0)  //restart wupa-selall-seluid
                            {
                                //UID
                                MIFARE1_UID[0] = u8I2cDataBuf[PN532Frame_DATA0 +10];
                                MIFARE1_UID[1] = u8I2cDataBuf[PN532Frame_DATA0 +11];
                                MIFARE1_UID[2] = u8I2cDataBuf[PN532Frame_DATA0 +12];
                                MIFARE1_UID[3] = u8I2cDataBuf[PN532Frame_DATA0 +13];

                                //key
                                u64hostkey = 0;
                                for (i=0;i<6;i++)
                                {
                                    u64hostkey = u64hostkey<<8;
                                    u64hostkey |= u8I2cDataBuf[PN532Frame_DATA0 + 4 + i];
                                }
                                
                                //Block
                                u8M1Block = u8I2cDataBuf[PN532Frame_DATA0 + 3];

                                //AuthMode
                                u8M1Auth = u8I2cDataBuf[PN532Frame_DATA0 + 2];

                                if (u8CommInDataExchangeAuth(MIFARE1_UID, u8M1Auth, u64hostkey, u8M1Block) == 0)  //00 00 FF 03 FD D5 41 00 EA 00
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status
                                }
                                else  //Mifare: Authentication error -- 0x14
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x14;  //status
                                }
                            }
                            else
                            {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status
                            }

                            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                            IOO_BUSY_DESASSERT;     
                        }
                        break;

                        case MIFARE1_READ:
                        {
                            //Block
                            u8M1Block = u8I2cDataBuf[PN532Frame_DATA0 + 3];

                            if (u8M1GenType == 0x03)  //gen1 backdoor read
                            {
                                printf("Gen1--read\n");
                                if (u8M1UIDBackdoorRead(u8M1Block, MIFARE1_READ_BUFFER) == 0)
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 0x13;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status
                                    for(i=0;i<16;i++)
                                    {
                                        u8I2cDataBuf[PN532Frame_DATA0 + 2 + i] = MIFARE1_READ_BUFFER[i];
                                    } 
                                }
                                else
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status
                                }
                            }
                            else
                            {
                                printf("Ex--read\n");
                                if (u8CommInDataExchangeRead(u8M1Block, MIFARE1_READ_BUFFER) == 0)
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 0x13;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status
                                    for(i=0;i<16;i++)
                                    {
                                        u8I2cDataBuf[PN532Frame_DATA0 + 2 + i] = MIFARE1_READ_BUFFER[i];
                                    }   
                                }
                                else
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status
                                }
                            }    
                        
                            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                            IOO_BUSY_DESASSERT; 
                        }
                        break;


                        case MIFARE1_WRITE:
                        {
                            u8M1Block = u8I2cDataBuf[PN532Frame_DATA0 + 3];

                            for(i=0;i<16;i++)
                            {
                                MIFARE1_WRITE_BUFFER[i] = u8I2cDataBuf[PN532Frame_DATA0 + 4 + i];
                            }

                            if (u8M1GenType == 0x03)  //gen1 backdoor write
                            {
                                printf("Gen1--write\n");
                                if (u8M1UIDBackdoorWrite(u8M1Block, MIFARE1_WRITE_BUFFER) == 0)
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status    
                                }
                                else
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status 
                                }
                            }
                            else
                            {
                                printf("Ex--write\n");
                                if (u8CommInDataExchangeWrite(u8M1Block, MIFARE1_WRITE_BUFFER) == 0)
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status    
                                }
                                else
                                {
                                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                    u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status 
                                }
                            }
                            
                            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                            IOO_BUSY_DESASSERT;
                        }
                        break;

                        //Block
                        default:  //dont support other command, PS-20240207
                        break;
                    }

                }
                break;

                case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
                {
                    uint8_t u8ISO15Block;

                    u8ISO15Block = u8I2cDataBuf[PN532Frame_DATA0 + 3];//byte-9
                    //15693, PS-20240207
                    switch(u8I2cDataBuf[PN532Frame_DATA0 + 2])//byte-8
                    {
                        case ISO15693_READBLOCK:
                        {
                            printf("15693--read\n");
                            if (X_15693_readsingleblock(gISO15_Uid, u8ISO15Block, buf, 0) == 7)
                            {
                                u8I2cDataBuf[PN532Frame_LEN] = 0x07;
                                u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status
                                for(i=0;i<4;i++)
                                {
                                    u8I2cDataBuf[PN532Frame_DATA0 + 2 + i] = buf[i];
                                }   
                            }
                            else
                            {
                                u8I2cDataBuf[PN532Frame_LEN] = 0x03;
                                u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status
                            }    
                        }
                        break;

                        case ISO15693_WRITEBLOCK:
                        {
                            printf("15693--write\n");
                            buf[0] = u8I2cDataBuf[PN532Frame_DATA0 + 4];  //byte-10
                            buf[1] = u8I2cDataBuf[PN532Frame_DATA0 + 5];
                            buf[2] = u8I2cDataBuf[PN532Frame_DATA0 + 6];
                            buf[3] = u8I2cDataBuf[PN532Frame_DATA0 + 7];

                            if (X_15693_writesingleblock(gISO15_Uid, u8ISO15Block, buf, 0) == 3)
                            {
                                u8I2cDataBuf[PN532Frame_LEN] = 0x03;
                                u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;  //status    
                            }
                            else
                            {
                                u8I2cDataBuf[PN532Frame_LEN] = 0x03;
                                u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                                u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
                                u8I2cDataBuf[PN532Frame_DATA0] = PN532_RFCMD_InDataExchange+1;

                                u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x01;  //status
                            }
                        }
                        break;

                        default:
                        break;
                    }
                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT; 
                }   
                break;

                default:
                break;
            }                   
        }    
        break;    

        case PN532_MISCCMD_UartSetWorkMode:
        {
            gSetWorkMode = UARTSETWORKMODE_FLAG | (u8I2cDataBuf[PN532Frame_DATA0 + 1]<<16) | (u8I2cDataBuf[PN532Frame_DATA0 + 2]<<8) | u8I2cDataBuf[PN532Frame_DATA0 + 3];
            printf("PN532_MISCCMD_UartSetWorkMode: %08X\n", gSetWorkMode);
            u8I2cDataBuf[PN532Frame_LEN] = 3;
            u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
            u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;
            u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_UartSetWorkMode+1;

            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x00;//Status is a byte indicating if the process has been terminated successfully or not
                        
            X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;            
        }
        break;

        case PN532_MISCCMD_ReadSniffData:
        {
            switch(u8I2cDataBuf[PN532Frame_DATA0 + 1])  //byte-7
            {
                uint32_t FileSize;
                case 0x01:  //14443A
                    if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x01)  //Tag_on
                    {
                        printf("ReadSniffData Tag_on\n");
                        //read data
                        read_file_part(FAT12_FileName_SNIFFOFF, 1024, sizeof(ar_nr_all), ar_nr_all, &FileSize);

                        u8I2cDataBuf[PN532Frame_LEN] = sizeof(ar_nr_all) + 2 + 2;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadSniffData+1;  //2

                        //PN532Frame_DATA0 + 1, PN532Frame_DATA0 + 2, not change

                        memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 3], ar_nr_all , sizeof(ar_nr_all));  //data

                    }
                    if (u8I2cDataBuf[PN532Frame_DATA0 + 2] == 0x00)  //Tag_off
                    {
                        printf("ReadSniffData Tag_off\n");
                        //read data
                        read_file_part(FAT12_FileName_SNIFFOFF, 1024 + sizeof(ar_nr_all), sizeof(ar_nr_resp), ar_nr_resp, &FileSize);

                        u8I2cDataBuf[PN532Frame_LEN] = sizeof(ar_nr_resp) + 2 + 2;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadSniffData+1;  //2

                        //PN532Frame_DATA0 + 1, PN532Frame_DATA0 + 2, not change

                        memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 3], ar_nr_resp, sizeof(ar_nr_resp));  //data    
                    }

                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                    break;

                default:
                    break;
            }
                
        }
        break;
        
        case PN532_MISCCMD_ReadEmulator:
        {
            switch(u8I2cDataBuf[PN532Frame_DATA0 + 1])  //byte-7
            {
                case 0x00:  //get slot type
                {
                    switch(u8I2cDataBuf[PN532Frame_DATA0 + 2])  //byte-8
                    {
                        //Mifare1
                        case 0x00:
                        case 0x01:
                        case 0x02:
                        case 0x03:
                        case 0x04:
                        case 0x05:
                        case 0x06:
                        case 0x07:
                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x11;  //M1-4B1K – 11
                            break;
                        //Ntag
                        case 34:
                        case 35:
                        case 36:
                        case 37:
                        case 38:
                        case 39:
                        case 40:
                        case 41:
                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x02;  //Ntag215
                            break;
                        //15693
                        case 26:
                        case 27:
                        case 28:
                        case 29:
                        case 30:
                        case 31:
                        case 32:
                        case 33:
                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0x81;  //15693
                            break;
                        //EM4100
                        case 18:
                        case 19:
                        case 20:
                        case 21:
                        case 22:
                        case 23:
                        case 24:
                        case 25:
                            u8I2cDataBuf[PN532Frame_DATA0 + 1] = 0xFF;  //EM4100-reserved
                            break;

                    }
                    u8I2cDataBuf[PN532Frame_LEN] = 3;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;

                }
                break;

                case 0x01://Mifare1
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //pre-read
                    {
                        //read file
                        printf("ReadEmulator MF1_4B1K\n");
                        res = read_file_part(FAT12_FileName_MF1_4B1K, u8I2cDataBuf[PN532Frame_DATA0 + 1]*1024, 1024, u8TagSimData, &FileSize);

                        u8I2cDataBuf[PN532Frame_LEN] = 7;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        if (res != FR_OK)   u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_PARAMETER;  //status
                        else    u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status                           
                    }
                    else
                    {
                        printf("ReadEmulator MF1_4B1K block\n");

                        u8I2cDataBuf[PN532Frame_LEN] = 6+16;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[u8I2cDataBuf[PN532Frame_DATA0 + 3]*64 + u8I2cDataBuf[PN532Frame_DATA0 + 4]*16], 16);  //data    
                    }
                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                break;

                case 0x02://Ntag 34-41
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //pre-read
                    {
                        //read file
                        printf("ReadEmulator NTAG21X\n");
                        res = read_file_part(FAT12_FileName_NTAG21X, (u8I2cDataBuf[PN532Frame_DATA0 + 1]-34)*1024, 1024, u8TagSimData, &FileSize);

                        u8I2cDataBuf[PN532Frame_LEN] = 7;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        if (res != FR_OK)   u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_PARAMETER;  //status
                        else    u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status                           
                    }
                    else
                    {
                        printf("ReadEmulator NTAG21X block\n");

                        u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[u8I2cDataBuf[PN532Frame_DATA0 + 4]*4], 4);  //data
                    }
                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                break;

                case 0x03://15693 26-33
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //pre-read
                    {
                        //read file
                        printf("ReadEmulator ISO15\n");
                        res = read_file_part(FAT12_FileName_ISO15, (u8I2cDataBuf[PN532Frame_DATA0 + 1]-26)*1024, 1024, u8TagSimData, &FileSize);

                        u8I2cDataBuf[PN532Frame_LEN] = 7;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        if (res != FR_OK)   u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_PARAMETER;  //status
                        else    u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status                           
                    }
                    else
                    {
                        //UID--8bytes
                        //Resv-EAS-AFI-DSFID--4bytes
                        //write protect--4bytes
                        //(u8ArrayUartRecvBuf[3]-6), block include data, 4 or 8 bytes
                        switch(u8I2cDataBuf[PN532Frame_DATA0 + 3])  //byte-9
                        {
                            case 0xFE://UID--8bytes
                                u8I2cDataBuf[PN532Frame_LEN] = 6+8;
                                memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[0], 8);  //data
                                break;
                            case 0xFC://Resv-EAS-AFI-DSFID--4bytes
                                u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                                memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[8], 4);  //data
                                break;
                            case 0xFB://write protect--4bytes
                                u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                                memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[12], 4);  //data
                                break;
                            
                            //此处考虑写入Blockcount-1 Size-1 IC Refrence Resv(前三字节XOR)
                            
                            case 0xFA://--4bytes
                                u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                                //memcpy(&u8ArrayUartTransBuf[11], &Mifare1_Sim_Data[12], 4);  //data
                                break;

                            default:
                                u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                                memcpy(&u8I2cDataBuf[PN532Frame_DATA0 + 5], &u8TagSimData[16 + u8I2cDataBuf[PN532Frame_DATA0 + 5]*4], 4);  //data
                                break;
                        }

                        printf("ReadEmulator ISO15 block\n");

                        u8I2cDataBuf[PN532Frame_LEN] = 6+4;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4    
                    }
                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT; 
                break;                       
            }
        }
        break;
        
        case PN532_MISCCMD_WriteEmulator:
        {
            switch(u8I2cDataBuf[PN532Frame_DATA0 + 1])  //byte-7
            {
                case 0x01://Mifare1
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //write
                    {
                        printf("WriteEmulator MF1_4B1K %d\n", u8I2cDataBuf[PN532Frame_DATA0 + 2]);

                        gWriteToFile = (uint32_t)((SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K)<<16) + u8I2cDataBuf[PN532Frame_DATA0 + 2];  //index byte-8   
                    }
                    else
                    {
                        printf("WriteEmulator MFC1_4B1K block\n");

                        memcpy(&u8TagSimData[u8I2cDataBuf[PN532Frame_DATA0 + 3]*64 + u8I2cDataBuf[PN532Frame_DATA0 + 4]*16], &u8I2cDataBuf[PN532Frame_DATA0 + 5], 16);  //data
                        
                    }
                    u8I2cDataBuf[PN532Frame_LEN] = 7;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                    //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                    u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status  

                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                    break;

                case 0x02://ntag 34-41
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //write
                    {
                        printf("WriteNTAG: %d\n", u8I2cDataBuf[PN532Frame_DATA0 + 2]);
                        
                        gWriteToFile = (uint32_t)((SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X)<<16) + u8I2cDataBuf[PN532Frame_DATA0 + 2] - 34;  //index byte-8
                    }
                    else
                    {
                        printf("WriteNtag Block\n");

                        memcpy(&u8TagSimData[u8I2cDataBuf[PN532Frame_DATA0 + 4]*(u8I2cDataBuf[PN532Frame_LEN]-6) + 16], &u8I2cDataBuf[PN532Frame_DATA0 + 5], (u8I2cDataBuf[PN532Frame_LEN]-6));  //data    
                    }
                    u8I2cDataBuf[PN532Frame_LEN] = 7;
                    u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                    u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                    u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                    //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                    u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status  

                    X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                    IOO_BUSY_DESASSERT;
                    break;

                case 0x03://15693 26-33
                    if ((u8I2cDataBuf[PN532Frame_DATA0 + 3]==0xFF)&&(u8I2cDataBuf[PN532Frame_DATA0 + 4]==0xFF))  //write
                    {
                        printf("WriteISO15693: %d\n", u8I2cDataBuf[PN532Frame_DATA0 + 2]);

                        gWriteToFile = (uint32_t)((SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_ISO15)<<16) + u8I2cDataBuf[PN532Frame_DATA0 + 2] - 26;  //index byte-8
                    }
                    else
                    {
                        printf("WriteISO15693 Block\n");
                        //UID--8bytes
                        //Resv-EAS-AFI-DSFID--4bytes
                        //write protect--4bytes
                        //(u8ArrayUartRecvBuf[3]-6), block include data, 4 or 8 bytes
                        switch(u8I2cDataBuf[PN532Frame_DATA0 + 3])
                        {
                            case 0xFE://UID--8bytes
                                memcpy(&u8TagSimData[u8I2cDataBuf[PN532Frame_DATA0 + 4]*(u8I2cDataBuf[PN532Frame_LEN]-6)], &u8I2cDataBuf[PN532Frame_DATA0 + 5], (u8I2cDataBuf[PN532Frame_LEN]-6));  //data
                                break;
                            case 0xFC://Resv-EAS-AFI-DSFID--4bytes
                                memcpy(&u8TagSimData[8 + u8I2cDataBuf[PN532Frame_DATA0 + 4]*(u8I2cDataBuf[PN532Frame_LEN]-6)], &u8I2cDataBuf[PN532Frame_DATA0 + 5], (u8I2cDataBuf[PN532Frame_LEN]-6));  //data
                                break;
                            case 0xFB://write protect--4bytes
                                memcpy(&u8TagSimData[12 + u8I2cDataBuf[PN532Frame_DATA0 + 4]*(u8I2cDataBuf[PN532Frame_LEN]-6)], &u8I2cDataBuf[PN532Frame_DATA0 + 5], (u8I2cDataBuf[PN532Frame_LEN]-6));  //data
                                break;
                            default:
                                memcpy(&u8TagSimData[16 + u8I2cDataBuf[PN532Frame_DATA0 + 4]*(u8I2cDataBuf[PN532Frame_LEN]-6)], &u8I2cDataBuf[PN532Frame_DATA0 + 5], (u8I2cDataBuf[PN532Frame_LEN]-6));  //data
                                break;
                        }

                        u8I2cDataBuf[PN532Frame_LEN] = 7;
                        u8I2cDataBuf[PN532Frame_LCS] = 0x100 - u8I2cDataBuf[PN532Frame_LEN];
                        u8I2cDataBuf[PN532Frame_TFI] = PN532_FRAME_PN532TOHOST;  //1
                        u8I2cDataBuf[PN532Frame_DATA0] = PN532_MISCCMD_ReadEmulator+1;  //2

                        //PN532Frame_DATA0 + 1  --  PN532Frame_DATA0 + 4

                        u8I2cDataBuf[PN532Frame_DATA0 + 5] = PN532_ERROR_NONE;  //status  

                        X_I2cSysReg.RxLen = u8I2cDataBuf[PN532Frame_LEN] + 2;;
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
                        IOO_BUSY_DESASSERT;    
                    }
                    break;

                case 0x04://EM4100 uid

                    break;

                default:
                    break;
            }
        }       
        break;

        default:
            X_I2cSysReg.RxLen = 0;
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_PN532_DONE;
            IOO_BUSY_DESASSERT;
        break;

    }//switch(u8I2cDataBuf[PN532Frame_DATA0])
}

//run in core1
void X_HandleI2c(uint32_t swap)
{
    uint16_t regDataLen = swap & 0xFFFF;
    uint16_t regAddr = (swap >> 16) & 0xFFFF;
    uint16_t i;
    int16_t recv_len;
    uint8_t par[256], tempuid[5], tempbuf[20];
    uint32_t g;
    uint64_t tempkey;

    if (regAddr >= I2cEpromReg_Addr){  //write data to eeprom
        //printf("I2C Command: write Eprom addr: %04X length: %d\n", regAddr, regDataLen);
        for (i=0;i<regDataLen;i++) u8TagSimData[regAddr - I2cEpromReg_Addr + i] = u8I2cDataBuf[i];
    }
    else
    {
        //printf("I2C Command: write Register addr: %04X length: %d\n", regAddr, regDataLen);
        switch(regAddr)
        {
            case I2cSysReg_SetMode_Addr:
                {
                    //printf("I2C Command Mode: %04x\n", X_I2cSysReg.Mode);
                    if (X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE))
                    {
                        X_RemoveTagPIO();
                    }
                    if (  (X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NTAG213))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NTAG215))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NTAG216))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_MIFARE1_4B1K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_MIFARE1_4B4K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_MIFARE1_7B1K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_MIFARE1_7B4K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAGIT_HF_I_Plus)) 
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_CHINA_II))
                    )
                    {
                        //printf("Emulator data from flash...\n");
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
                        u16TagMode = (X_I2cSysReg.Mode & 0x00FF);
                        X_FlashReadTagData(X_I2cSysReg.TagAddr);
                        X_NFCFiledOff();

                        switch(u16TagMode)
                        {
                            case SYS_REG_MODE_TAG_NTAG213:
                            case SYS_REG_MODE_TAG_NTAG215:
                            case SYS_REG_MODE_TAG_NTAG216:
                            case SYS_REG_MODE_TAG_MIFARE1_4B1K:
                            case SYS_REG_MODE_TAG_MIFARE1_4B4K:
                            case SYS_REG_MODE_TAG_MIFARE1_7B1K:
                            case SYS_REG_MODE_TAG_MIFARE1_7B4K:
                                X_NFCSetRef(4096*2/16);
                                X_PIOCapture0filterInit();  //start 14A emulator
                                break;

                            case SYS_REG_MODE_TAGIT_HF_I_Plus:
                                X_15693_info(u8TagSimData, &u8ISO15Type, &u8ISO15BlockSize, &u8ISO15BlockCount);
                                X_NFCSetRef(4096*2/16);
                                X_PIOCapture15filterInit();  //start 15693 emulator
                                break;

                            case SYS_REG_MODE_TAG_CHINA_II:
                                //extern bool u8ISO14BTagEnable;
                                //u8ISO14BTagEnable = true;  //start scan RF
                                break;

                            case SYS_REG_MODE_TAG_NONE:
                                break;

                            default:
                                break;
                        }  
                    }
                    if (  (X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B4K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B1K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B4K))
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_ISO15)) 
                        ||(X_I2cSysReg.Mode == (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_CHINA_II))
                    )
                    {
                        //printf("Emulator data from bin file...\n");
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
                        u16TagMode = (X_I2cSysReg.Mode & 0x00FF);
                        X_NFCFiledOff();

                        switch(u16TagMode)
                        {
                            case SYS_REG_MODE_TAG_NTAG21X:
                            case SYS_REG_MODE_TAG_MIFARE1_4B1K:
                            case SYS_REG_MODE_TAG_MIFARE1_4B4K:
                            case SYS_REG_MODE_TAG_MIFARE1_7B1K:
                            case SYS_REG_MODE_TAG_MIFARE1_7B4K:
                                X_NFCSetRef(4096*2/16);
                                X_PIOCapture0filterInit();  //start 14A emulator
                                break;

                            case SYS_REG_MODE_TAG_ISO15:
                                X_NFCSetRef(4096*2/16);
                                X_PIOCapture15filterInit();  //start 15693 emulator
                                break;

                            case SYS_REG_MODE_TAG_CHINA_II:
                                //extern bool u8ISO14BTagEnable;
                                //u8ISO14BTagEnable = true;  //start scan RF
                                break;

                            case SYS_REG_MODE_TAG_NONE:
                                break;

                            default:
                                break;
                        }  
                    }                
                }

                break;
            case I2cSysReg_SetTagAddr_Addr:
                //printf("I2C Command: write TagAddr reg: %04X\n", X_I2cSysReg.TagAddr);
                break;
            case I2cSysReg_SetRFConfig_Addr:
                //printf("I2C Command RFConfig: %04x\n", X_I2cSysReg.RfConfig);
                break;
            case I2cSysReg_SetFWI_Addr:
                //printf("I2C Command FWI: %04x\n", X_I2cSysReg.FWI);
                break;
            case I2cSysReg_SetTxCrcEn_Addr:
                //printf("I2C Command TxCrcEn: %04x\n", X_I2cSysReg.TxCrcEn);
                break;
            case I2cSysReg_SetRxCrcEn_Addr:
                //printf("I2C Command RxCrcEn: %04x\n", X_I2cSysReg.RxCrcEn);
                break;
            case I2cSysReg_GetNFCStatus_Addr:
                //printf("I2C Command GetNFCStatus: %04x\n", X_I2cSysReg.NFCStatus);
                break;
            //case I2cSysReg_ClrNFCStatus_Addr:
            //        X_I2cSysReg.NFCStatus = 0;
            //        break;

            case I2cMiscReg_SetRFOn_Addr:
                {
                    printf("I2C Command RFOn-RfConfig: %04x-%04x\n", X_I2cMiscReg.RFOn, X_I2cSysReg.RfConfig);
                    if ((X_I2cMiscReg.RFOn == 1) && (X_I2cSysReg.Mode == SYS_REG_MODE_READER))
                    {
                        X_AddReaderPIO();
                    }
                    else
                    {
                        X_RemoveReaderPIO();
                    }                
                }

                break;
            case I2cMiscReg_SetTxLastBit_Addr:
                //printf("I2C Command TxLastBit: %04x\n", X_I2cMiscReg.TxLastBit);
                break;
            case I2cMiscReg_SetThru_Addr:
                //printf("I2C Command Thru: %04x\n", X_I2cMiscReg.Thru);
                break;
            case I2cMiscReg_SetEGT_Addr:
                //printf("I2C Command EGT: %04x\n", X_I2cMiscReg.EGT);
                break;
            case I2cMiscReg_SetSlot_Addr:
                //printf("I2C Command Slot: %04x\n", X_I2cMiscReg.Slot);
                break;
            case I2cMiscReg_SetEpWrite_Addr:
                //printf("I2C Command EpWrite: %04x\n", X_I2cMiscReg.EpWrite);
                /*
                if (X_I2cMiscReg.EpWrite == MISC_REG_EPWRITE_WRITE){
                    //printf("write eeprom start...\n");
                    X_FlashWriteTagData(X_I2cSysReg.TagAddr);
                    //printf("write eeprom end.\n");
                }*/
                
                if (X_I2cMiscReg.EpWrite == MISC_REG_EPWRITE_READ){
                    X_FlashReadTagData(X_I2cSysReg.TagAddr);
                }
                break;
            case I2cSysReg_Shortcut_Addr:
                IOO_BUSY_ASSERT;
                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_BUSY;

                switch(X_I2cSysReg.Command)
                {
                    case SYS_REG_COMMAND_NESTED:
                        extern uint8_t X_nested_demo();
                        
                        u16ScanMf1Status = 0x8000 + X_nested_demo();

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_STATICNESTED:
                        extern uint8_t X_staticnested_demo();
                        u16ScanMf1Status = 0x8000 + X_staticnested_demo();

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;
                    
                    case SYS_REG_COMMAND_HARDNESTED:
                        extern void X_hardnested_demo();
                        X_hardnested_demo();

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;
                    
                    case SYS_REG_COMMAND_DARKSIDE:
                        extern uint8_t X_darkside_demo();
                        u16DarkSideCollectStatus = 0x8000 + X_darkside_demo();

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_TAGONSNIFF:
                        X_NFCFiledOff();
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_TAGON;
                        X_I2cSysReg.Mode = SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K;
                        X_NFCSetRef(4096*2/16);
                        X_PIOCapture0filterInit();  //start 14A emulator
                        X_PIOCapture1Init();  //Capture Tag responce data
                        break;

                    case SYS_REG_COMMAND_TAGOFFSNIFF:
                        X_NFCFiledOff();
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_TAGOFF;
                        X_I2cSysReg.Mode = SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K;
                        X_NFCSetRef(4096*2/16);
                        X_PIOCapture0filterInit();  //start 14A emulator
                        break;

                    case SYS_REG_COMMAND_TAGOFFSNIFF_Q:
                        //X_NFCFiledOff();
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
                        X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
                        //X_NFCSetRef(4096*2/16);
                        X_PIOCapture0filterDeinit();  //remove 14A emulator
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_TAGONSNIFF_Q:
                        //X_NFCFiledOff();
                        u8TagMf1Mode = TAG_MIFARE1_SNIFF_NONE;
                        X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
                        //X_NFCSetRef(4096*2/16);
                        X_PIOCapture0filterDeinit();  //remove 14A emulator
                        X_PIOCapture1Deinit();  //remove Capture Tag responce data
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_MFKEY32:
                        printf("Mfkey32 cracking...\n");
                        mfkey32_sniff_crack();
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        u16MfkeyTimerCounter |= 0x8000;  //stop and display key
                        break;

                    case SYS_REG_COMMAND_MFKEY32_Q:
                        printf("Quit Mfkey32\n");
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_MFKEY64:
                        printf("Mfkey64 cracking...\n");
                        mfkey64_sniff_crack();
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        u16MfkeyTimerCounter |= 0x8000;  //stop and display key
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_MFKEY64_Q:
                        printf("Quit Mfkey64\n");
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_FUDAN:
                        

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_FUDAN_Q:
                        

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_NESTED_CRACK:
                        nested_crack();
                        //u16NestedTimerCounter |= 0x8000;  //stop and display key
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_STATICNESTED_CRACK:
                        staticnested_crack();
                        u16StaticNestedTimerCounter |= 0x8000;  //stop and display key
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_DARKSIDE_CRACK:
                        darkside_crack();
                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_DICT:

                        //int64_t diff_us;
                        //absolute_time_t t0 = get_absolute_time();
                        extern void X_dict_demo();
                        X_dict_demo();
                        //absolute_time_t t1 = get_absolute_time();
                        //diff_us = absolute_time_diff_us(t0, t1);
                        //printf("dict time stamp: %lld us\n", diff_us);

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_SCAN_MF1:
                        extern uint8_t X_scanmf1_demo();
                        u16ScanMf1Status = 0x8000 + X_scanmf1_demo();

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_FDT_MF1:
                        extern uint8_t X_mifare_fdt_demo(uint64_t fdtkey, uint8_t fdtblock, uint8_t fdtauthmode);
                        u16ScanMf1Status = 0x8000 + X_mifare_fdt_demo(mf1_attack_core.keyKnown, mf1_attack_core.blkKnown, mf1_attack_core.typKnown);

                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                        IOO_BUSY_DESASSERT;
                        break;

                    case SYS_REG_COMMAND_PN532KILLER:
                        X_HandlePN532(regDataLen);
                        break;
                }
                break;

            case I2cDataReg_Addr:
                IOO_BUSY_ASSERT;
                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_BUSY;
                //printf("I2C Command Data: %d bytes FWI: %04X\n", regDataLen, X_I2cSysReg.FWI);
                
                if (X_I2cSysReg.Mode == SYS_REG_MODE_READER)
                {
                    switch(X_I2cSysReg.RfConfig)
                    {
                        case (SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K):
                            if (X_I2cSysReg.TxCrcEn & SYS_REG_TXCRCEN_14A_ENABLE)
                            {
                                uint8_t recv_nbit;
                                if (X_I2cSysReg.RxCrcEn & 0xFF00)   recv_nbit = 8;
                                else recv_nbit = 9;
                                AppendCrcA(u8I2cDataBuf, regDataLen);
                                regDataLen += 2;
                                for (i=0;i<regDataLen;i++) par[i] = oddparity(u8I2cDataBuf[i]);
                                RF14443A_Reader_SendData(u8I2cDataBuf, par, 1, regDataLen,  X_I2cMiscReg.TxLastBit);
                                //recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, 9, 0, 18);//X_I2cSysReg.FWI 
                                //recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, recv_nbit, 0, 2000);
                                recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, recv_nbit, 0, X_I2cSysReg.FWI + 9);

                                if(recv_len > 0)  //3, SAK+CRC
                                {
                                    //printf("Received from tag, length: %d %02X\n", recv_len, u8I2cDataBuf[0]);
                                    if (X_I2cSysReg.RxCrcEn & SYS_REG_RXCRCEN_14A_ENABLE)
                                    {
                                        if (HasValidCrcA(u8I2cDataBuf, recv_len))
                                        {
                                            //printf("SAK: %02x\n", u8I2cDataBuf[0]);
                                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                            X_I2cSysReg.RxLen = recv_len-2;  //exclude CRC
                                        }
                                        else
                                        {
                                            //printf("CRC error\n");
                                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_CRCERR;
                                            X_I2cSysReg.RxLen = recv_len;
                                        }                                        
                                    }
                                    else
                                    {
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len;    
                                    }
                                }
                                else if (recv_len = -1)
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_NORESP;
                                    X_I2cSysReg.RxLen = 0;
                                }
                                else
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            else
                            {
                                if (regDataLen == 1)  //for WUPA/REQA, which has no CRC, and the length is determined by TxLastBit register
                                {
                                    RF14443A_Reader_SendData(u8I2cDataBuf, NULL, 0, regDataLen, X_I2cMiscReg.TxLastBit); 
                                    recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, 9, 0, 18); 
                                    if(recv_len == 2)
                                    {
                                        //printf("WUPA-ATQA: %02x %02x \n",u8I2cDataBuf[0],u8I2cDataBuf[1]);  //0400
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                    else
                                    {
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                        X_I2cSysReg.RxLen = 0;
                                    }
                                }
                                else
                                {
                                    for (i=0;i<regDataLen;i++) par[i] = oddparity(u8I2cDataBuf[i]);
                                    RF14443A_Reader_SendData(u8I2cDataBuf, par, 1, regDataLen, X_I2cMiscReg.TxLastBit); 
                                    recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, 9, 0, 18); 
                                    if(recv_len > 0)
                                    {
                                        //printf("Received from tag, length: %d\n", recv_len);
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                    else
                                    {
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                        X_I2cSysReg.RxLen = 0;
                                    }
                                }
                            }
                            break;

                        case (SYS_REG_RFCONFIG_READER_ISO14B_106K|SYS_REG_RFCONFIG_TAG_ISO14443B_106K):
                            if (X_I2cSysReg.TxCrcEn & SYS_REG_TXCRCEN_14B_ENABLE)
                            {
                                AppendCrcB(u8I2cDataBuf, regDataLen);
                                regDataLen += 2;
                                RF14443B_Reader_SendData(u8I2cDataBuf, regDataLen, X_I2cMiscReg.EGT);
                                recv_len = RF14443B_Reader_RecvData(u8I2cDataBuf,  X_I2cSysReg.FWI);
                                if(recv_len > 0)
                                {
                                    if (HasValidCrcB(u8I2cDataBuf, recv_len))
                                    {
                                        //printf("Received from tag, length(exclude CRC): %d\n", recv_len-2);  //exclude CRC
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len-2;  //exclude CRC
                                    }
                                    else
                                    {
                                        //printf("CRC error\n");
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_CRCERR;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                }
                                else
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            else
                            {
                                RF14443B_Reader_SendData(u8I2cDataBuf, regDataLen, X_I2cMiscReg.EGT);
                                recv_len = RF14443B_Reader_RecvData(u8I2cDataBuf,  X_I2cSysReg.FWI);
                                if(recv_len > 0)
                                {
                                    //printf("Received from tag, length: %d\n", recv_len);
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                    X_I2cSysReg.RxLen = recv_len;
                                }
                                else
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            break; 

                        case (SYS_REG_RFCONFIG_READER_FELICA_212K|SYS_REG_RFCONFIG_TAG_FELICA_212K):
                            if (X_I2cSysReg.TxCrcEn & SYS_REG_TXCRCEN_FELICA_ENABLE)
                            {
                                AppendCrcF(u8I2cDataBuf, regDataLen);
                                regDataLen += 2;
                                FELICA_Reader_SendData(u8I2cDataBuf, regDataLen, 0);
                                recv_len = FELICA_Reader_RecvData(u8I2cDataBuf, X_I2cMiscReg.Slot, 0);
                                if(recv_len > 2)
                                {
                                    if ((u8I2cDataBuf[0]==0xB2)&&(u8I2cDataBuf[1]==0x4D))  //remove sync code B2 4D
                                    {
                                        memmove(u8I2cDataBuf, u8I2cDataBuf + 2, recv_len - 2);
                                        recv_len = recv_len - 2;
                                        if (HasValidCrcF(u8I2cDataBuf, recv_len))
                                        {
                                            //printf("Received from tag, length(exclude CRC): %d\n", recv_len-2);  //exclude CRC
                                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                            X_I2cSysReg.RxLen = recv_len-2;  //exclude CRC
                                        }
                                        else
                                        {
                                            //printf("CRC error\n");
                                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_CRCERR;
                                            X_I2cSysReg.RxLen = recv_len;
                                        }                                  
                                    }
                                    else{
                                            //printf("Sync code error\n");
                                            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_BITERR;
                                            X_I2cSysReg.RxLen = recv_len;
                                    }
                                }
                                else
                                { 
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            else
                            {
                                FELICA_Reader_SendData(u8I2cDataBuf, regDataLen, 0);
                                recv_len = FELICA_Reader_RecvData(u8I2cDataBuf, 0, 0);
                                if(recv_len > 0)
                                {
                                    //printf("Received from tag, length: %d\n", recv_len);
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                    X_I2cSysReg.RxLen = recv_len;
                                }
                                else
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            break;
                        
                        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
                        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
                        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_FSK):
                        case (SYS_REG_RFCONFIG_READER_ISO15_26K_ASK10|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK):
                            if (X_I2cSysReg.TxCrcEn & SYS_REG_TXCRCEN_ISO15_ENABLE)
                            {
                                AppendCrcV(u8I2cDataBuf, regDataLen);
                                regDataLen += 2;
                                RF15693_Reader_SendData(u8I2cDataBuf, regDataLen, 0);
                                recv_len = RF15693_Reader_RecvData(u8I2cDataBuf, 0);
                                if(recv_len > 0)
                                {
                                    if (HasValidCrcV(u8I2cDataBuf, recv_len))
                                    {
                                        //printf("Received from tag, length(exclude CRC): %d\n", recv_len-2);  //exclude CRC
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len-2;  //exclude CRC
                                    }
                                    else
                                    {
                                        //printf("CRC error\n");
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_CRCERR;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                }
                                else
                                {
                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                    X_I2cSysReg.RxLen = 0;
                                }
                            }
                            else
                            {
                                if (X_I2cSysReg.TxCrcEn & (1<<8))
                                {
		                            RF15693_Carrier_On_Delay(2560); //wait >20ms to send EOF, unit 9.44us
                                    RF15693_Reader_SendEOF();  //Note: it delay 4*9.44us
		                            recv_len = RF15693_Reader_RecvData(u8I2cDataBuf, 0);
                                    if(recv_len > 0)
                                    {
                                        //printf("Received from tag, length: %d\n", recv_len);
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                    else
                                    {
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                        X_I2cSysReg.RxLen = 0;
                                    } 
                                }
                                else
                                {
                                    RF15693_Reader_SendData(u8I2cDataBuf, regDataLen, 0);
                                    recv_len = RF15693_Reader_RecvData(u8I2cDataBuf, 0);
                                    if(recv_len > 0)
                                    {
                                        //printf("Received from tag, length: %d\n", recv_len);
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                        X_I2cSysReg.RxLen = recv_len;
                                    }
                                    else
                                    {
                                        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                        X_I2cSysReg.RxLen = 0;
                                    }                                    
                                }
                            }                        
                            break;

                        default:
                            break;
                    }
                    IOO_BUSY_DESASSERT;
                }
                
                else if(X_I2cSysReg.Mode == SYS_REG_MODE_MIFARE1_READER)
                {
                    switch(u8I2cDataBuf[0])  //command code
                    {
                        //auth-mode + block-id + uid(4 bytes) + key(6 bytes)
                        case MIFARE1_AUTH_KEYA:  //Auth Key A
                        case MIFARE1_AUTH_KEYB:  //Auth Key B
                            for (i=0;i<4;i++) tempuid[i] = u8I2cDataBuf[2+i];
                            tempkey = 0;
                            for (i=0;i<6;i++) tempkey = (tempkey << 8) | u8I2cDataBuf[6+i];
                            
                            if (0 == mifare_auth_func(tempuid, u8I2cDataBuf[0], tempkey, u8I2cDataBuf[1])){
                                //printf("Auth success: Mode %02x, Block %02x\n", u8I2cDataBuf[0], u8I2cDataBuf[1]);
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_MIFARE1_AUTHOK;
                            }
                            else{
                                //printf("Auth failed: Mode %02x, Block %02x\n", u8I2cDataBuf[0], u8I2cDataBuf[1]);
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_MIFARE1_AUTHERR;
                            }
                            break;
                        //Note: for Mifare Classic, the block size is 16 bytes, and the reader needs to read/write a whole block (16 bytes) at a time, even if the actual data is less than 16 bytes. The block ID is from 0 to 63 for Mifare Classic 1K, and from 0 to 255 for Mifare Classic 4K. The last block of each sector (block 3, 7, 11, etc.) is the sector trailer, which contains the keys and access conditions, and should be handled with care.
                        //read + block-id
                        case MIFARE1_READ:  //Read block
                            if (0 == mifare_readblock_func(u8I2cDataBuf[1], tempbuf)){
                                memcpy(u8I2cDataBuf, tempbuf, 16);
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_DONE;
                                X_I2cSysReg.RxLen = 16;
                            }
                            else{
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_RECV_TIMEOUT;
                                X_I2cSysReg.RxLen = 0;
                            }
                            break;
                        //write + block-id + 16 bytes data
                        case MIFARE1_WRITE:  //Write block
                            for (i=0;i<16;i++) tempbuf[i] = u8I2cDataBuf[2+i];
                            if (0==mifare_writeblock_func(u8I2cDataBuf[1], tempbuf)){
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_MIFARE1_WRITEOK;
                                X_I2cSysReg.RxLen = 0;
                            }
                            else{
                                X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_MIFARE1_WRITEERR;
                                X_I2cSysReg.RxLen = 0;
                            }   
                            break;
                        case MIFARE1_HALT:  //Halt
                            mifare_end_func();
                            break;
                        default:
                            printf("Unknown Mifare command: %02x\n", u8I2cDataBuf[0]);
                            break;
                    }
                    IOO_BUSY_DESASSERT;
                }
                
                break;

            default:
                printf("I2C Command: write unknown reg 0x%04x, length: %d\n", regAddr, regDataLen);
                IOO_BUSY_DESASSERT;
                break;
        }
    }

}