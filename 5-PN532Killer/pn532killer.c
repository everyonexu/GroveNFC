
#include <stdio.h>
#include <string.h>

#include "1-USB/X_CDC.h"

#include "4-I2C/X_I2C.h"
#include "4-I2C/X_RegPara.h"

#include "pn532cmd.h"
#include "pn532cmdext.h"
#include "pn532reg.h"
#include "pn532killer.h"
#include "uart.h"

//#define LOG_OUTPUT_CDC_RECV

uint8_t PN523RegControlSwitchRng = 0x41;
uint8_t PN532RegCiu[PN53X_CACHE_REGISTER_SIZE];

uint8_t u8ArrayPn532AckFrame[]  = {0x00,0x00,0xFF,0x00,0xFF,0x00};
uint8_t u8ArrayPn532NackFrame[] = {0x00,0x00,0xFF,0xFF,0x00,0x00};
uint8_t u8ArrayPn532ErrFrame[]  = {0x00,0x00,0xFF,0x01,0xFF,0x00,0x00,0x00};

const uint8_t PN532RegCiuDefault[] = {
    //1     2     3     4     5     6     7     8     9     A     B     C     D     E     F     10
    0x3B, 0x00, 0x00, 0x80, 0x00, 0x10, 0x84, 0x84, 0x4D, 0x00, 0x00, 0x62, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0x88, 0x26, 0x87, 0x48, 0x88, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x14, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0xA0
    };

void X_InitPN532Reg()
{
    uint8_t i;
    for (i=0;i<sizeof(PN532RegCiuDefault);i++)
    {
        PN532RegCiu[i] = PN532RegCiuDefault[i];
    }
}

int16_t X_CheckPn532Frame(uint16_t recv_len)
{
    uint16_t i, j, k;
    uint8_t u8checksum,u8len;

    if (recv_len < 6){
        printf("Frame too short...\n");
        return -90;  //frame too short 
    }  

    for (i=0;i<(recv_len-5);i++)
    {
        if ( (u8CDCRxBuf[i] == PN532_FRAME_PREAMBLE)          //PREAMBLE
            && (u8CDCRxBuf[i+1] == PN532_FRAME_STARTCODE0)    //start code0
            && (u8CDCRxBuf[i+2] == PN532_FRAME_STARTCODE1) )  //start code1
        {
            //log_info("Frame start: %d %02x %02x %02x",i,u8ArrayUartRecvBuf[i],u8ArrayUartRecvBuf[i+1],u8ArrayUartRecvBuf[i+2]);
            if ( (u8CDCRxBuf[i+3] == 0x00)
                && (u8CDCRxBuf[i+4] == 0xFF)
                && (u8CDCRxBuf[i+5] == 0x00) )  //ack frame
            {
                printf("Ack Frame\n");
                return -1;
            }
            else if ( (u8CDCRxBuf[i+3] == 0xFF)
                && (u8CDCRxBuf[i+4] == 0x00)
                && (u8CDCRxBuf[i+5] == 0x00) )  //nack frame
            {
                printf("Nack Frame\n");
                return -2;
            }
            else if ( (uint8_t)(u8CDCRxBuf[i+3] + u8CDCRxBuf[i+4]) == 0x00 )  //len
            {
                //printf("Frame Len: %d %02x %02x\n",i,u8ArrayUartRecvBuf[i+3],u8ArrayUartRecvBuf[i+4]);
                if (u8CDCRxBuf[i+5] == PN532_FRAME_HOSTTOPN532)
                {
                    //printf("Frame TFI: %d %02x",i,u8ArrayUartRecvBuf[i+5]);
                    u8len = u8CDCRxBuf[i+3];
                    u8checksum = 0;

                    if ( recv_len == (u8len + 7 + i) ) //RecvLen = u8len+7, a whole packet, PS-20240423
                    {
                        //calculate checksum
                        for(j=0;j<(u8len + 1);j++)  //TFI + Data(len-1) + DCS
                        {
                            u8checksum = u8checksum + u8CDCRxBuf[i+5+j];
                        }
                        if(u8checksum == 0x00)  //checksum is right
                        {
                            //response ACK Frame
                            memcpy(u8CDCTxBuf, u8ArrayPn532AckFrame, sizeof(u8ArrayPn532AckFrame));
                            extern bool bInterface;
                            if (bInterface) u16LenToHost = sizeof(u8ArrayPn532AckFrame);
                            else X_PN532UartTrans(u8CDCTxBuf, sizeof(u8ArrayPn532AckFrame));

                            //printf("Comm start point: %d\n",i);

                            //copy data to Core1 buffer, PS-20260908
                            memcpy(u8I2cDataBuf, &u8CDCRxBuf[i+3], u8len+2);  //u8len + LEN + LCS

                            //write flash or file, Core0 handle it; or trigger Core1 to handle
                            {
                                //case PN532_MISCCMD_UartSetWorkMode:
                                //case PN532_MISCCMD_WriteEmulator:
                                //case PN532_MISCCMD_ReadEmulator:
                            }
                            //write Shortcut Command
                            X_I2cSysReg.Command = SYS_REG_COMMAND_PN532KILLER;
                            u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | (u8len+2);
                            /////////////////////////////////////////////////////////////////

                            #ifdef LOG_OUTPUT_CDC_RECV
                            printf("Packet len: %d\n",u8CDCRxBuf[i+3]);
                            printf("Packet data:");
                            for(k=0;k<(u8len-1);k++) {
                                printf(" %02X", u8CDCRxBuf[i+6+k]);
                            }
                            printf("\n");
                            #endif

                            return 0;
                        }
                        else
                        {
                            //response NACK Frame
                            memcpy(u8CDCTxBuf, u8ArrayPn532NackFrame, sizeof(u8ArrayPn532NackFrame));
                            
                            extern bool bInterface;
                            if (bInterface) u16LenToHost = sizeof(u8ArrayPn532NackFrame);
                            else X_PN532UartTrans(u8CDCTxBuf, sizeof(u8ArrayPn532NackFrame));
                            printf("Checksum Error: %02x", u8checksum);
                            return -40;
                        }
                    }
                    else
                    {
                        printf("Frame length error: %d", u8len);
                        return -50;
                    }
                }
                else
                {
                    printf("Frame TFI Error");
                    return -60;
                }
            }
            else
            {
                printf("Frame LEN&LCS match error.\n");
                return -70;
            }
        }
        else
        {
            //;
        }
    }

    printf("Frame header not found.\n");
    return -80;
}

void X_PN532RespToHostTask()
{
    uint16_t recv_len;

    if (u16LenToHost == 0){  //fill new data until USB finish transmitting data to Host 
        if (X_I2cSysReg.NFCStatus == SYS_REG_NFCSTATUS_PN532_DONE)
        {
            X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
            recv_len = X_I2cSysReg.RxLen;

            //first 3bytes always 00-00-FF
            if (recv_len){  //copy data to buffer
                memcpy(&u8CDCTxBuf[3], u8I2cDataBuf, recv_len);
            
                //calc sum
                u8CDCTxBuf[3+recv_len] = 0;
                //from 5 to 2+recv_len
                for (uint16_t i=0;i<(recv_len-2);i++) u8CDCTxBuf[3+recv_len] = u8CDCTxBuf[3+recv_len] + u8CDCTxBuf[5+i];
                u8CDCTxBuf[3+recv_len] = (uint8_t)(0x100 - u8CDCTxBuf[3+recv_len]);

                //Postamble
                u8CDCTxBuf[4+recv_len] = PN532_FRAME_POSTAMBLE;

                //transmit data to host, USB or BLE, PS-20261027
                //total data length = 3 + recv_len + sum(1byte) + Postamble(1byte)
                extern bool bInterface;
                if (bInterface) u16LenToHost = (5+recv_len);
                else X_PN532UartTrans(u8CDCTxBuf, (5+recv_len));
            }
        }        
    }
}