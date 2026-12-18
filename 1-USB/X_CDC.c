#include <stdio.h>
#include <pico/stdlib.h>
#include <tusb.h>

#include "5-PN532Killer/pn532killer.h"

//uint8_t buf_rx[CFG_TUD_CDC_TX_BUFSIZE];
//uint8_t buf_tx[CFG_TUD_CDC_RX_BUFSIZE];
uint8_t u8CDCTxBuf[256];  //尽量减小，减少内存占用
uint8_t u8CDCRxBuf[64];  //每次只能取64字节
uint16_t u16LenToHost = 0;  //预备上传至Host的数据长度

// UART RX to USB CDC
// 发送数据至Host
void cdc_task_read(void) 
{
    if (tud_cdc_write_available()) 
    {
        if (u16LenToHost)
        {
            tud_cdc_write(u8CDCTxBuf, u16LenToHost);
            tud_cdc_write_flush();
            u16LenToHost = 0;
        }   
    }
}

// USB CDC to UART TX
// 接收到Host发送的数据，每64bytes调用一次
void cdc_task_write(void) 
{
    if (tud_cdc_available()) 
    {
        uint16_t count = tud_cdc_read(u8CDCRxBuf, sizeof(u8CDCRxBuf));
        //printf("cdc recv %d\n", count);
        X_CheckPn532Frame(count);
    }   
}