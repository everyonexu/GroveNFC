// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2024 Thomas Grech <thomas@grechtech.co.uk>
 */

#if !defined(_USB_COMM_H_)
#define _USB_COMM_H_

#include <stdint.h>

//uint8_t buf_rx[CFG_TUD_CDC_TX_BUFSIZE];
//uint8_t buf_tx[CFG_TUD_CDC_RX_BUFSIZE];
extern uint8_t u8CDCTxBuf[256];  //尽量减小，减少内存占用
extern uint8_t u8CDCRxBuf[64];  //每次只能取64字节
extern uint16_t u16LenToHost;

// UART RX to USB CDC
extern void cdc_task_read(void); 
// USB CDC to UART TX
extern void cdc_task_write(void); 

#endif /* _USB_COMM_H_ */