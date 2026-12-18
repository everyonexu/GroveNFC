#ifndef _UART_H
#define _UART_H

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

// UART defines  //////////////////////////////////////////////////
// By default the stdout UART is `uart0`, so we will use the second one
#define UART_ID uart1
#define BAUD_RATE 1300000//115200
// Use pins 4 and 5 for UART1
// Pins can be changed, see the GPIO function select table in the datasheet for information on GPIO assignments
#define UART_TX_PIN 24
#define UART_RX_PIN 25
extern uint16_t uartrecvcounter;
extern uint8_t uartrecv_data[];  //uart recv data

extern void X_InitPN532Uart();
extern void X_PN532UartTrans(uint8_t *buf, uint16_t len);

#endif