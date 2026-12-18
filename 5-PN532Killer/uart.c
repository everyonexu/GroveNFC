#include "uart.h"

#include "pico/stdlib.h"
#include "hardware/clocks.h"
#include "hardware/uart.h"

uint16_t uartrecvcounter;
uint8_t uartrecv_data[64];  //uart recv data

void X_PN532UartTrans(uint8_t *buf, uint16_t len)
{
    uart_write_blocking(UART_ID, buf, len);    
}

void __not_in_flash_func(uart1ISR)()
{
    uint16_t ot;

    //irq delay about 36us(4 bytes)
    sio_hw->gpio_clr = (1<<2);
    ot = 0;
    while(1)
    {
        if (uart_is_readable(UART_ID)){
            uartrecv_data[uartrecvcounter] = uart_getc(UART_ID);
            uartrecvcounter ++;
            ot = 0;
        }
        else ot ++;

        if (ot > 1000)  //1000-36us
        {
            sio_hw->gpio_set = (1<<2);
            break; 
        }    
    } 
}

//uart/////////////////////////////////////////////////////////////////////
void X_InitPN532Uart()
{
    gpio_init(2);
    gpio_set_dir(2, GPIO_OUT);
    sio_hw->gpio_set = (1<<2);

    // Set up our UART
    uart_init(UART_ID, BAUD_RATE);
    // Set the TX and RX pins by using the function select on the GPIO
    // Set datasheet for more information on function select
    gpio_set_function(UART_TX_PIN, GPIO_FUNC_UART);
    gpio_set_function(UART_RX_PIN, GPIO_FUNC_UART);
    
    // Use some the various UART functions to send out data
    // In a default system, printf will also output via the default UART
    // For more examples of UART use see https://github.com/raspberrypi/pico-examples/tree/master/uart
    uart_set_hw_flow(UART_ID, false, false);  //turn off flow control
    uart_set_fifo_enabled(UART_ID, true);
    hw_write_masked(&uart_get_hw(UART_ID)->ifls, \
                    0b100 << UART_UARTIFLS_RXIFLSEL_LSB, \
                    UART_UARTIFLS_RXIFLSEL_BITS);  // trigger condition: fifo not empty
    irq_set_exclusive_handler(UART1_IRQ, uart1ISR);
    irq_set_enabled(UART1_IRQ, true);  
    uart_set_irq_enables(UART_ID, true, false);
    irq_set_priority(UART1_IRQ, 1);

    uart_is_enabled(UART_ID);
}