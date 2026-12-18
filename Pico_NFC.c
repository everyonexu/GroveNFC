#include <stdio.h>
#include "pico/stdlib.h"
#include "pico/multicore.h"
#include "hardware/sync.h"
#include "pico/flash.h"

#include "tusb.h"
#include "flash.h"

#include "hardware/structs/systick.h"
#include "hardware/clocks.h"
#include "hardware/vreg.h"
#include "hardware/watchdog.h"
//#include "hardware/uart.h"
//#include "hardware/flash.h"
//#include "hardware/adc.h" 
//#include "hardware/timer.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"

#include "1-USB/X_FAT12.h"
#include "1-USB/X_CDC.h"
#include "1-USB/flash.h"
#include "1-USB/usb_descriptors.h"

#include "3-LCD/LCD_Driver.h"
#include "3-LCD/UI_Timer.h"
#include "3-LCD/boot_reason.h"

#include "4-I2C/X_I2C.h"
#include "4-I2C/X_RegPara.h"
#include "4-I2C/I2C_Function.h"

#include "5-PN532Killer/pn532killer.h"
#include "5-PN532Killer/uart.h"

void core1_entry(void);
void X_I2cWriteFlashTask(void);  //I2c mode, write tag data
void X_I2cWriteFileTask(void);

const uint8_t *flash_fat_readme_header = (const uint8_t *) (XIP_BASE + FLASH_FAT_OFFSET + FAT_BLOCK_SIZE*3);

static void do_self_test(boot_reason_t reason) {
    switch (reason) {
        case BOOT_REASON_POR:
            printf("[app] cold start\n");
            //do nothing
            break;
        case BOOT_REASON_BOOTROM:
            printf("[app] UF2\n");
            //refresh logo
            LCD_set_ble(BLE_CMD_RESET);
            break;
        case BOOT_REASON_APP_REBOOT:
            //reset
            LCD_set_ble(BLE_CMD_RESET);
            printf("[app] app_reboot()\n");
            break;
        case BOOT_REASON_WATCHDOG:
            printf("[app] watchdog_enable()\n");
            break;
        default:
            break;
    }
}

int main()
{
    boot_reason_capture();

    uint32_t i;
    uint32_t g;

    X_SystemInit();
    stdio_uart_init_full(uart0, 921600, 0, 1);//stdio_uart_init_full(uart1, 921600, 4, 5);
    printf("System Clock Frequency is %d Hz\n", clock_get_hz(clk_sys));
    printf("USB Clock Frequency is %d Hz\n", clock_get_hz(clk_usb));
    // For more examples of clocks use see https://github.com/raspberrypi/pico-examples/tree/master/clocks

    //#define FLASH_FAT_OFFSET       0x1E0000  //2MB Flash -- 0x200000
    //read readme.txt first 2 ascii -- EN or CN 3*512
    //LCD_display_init(0);
    //if ((flash_fat_readme_header[0]=='C')&&(flash_fat_readme_header[1]=='N')) bLanguage = false;
    //else bLanguage = true;
    //LCD_display_clear(bLanguage);
    if ((flash_fat_readme_header[0]=='C')&&(flash_fat_readme_header[1]=='D')&&(flash_fat_readme_header[2]=='C')) usb_set_mode(USB_MODE_CDC_ONLY);
    else if ((flash_fat_readme_header[0]=='M')&&(flash_fat_readme_header[1]=='S')&&(flash_fat_readme_header[2]=='C')) usb_set_mode(USB_MODE_MSC_ONLY);
    else usb_set_mode(USB_MODE_MSC_CDC);  //RES //default mode     USB_MODE_MSC_CDC    USB_MODE_MSC_ONLY   USB_MODE_CDC_ONLY

    tusb_init();
    sleep_ms(200); // wait for USB enumeration


    LCD_pin_init();

    //printf("NFC Mifare Tool Init: %d\n", X_NFCMf1ToolInit(1));
    ////////////////////////////////////////////////////

    //printf("Mifare Tool: %d\n", X_NFCMf1ToolInit(1));
    //flash_fat_initialize();  //format disk，reboot after call it
    test_and_init_filesystem();  //FAT12

    //extern int amiibo_demo(void);
    //amiibo_demo();
    /*
    uint32_t total, free;
    get_disk_space("0:", &total, &free);
    printf("Total: %lu KB, Remain: %lu KB\n", total / 1024, free / 1024);
    */

    multicore_launch_core1(core1_entry);

    X_NFCInit();

    //select i2c/uart
    {
        gpio_init(21);
        gpio_set_dir(21, GPIO_IN);
        gpio_pull_up(21);
        sleep_ms(10);
        
        if (gpio_get(21))
        {
            printf("I2C Interface...\n");
            X_InitI2cSlave();
            //hostinterface = 1;
        }
        else
        {
            printf("UART Interface...\n");
            //X_InitUart0();
            //hostinterface = 2;            
        }

        X_InitPN532Uart();
    }

    boot_reason_print();
    do_self_test(boot_reason_get());

    
    //check BLE&LCD device, PS-20261028
    {
        sleep_ms(200); // wait for BLE&LCD restart
        extern bool bInterface;  //USB, false--BLE
        if (LCD_get_extdevice() == '4')  //CH584
        {
            //turn off BLE after power on
            if ( (LCD_get_ble()&0x0100) == 0x0000 )
            {
                LCD_set_ble(BLE_CMD_BLEOFF);
                bInterface = true; 
                printf("USB mode\n"); 
            }
            else 
            {
                bInterface = false; 
                printf("BLE mode\n"); 
            }  
        }
        else {
            printf("BLE&LCD device not found...\n");
            //only USB<-->UART 
            bInterface = true;  
        }        
    }

    ////////////////////////////////

    X_TimerInit();
    
    while (true) 
    {
        X_I2cWriteFlashTask();
        X_I2cWriteFileTask();
        
        X_TimerTask();
        if (uartrecvcounter){  //BLE-UART
            memcpy(u8CDCRxBuf, uartrecv_data, uartrecvcounter);
            X_CheckPn532Frame(uartrecvcounter);
            uartrecvcounter = 0;           
        }
        X_PN532RespToHostTask();
        tud_task();
        cdc_task_read();
        cdc_task_write();   //USB-UART
    }

    return 0;
}

/////////////////////////////////////////////////////////////////

void core1_entry(void)// Core1：高精度时序任务，完全隔离USB
{
    // 永久屏蔽USB中断，本核永远不会被USB打断
    irq_set_mask_enabled(USBCTRL_IRQ, false);

    while(1)
    {

        //I2C handle///////////////////////////////////////////////////////////////////////
        {
            sleep_us(5);  //Can't enter HandleI2c without delay!!! I don't know the reason -- maybe sync? PS-20260219
            if (0 != u32I2cSwapCore0)  //i2c interrupt handle
            {    
                INDICATOR_LED_TOG; 
                printf("I2C handle...\n");
                X_HandleI2c(u32I2cSwapCore0);
                u32I2cSwapCore0 = 0;
            }             
        }
        /////////////////////////////////////////////////////////////////////////////////// 
    }
}


void X_I2cWriteFlashTask(void)
{
    //I2C write tag-data in core0
    if (X_I2cMiscReg.EpWrite == MISC_REG_EPWRITE_WRITE){
        printf("write eeprom start...\n");
        //X_FlashWriteTagData(X_I2cSysReg.TagAddr);

        //printf("write to flash: %04X -- %02X %02X %02X %02X", X_I2cSysReg.TagAddr, u8TagSimData[0], u8TagSimData[1], u8TagSimData[2], u8TagSimData[3]);
        
        // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
        multicore_reset_core1();

        uint32_t ints = save_and_disable_interrupts();
        //erase one sector -- 4096 bytes, 45-400ms
        flash_range_erase(FLASH_TARGET_OFFSET + X_I2cSysReg.TagAddr, FLASH_SECTOR_SIZE);  //4096
        //write data to flash -- Must be a multiple of 256 bytes (one page). 0.4-3ms
        //flash_range_program(FLASH_TARGET_OFFSET + addr, u8TagSimData, FLASH_PAGE_SIZE);  //256
        flash_range_program(FLASH_TARGET_OFFSET + X_I2cSysReg.TagAddr, u8TagSimData, FLASH_SECTOR_SIZE);  //4096
        restore_interrupts(ints);

        printf("write eeprom end.\n");
        X_I2cMiscReg.EpWrite = 0x00;

        // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
        multicore_launch_core1(core1_entry);
    }    
}

void X_I2cWriteFileTask(void)
{

    if (gWriteToFile){
        printf("write file start: %08X\n", gWriteToFile);

        // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
        multicore_reset_core1();

        uint32_t ints = save_and_disable_interrupts();

        switch(gWriteToFile >> 16)
        {
            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K):
                write_file_part(FAT12_FileName_MF1_4B1K, (gWriteToFile&0x0000FFFF)*1024, 1024, u8TagSimData);
            break;

            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B4K):
                write_file_part(FAT12_FileName_MF1_4B4K, (gWriteToFile&0x0000FFFF)*4096, 4096, u8TagSimData);
            break;

            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B1K):
                write_file_part(FAT12_FileName_MF1_7B1K, (gWriteToFile&0x0000FFFF)*1024, 1024, u8TagSimData);
            break;

            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B4K):
                write_file_part(FAT12_FileName_MF1_7B4K, (gWriteToFile&0x0000FFFF)*4096, 4096, u8TagSimData);
            break;

            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X):
                write_file_part(FAT12_FileName_NTAG21X, (gWriteToFile&0x0000FFFF)*1024, 1024, u8TagSimData);
            break;

            case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_ISO15):
                write_file_part(FAT12_FileName_ISO15, (gWriteToFile&0x0000FFFF)*1024, 1024, u8TagSimData);
            break;
        }
        
        restore_interrupts(ints);

        printf("write file end.\n");
        gWriteToFile = 0x00;

        // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
        multicore_launch_core1(core1_entry);
    }  

}