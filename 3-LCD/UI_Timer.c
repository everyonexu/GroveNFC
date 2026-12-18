#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#include "pico/stdlib.h"

#include "pico/bootrom.h"
#include "pico/multicore.h"
#include "hardware/sync.h"
extern void core1_entry(void);
#include "hardware/adc.h"
#include "hardware/watchdog.h"

#include "LCD_Hardware.h"
#include "LCD_Driver.h"
#include "menu.h"
#include "boot_reason.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"
#include "libNFC/ISO14A/X_14443A_HW.h"

#include "2-NFC/ISO15/X_ISO15_App.h"
#include "2-NFC/ISO14A/Mifare/X_Mifare.h"
#include "2-NFC/ISO14A/Mifare/X_Mifare_Sim.h"
#include "2-NFC/ISO14A/Mifare/X_mf1_toolbox.h"
#include "2-NFC/ISO14A/Mifare/X_mf1_darkside.h"
#include "2-NFC/ISO14A/Mifare/X_mfkey.h"
#include "2-NFC/ISO14A/Mifare/X_nested.h"
#include "2-NFC/ISO14A/Mifare/X_darkside.h"
#include "2-NFC/ISO14A/Amiibo/amiibo_demo.h"

#include "1-USB/flash.h"
#include "1-USB/X_FAT12.h"
#include "1-USB/X_CDC.h"
#include "1-USB/usb_descriptors.h"

#include "4-I2C/X_I2c.h"
#include "4-I2C/X_RegPara.h"
#include "4-I2C/I2C_Function.h"

#include "5-PN532Killer/uart.h"

#define KEY_ENTER_LONG  0x13
#define KEY_ESC     4
#define KEY_ENTER   3
#define KEY_UP      2
#define KEY_DOWN    1

extern uint8_t u8TagSimData[4096];
uint64_t *p64_mf_key_file = (uint64_t *)u8TagSimData;

FRESULT res_readfile;
uint32_t u32CurrentFileSize;
uint16_t u16CurrentSim;
uint16_t u16TotalSim;

bool bStatus = false;
bool bKeyScan = false;
bool bReaderScan = false;
bool bDarkSideCollect = false;
bool bLanguage = true;  //English, false--Chinese
bool bInterface = true;  //USB, false--BLE

uint32_t u32SysTimerCounter = 0xAA5555AA;
uint16_t u16KeyTimeValue = 0;  //key press duration time--high 8 bit, key value--low 8 bit, PS-20231114
uint32_t u32MenuStatus = 0x00000000;  //show logo

uint16_t u16DarkSideCollectStatus = 0;  //recorde darkside collect status
uint16_t u16ScanMf1Status = 0;  //recorde scan mf1 tag status
uint16_t u16MfkeyTimerCounter = 0;  //recorde mfkey32&64 time
uint16_t u16StaticNestedTimerCounter = 0;  //recorde static_nested time
uint16_t u16NestedTimerCounter = 0;  //recorde nested time
uint16_t u16DarkSideTimerCounter = 0;  //recorde darkside time

extern void num_to_bytes(uint64_t n, size_t len, uint8_t* dest);
extern uint64_t bytes_to_num(uint8_t *src, uint32_t len);

struct repeating_timer statustimer;
bool statustimer_callback(struct repeating_timer *t)  //per 1000ms
{
    bStatus = true;
    
    bool current_level = gpio_get(IOO_RSSI_LED);
    gpio_put(IOO_RSSI_LED, !current_level);

    return true;
}
struct repeating_timer keyscantimer;
bool keyscantimer_callback(struct repeating_timer *t)  //per 20ms
{
    u32SysTimerCounter ++;
    bKeyScan = true;

    return true;
}

#define LINE_MAX_LEN  22   // hz*2 + 2(0x0D 0x0A)
uint8_t HZ_line_buf[LINE_MAX_LEN];
const uint8_t HZ_CardNoName[LINE_MAX_LEN] = {0xCF, 0xB5, 0xCD, 0xB3, 0xCE, 0xDE, 0xB4, 0xCB, 0xD0, 0xC5, 0xCF, 0xA2, 0x0D, 0x0A};//系统无此信息
uint32_t u32HZCurrentLineSize;
FRESULT HZread_line_by_index(const char* path, uint32_t line_index,
                        uint8_t* out_buf, uint32_t out_buf_size,
                        uint32_t* out_len);

FRESULT Mfkey_line_read_by_index(const char* path, uint32_t start_line, uint32_t count,
                        uint64_t* out_buffer, uint32_t* out_count);

bool Mfkey_read_OneToAll();


static void X_NFCWriteTagData(uint16_t u16SimItem)
{
    uint16_t tagmode;

    //get currrent mode
    tagmode = X_I2cSysReg.Mode;
    //quit emulator mode
    X_I2cSysReg.Mode = (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE);
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(10);

    // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
    multicore_reset_core1();

    switch(tagmode)
    {
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K):
            write_file_part(FAT12_FileName_MF1_4B1K, (u16SimItem-1)*1024, 1024, u8TagSimData);
            break;
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B4K):
            write_file_part(FAT12_FileName_MF1_4B4K, (u16SimItem-1)*4096, 4096, u8TagSimData);
            break;
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B1K):
            write_file_part(FAT12_FileName_MF1_7B1K, (u16SimItem-1)*1024, 1024, u8TagSimData);
            break;
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B4K):
            write_file_part(FAT12_FileName_MF1_7B4K, (u16SimItem-1)*4096, 4096, u8TagSimData);
            break;
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X):
            write_file_part(FAT12_FileName_NTAG21X, (u16SimItem-1)*1024, 1024, u8TagSimData);
        break;
        case (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_ISO15):
            write_file_part(FAT12_FileName_ISO15, (u16SimItem-1)*1024, 1024, u8TagSimData);
            break;
        default:
            break;
    }

    // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
    multicore_launch_core1(core1_entry);
    
    sleep_ms(10);
    //enter emulator mode  -- trigger core1
    X_I2cSysReg.Mode = tagmode;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
}

/// @brief /////
/// @param key /
void X_KeyFunction(uint8_t key)
{
    uint8_t item;
    uint32_t menu;
    uint16_t tagmode;

    FIL fp;
    //FRESULT res;
    UINT bytes_read;

    //////////////////////////////////
    item = (u32MenuStatus&0x000000FF);
    menu = (u32MenuStatus >> 8);
    switch(menu)  //menu, 24bits
    {
        case 0x000000:  //main menu
        {
            if (item == 0)  //any key
            {
                item = 1; 
                LCD_display_menu(1, Menu_000000);
                u32MenuStatus = 0x00000001;
            }
            else
            {
                if ( (key == KEY_DOWN) || (key == KEY_UP) )
                {
                    if (key == KEY_DOWN){
                        if (item == (strlen(Menu_000000)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                        else item ++;                        
                    }
                    if (key == KEY_UP){
                        if (item == 1) item = (strlen(Menu_000000)/SCREEN_CHAR_PER_LINE) - 1;
                        else item --;                        
                    }
                    LCD_display_menu_moveitem(item, Menu_000000);
                    u32MenuStatus = (menu<<8)|item;
                }

                if(key == KEY_ENTER)
                {
                    if (item == 1)
                    {
                        LCD_display_menu(1, Menu_000001);
                        u32MenuStatus = (u32MenuStatus<<8)|0x01;                    
                    }
                    else if(item == 2)
                    {
                        LCD_display_menu(1, Menu_000002);
                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                        
                        bReaderScan = true;
                    }
                    if (item == 3)
                    {
                        LCD_display_menu(1, Menu_000003);
                        u32MenuStatus = (u32MenuStatus<<8)|0x01;                    
                    }
                    else if(item == 4)
                    {
                        LCD_display_menu(1, Menu_000004);
                        u32MenuStatus = (u32MenuStatus<<8)|0x01;  
                    }
                    else if(item == 5)
                    {
                        LCD_display_menu(3, Menu_000005);
                        u32MenuStatus = (u32MenuStatus<<8)|0x03;  
                    }  
                }                
            }
        }
        break;

        case 0x000001:    //Emulator menu
        {
            if ( (key == KEY_DOWN) || (key == KEY_UP) )
            {
                if (key == KEY_DOWN){
                    if (item == (strlen(Menu_000001)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                    else item ++;                        
                }
                if (key == KEY_UP){
                    if (item == 1) item = (strlen(Menu_000001)/SCREEN_CHAR_PER_LINE) - 1;
                    else item --;                        
                }
                LCD_display_menu_moveitem(item, Menu_000001);
                u32MenuStatus = (menu<<8)|item;
            }

            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000000);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }

            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000001)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000000);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--MF1_4B1K
                {
                    u16TotalSim = 0;
                    //read from MF1_4B1K.BIN
                    res_readfile = read_file_part(FAT12_FileName_MF1_4B1K, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/1024;  //4B1K
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000101);
                        //if (bLanguage)
                        {
                            //show current/total
                            LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                            LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                            //show uid
                            LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 4);
                        }
                        //read emulator tag's name in HZ
                        memset(HZ_line_buf, ' ', sizeof(HZ_line_buf));
                        res_readfile = HZread_line_by_index(FAT12_FileName_MF1_4B1K_NAME, (u16CurrentSim-1), HZ_line_buf, sizeof(HZ_line_buf), &u32HZCurrentLineSize);
                        if (res_readfile == FR_OK){
                            memset(&HZ_line_buf[u32HZCurrentLineSize], ' ', sizeof(HZ_line_buf)-u32HZCurrentLineSize);
                            //show hz name
                            LCD_partial_refresh_line(LCD_LINE_HZNAME0, HZ_line_buf);
                            LCD_partial_refresh_line(LCD_LINE_HZNAME1, HZ_line_buf);
                            LCD_set_line_color(LCD_LINE_HZNAME0, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_UPPER);
                            LCD_set_line_color(LCD_LINE_HZNAME1, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_LOWER);
                        }

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B1K);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 2)  //item--MF1_4B4K
                {
                    u16TotalSim = 0;
                    //read from MF1_4B4K.BIN
                    res_readfile = read_file_part(FAT12_FileName_MF1_4B4K, 0, 4096, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/4096;  //4B4K
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000102);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 4);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_4B4K);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 3)  //item--MF1_7B1K
                {
                    u16TotalSim = 0;
                    //read from MF1_7B1K.BIN
                    res_readfile = read_file_part(FAT12_FileName_MF1_7B1K, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/1024;  //7B1K
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000103);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 7);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B1K);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 4)  //item--MF1_7B4K
                {
                    u16TotalSim = 0;
                    //read from MF1_7B4K.BIN
                    res_readfile = read_file_part(FAT12_FileName_MF1_7B4K, 0, 4096, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/4096;  //7B4K
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000104);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 7);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_MIFARE1_7B4K);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 5)  //item--NTAG21X
                {
                    u16TotalSim = 0;
                    //read from NTAG21X.BIN
                    res_readfile = read_file_part(FAT12_FileName_NTAG21X, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/1024;  //max 1K
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000105);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 3);
                        LCD_partial_refresh_hex(2, 6, u8TagSimData, 4, 4);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 6)  //item--ISO15
                {
                    u16TotalSim = 0;
                    //read from ISO15.BIN
                    res_readfile = read_file_part(FAT12_FileName_ISO15, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/1024;  //max 1K
                        u16CurrentSim = 1;

                        X_15693_info(u8TagSimData, &u8ISO15Type, &u8ISO15BlockSize, &u8ISO15BlockCount);

                        LCD_display_menu(1, Menu_000106);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 8);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_ISO15);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 7)  //item--CHINA_ID-II
                {
                    u16TotalSim = 0;
                    //read from CHINA_ID.BIN
                    res_readfile = read_file_part(FAT12_FileName_CHINA_ID, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u16TotalSim = u32CurrentFileSize/1024;  //
                        u16CurrentSim = 1;

                        LCD_display_menu(1, Menu_000107);
                        //show current/total
                        LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                        LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                        //show uid
                        LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 4);

                        //enter emulator mode  -- trigger core1
                        X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_CHINA_II);
                        u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                        u32MenuStatus = (u32MenuStatus<<8)|0x01;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }
                else if (item == 8)  //item--Amiibo NTAG215
                {
                    //read key file
                    if (X_AmiiboLoadKeyFile()){
                        u16TotalSim = X_AmiiboDecryptSource(1);
                        if(u16TotalSim != 0){
                            u16CurrentSim = 1;

                            LCD_display_menu(1, Menu_000108);
                            //if (bLanguage)
                            {
                                //show current/total
                                LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                                LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                                //show uid
                                LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 3);
                                LCD_partial_refresh_hex(2, 6, u8TagSimData, 4, 4);
                            }

                            //read emulator tag's name in HZ
                            memset(HZ_line_buf, ' ', sizeof(HZ_line_buf));
                            res_readfile = HZread_line_by_index(FAT12_FileName_AMIIBO_DATA_NAME, (u16CurrentSim-1), HZ_line_buf, sizeof(HZ_line_buf), &u32HZCurrentLineSize);
                            if (res_readfile == FR_OK){
                                memset(&HZ_line_buf[u32HZCurrentLineSize], ' ', sizeof(HZ_line_buf)-u32HZCurrentLineSize);
                                //show hz name
                                LCD_partial_refresh_line(LCD_LINE_HZNAME0, HZ_line_buf);
                                LCD_partial_refresh_line(LCD_LINE_HZNAME1, HZ_line_buf);
                                LCD_set_line_color(LCD_LINE_HZNAME0, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_UPPER);
                                LCD_set_line_color(LCD_LINE_HZNAME1, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_LOWER);
                            }

                            //enter emulator mode  -- trigger core1
                            X_I2cSysReg.Mode = (SYS_REG_MODE_FILE_TAG|SYS_REG_MODE_TAG_NTAG21X);
                            u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;

                            u32MenuStatus = (u32MenuStatus<<8)|0x01;                        
                        }
                        else{
                            printf("can't open file: %d\n", res_readfile);
                            LCD_display_menu(3, Menu_0001xx_FileErr);

                            u32MenuStatus = (u32MenuStatus<<8)|0x03;                            
                        }
                    }
                    else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_display_menu(3, Menu_0001xx_FileErr);

                        u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    }
                }       
            }
        }
        break;
     
        case 0x000002:  //Reader menu
        {
            if( (key == KEY_UP) || (key == KEY_DOWN) )
            {
                if (key == KEY_DOWN)
                {
                    if (item == (strlen(Menu_000002)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                    else item ++;
                }
                if (key == KEY_UP)
                {
                    if (item == 1) item = (strlen(Menu_000002)/SCREEN_CHAR_PER_LINE - 1);
                    else item --;
                }
                LCD_display_menu_moveitem(item, Menu_000002);
                u32MenuStatus = (menu<<8)|item;

                if (item == 1)  //item--Reader
                {
                    bReaderScan = true;
                }
                else
                {
                    bReaderScan = false;
                }
            }

            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000000);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 

                bReaderScan = false;
            }

            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000002)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000000);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                    
                    bReaderScan = false;
                }  
            }
        }
        break;

        case 0x000003:  //Tools menu
        {
            if( (key == KEY_UP) || (key == KEY_DOWN) )
            {
                if (key == KEY_UP)
                {
                    if (item == 1) item = (strlen(Menu_000003)/SCREEN_CHAR_PER_LINE - 1);
                    else item --;
                }
                if (key == KEY_DOWN)
                {
                    if (item == (strlen(Menu_000003)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                    else item ++;                           
                }

                LCD_display_menu_moveitem(item, Menu_000003);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000000);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000003)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000000);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                    
                    bReaderScan = false;
                }
                else if (item == 1) {
                    LCD_display_menu(1, Menu_000301);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Nested
                }
                else if (item == 2) {
                    LCD_display_menu(1, Menu_000302);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //StaticNested
                }
                else if (item == 3) {
                    LCD_display_menu(1, Menu_000303);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //HardNested
                }
                else if (item == 4) {
                    LCD_display_menu(1, Menu_000304);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Darkside
                }
                else if (item == 5) {
                    u8SniffNonceCounter = 0;

                    LCD_display_menu(1, Menu_000305);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Tog-on Sniff
                }
                else if (item == 6) {
                    u8SniffNonceCounter = 0;

                    LCD_display_menu(1, Menu_000306);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Tog-off Sniff
                }
                else if (item == 7) {
                    u8SniffNonceCounter = 0;

                    LCD_display_menu(1, Menu_000307);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Dict
                }
                else if (item == 8) {
                    u8SniffNonceCounter = 0;

                    LCD_display_menu(1, Menu_000308);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Scan Type
                }
                else if (item == 9) {
                    LCD_display_menu(1, Menu_000309);
                    u32MenuStatus = (u32MenuStatus<<8)|0x01;

                    //Darkside
                }
                else
                {

                }  
            }
        }
        break;

        case 0x000004:
        {
            if( (key == KEY_UP) || (key == KEY_DOWN) )
            {
                if (key == KEY_DOWN)
                {
                    if (item == (strlen(Menu_000004)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                    else item ++;
                }
                if (key == KEY_UP)
                {
                    if (item == 1) item = (strlen(Menu_000004)/SCREEN_CHAR_PER_LINE - 1);
                    else item --;
                }
                LCD_display_menu_moveitem(item, Menu_000004);
                u32MenuStatus = (menu<<8)|item;                                
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000000);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000004)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000000);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Upgrade
                {
                    LCD_display_menu(2, Menu_000401);
                    u32MenuStatus = (u32MenuStatus<<8)|0x02;  
                }
                else if (item == 2)  //item--Format Disk 
                {
                    LCD_display_menu(2, Menu_000402);
                    u32MenuStatus = (u32MenuStatus<<8)|0x02;  
                }
                else if (item == 3)  //item--Reboot 
                {
                    LCD_display_menu(2, Menu_000403);
                    u32MenuStatus = (u32MenuStatus<<8)|0x02;  
                }
                else if (item == 4)  //item--Interface 
                {
                    LCD_display_menu(3, Menu_000404);
                    if (bInterface) LCD_partial_refresh_string(1,16,"V");
                    else LCD_partial_refresh_string(2,16,"V");
                    u32MenuStatus = (u32MenuStatus<<8)|0x03;  
                }
                else if (item == 5)  //item--LCD Contrast 
                {
                    LCD_display_menu(2, Menu_000405);
                    LCD_partial_refresh_dec(1, 0, LCD_get_backlight() , 3);
                    u32MenuStatus = (u32MenuStatus<<8)|0x02;  
                }
                else if (item == 6)  //item--USB Mode 
                {
                    LCD_display_menu(4, Menu_000406);
                    LCD_partial_refresh_string(usb_get_mode() + 1,16,"V");
                    u32MenuStatus = (u32MenuStatus<<8)|0x04;  
                }   
            }
        }
        break;

        case 0x000005:
        {
            if ( (key == KEY_ENTER)||(key == KEY_ESC) )
            {
                LCD_display_menu(menu&0x000000FF, Menu_000000);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
            }
        }
        break;

        case 0x000101:  //Emulator--MF1_4B1K menu
        case 0x000102:  //Emulator--MF1_4B4K menu
        case 0x000103:  //Emulator--MF1_7B1K menu
        case 0x000104:  //Emulator--MF1_7B4K menu
        case 0x000105:  //Emulator--NTAG21X menu
        case 0x000106:  //Emulator--ISO15 menu
        {
            printf("TotalSim: %d WriteFlag: %x\n", u16TotalSim, bTagDataWrite);
            if (u16TotalSim)
            {
                if (bTagDataWrite)
                {
                    printf("NFC write tag: %d Tagmode: %04X\n", u16CurrentSim, X_I2cSysReg.Mode);
                    X_NFCWriteTagData(u16CurrentSim);       
                }
                bTagDataWrite = false;

                if( (key == KEY_UP) || (key == KEY_DOWN) )
                {
                    if (u16TotalSim == 1)
                    {
                        ;
                    }
                    else
                    {
                        if (key == KEY_DOWN)
                        {
                            if (u16CurrentSim == u16TotalSim) u16CurrentSim = 1;
                            else u16CurrentSim ++;
                        }
                        if (key == KEY_UP)
                        {
                            if (u16CurrentSim == 1) u16CurrentSim = u16TotalSim;
                            else u16CurrentSim --;                            
                        }

                        printf("CurrentSim: %d\n", u16CurrentSim);                     
                        //refresh data
                        switch(menu)
                        {
                            case 0x000101:  //Emulator--MF1_4B1K menu
                                res_readfile = read_file_part(FAT12_FileName_MF1_4B1K, (u16CurrentSim-1)*1024, 1024, u8TagSimData, &u32CurrentFileSize);
                                break;
                            case 0x000102:  //Emulator--MF1_4B4K menu
                                res_readfile = read_file_part(FAT12_FileName_MF1_4B4K, (u16CurrentSim-1)*4096, 4096, u8TagSimData, &u32CurrentFileSize);
                                break;
                            case 0x000103:  //Emulator--MF1_7B1K menu
                                res_readfile = read_file_part(FAT12_FileName_MF1_7B1K, (u16CurrentSim-1)*1024, 1024, u8TagSimData, &u32CurrentFileSize);
                                break;
                            case 0x000104:  //Emulator--MF1_7B4K menu
                                res_readfile = read_file_part(FAT12_FileName_MF1_7B4K, (u16CurrentSim-1)*4096, 4096, u8TagSimData, &u32CurrentFileSize);
                                break;
                            case 0x000105:  //Emulator--NTAG21X menu
                                res_readfile = read_file_part(FAT12_FileName_NTAG21X, (u16CurrentSim-1)*1024, 1024, u8TagSimData, &u32CurrentFileSize);
                                break;
                            case 0x000106:  //Emulator--ISO15 menu
                                res_readfile = read_file_part(FAT12_FileName_ISO15, (u16CurrentSim-1)*1024, 1024, u8TagSimData, &u32CurrentFileSize);
                                X_15693_info(u8TagSimData, &u8ISO15Type, &u8ISO15BlockSize, &u8ISO15BlockCount);
                                break;
                            default:
                                break;
                        }
                        //if (bLanguage)
                        {
                            //show current/total
                            LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                            LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                            //show uid
                            switch(menu)
                            {
                                case 0x000101:  //Emulator--MF1_4B1K menu
                                case 0x000102:  //Emulator--MF1_4B4K menu
                                    LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 4);
                                    break;
                                case 0x000103:  //Emulator--MF1_7B1K menu
                                case 0x000104:  //Emulator--MF1_7B4K menu
                                    LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 7); 
                                    break;
                                case 0x000105:  //Emulator--NTAG21X menu
                                    LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 3);
                                    LCD_partial_refresh_hex(2, 6, u8TagSimData, 4, 4);
                                    break;
                                case 0x000106:  //Emulator--ISO15 menu
                                    LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 8);
                                    break;
                                default:
                                    break;
                            }
                            if (menu == 0x000101) //Emulator--MF1_4B1K menu
                            {
                                //read emulator tag's name in HZ
                                memset(HZ_line_buf, ' ', sizeof(HZ_line_buf));
                                res_readfile = HZread_line_by_index(FAT12_FileName_MF1_4B1K_NAME, (u16CurrentSim-1), HZ_line_buf, sizeof(HZ_line_buf), &u32HZCurrentLineSize);
                                if (res_readfile == FR_OK){
                                    memset(&HZ_line_buf[u32HZCurrentLineSize], ' ', sizeof(HZ_line_buf)-u32HZCurrentLineSize);
                                    //show hz name
                                    LCD_partial_refresh_line(LCD_LINE_HZNAME0, HZ_line_buf);
                                    LCD_partial_refresh_line(LCD_LINE_HZNAME1, HZ_line_buf);
                                    LCD_set_line_color(LCD_LINE_HZNAME0, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_UPPER);
                                    LCD_set_line_color(LCD_LINE_HZNAME1, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_LOWER);
                                }
                            }
                        }
                    }
                }
                if ( (key == KEY_ENTER)||(key == KEY_ESC) )
                {
                    //quit emulator mode
                    X_I2cSysReg.Mode = (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE);
                    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
                    
                    LCD_display_menu(menu&0x000000FF, Menu_000001);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
                }
            }
            else  //file error
            {
                if(key == KEY_ESC)
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000001);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
                }
                if(key == KEY_ENTER)
                {
                    if(item == (strlen(Menu_0001xx_FileErr)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                    {
                        LCD_display_menu(menu&0x000000FF, Menu_000001);
                        u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                    }  
                }                
            }

        }
        break;

        case 0x000107:  //Emulator--CHINA_ID-II menu
        {
            printf("TotalSim: %d\n", u16TotalSim);
            if (u16TotalSim)
            {

            }
            else  //file error
            {
                if(key == KEY_ESC)
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000001);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
                }
                if(key == KEY_ENTER)
                {
                    if(item == (strlen(Menu_0001xx_FileErr)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                    {
                        LCD_display_menu(menu&0x000000FF, Menu_000001);
                        u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                    }  
                }                
            }

        }
        break;

        case 0x000108:  //Emulator--Amiibo menu
        {
            printf("TotalSim: %d WriteFlag: %x\n", u16TotalSim, bTagDataWrite);
            if (u16TotalSim)
            {
                if (bTagDataWrite)
                {
                    printf("NFC write tag: %d Tagmode: %04X\n", u16CurrentSim, X_I2cSysReg.Mode);
                    X_NFCWriteTagData(u16CurrentSim);       
                }
                bTagDataWrite = false;

                if( (key == KEY_UP) || (key == KEY_DOWN) || (key == KEY_ENTER_LONG))
                {
                    if (u16TotalSim == 1)
                    {
                        ;
                    }
                    else
                    {
                        if (key == KEY_DOWN)
                        {
                            if (u16CurrentSim == u16TotalSim) u16CurrentSim = 1;
                            else u16CurrentSim ++;
                        }
                        if (key == KEY_UP)
                        {
                            if (u16CurrentSim == 1) u16CurrentSim = u16TotalSim;
                            else u16CurrentSim --;                            
                        }

                        printf("CurrentSim: %d\n", u16CurrentSim);                     
                        //refresh data
                        X_AmiiboDecryptSource(u16CurrentSim);
                        X_AmiiboEncryptNewUid();
                        //if (bLanguage)
                        {
                            //show current/total
                            LCD_partial_refresh_dec(1, 3, u16CurrentSim, 4);
                            LCD_partial_refresh_dec(1, 8, u16TotalSim, 4);
                            //show uid
                            LCD_partial_refresh_hex(2, 0, u8TagSimData, 0, 3);
                            LCD_partial_refresh_hex(2, 6, u8TagSimData, 4, 4);
                        }
                        //read emulator tag's name in HZ
                        memset(HZ_line_buf, ' ', sizeof(HZ_line_buf));
                        res_readfile = HZread_line_by_index(FAT12_FileName_AMIIBO_DATA_NAME, (u16CurrentSim-1), HZ_line_buf, sizeof(HZ_line_buf), &u32HZCurrentLineSize);
                        if (res_readfile == FR_OK){
                            memset(&HZ_line_buf[u32HZCurrentLineSize], ' ', sizeof(HZ_line_buf)-u32HZCurrentLineSize);
                            //show hz name
                            LCD_partial_refresh_line(LCD_LINE_HZNAME0, HZ_line_buf);
                            LCD_partial_refresh_line(LCD_LINE_HZNAME1, HZ_line_buf);
                            LCD_set_line_color(LCD_LINE_HZNAME0, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_UPPER);
                            LCD_set_line_color(LCD_LINE_HZNAME1, BACK_GROUND_COLOR, DEFAULT_ITEM_COLOR, DOT_HZ_LOWER);
                        }
                    }
                }
                if ( (key == KEY_ENTER)||(key == KEY_ESC) )
                {
                    //quit emulator mode
                    X_I2cSysReg.Mode = (SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE);
                    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
                    
                    LCD_display_menu(menu&0x000000FF, Menu_000001);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
                }
            }
            else  //file error
            {
                if(key == KEY_ESC)
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000001);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
                }
                if(key == KEY_ENTER)
                {
                    if(item == (strlen(Menu_0001xx_FileErr)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                    {
                        LCD_display_menu(menu&0x000000FF, Menu_000001);
                        u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                    }  
                }                
            }

        }
        break;

        case 0x000301:  //Tools Nested
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000301)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000301);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000301)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000301);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000003);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000301)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Scan 
                {
                    if (Mfkey_read_OneToAll()){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_NESTED;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }
                    else{
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");   
                    }
                }
                else if (item == 2)  //crack
                {
                    X_I2cSysReg.Command = SYS_REG_COMMAND_NESTED_CRACK;
                    u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                    u16NestedTimerCounter = 1;
                }  
            }            
        }
        break;

        case 0x000302:  //Tools StaticNested
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000302)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000302);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000302)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000302);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000003);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000302)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Scan 
                {
                    if (Mfkey_read_OneToAll()){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_STATICNESTED;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }
                    else{
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");   
                    }
                } 
                else if (item == 2)  //crack
                {
                    X_I2cSysReg.Command = SYS_REG_COMMAND_STATICNESTED_CRACK;
                    u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                    u16StaticNestedTimerCounter = 1;
                } 
            }            
        }
        break;

        case 0x000303:  //Tools HardNested
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000303)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000303);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000303)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000303);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000003);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000303)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Scan 
                {
                    //write Shortcut Command
                    X_I2cSysReg.Command = SYS_REG_COMMAND_HARDNESTED;
                    u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;
                }
 
            }            
        }
        break;

        case 0x000304:  //Tools Darkside
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000304)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000304);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000304)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000304);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                LCD_display_menu(menu&0x000000FF, Menu_000003);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF); 
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000304)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Scan 
                {
                    if (Mfkey_read_OneToAll()){
                        u16DarkSideCollectStatus = 0x0000;
                        bDarkSideCollect = true;
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_DARKSIDE;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                         
                    }
                    else{
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");   
                    }
                }
                else if (item == 2)  //crack
                {
                    X_I2cSysReg.Command = SYS_REG_COMMAND_DARKSIDE_CRACK;
                    u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                    u16DarkSideTimerCounter = 1;
                }  
            }            
        }
        break;

        case 0x000305:  //Tools Tag-on Sniff
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000305)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                //LCD_display_menu_moveitem(item, Menu_000305);
                //u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000305)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                //LCD_display_menu_moveitem(item, Menu_000305);
                //u32MenuStatus = (menu<<8)|item;
            }
            if ( (key == KEY_DOWN)||(key == KEY_UP) )
            {
                LCD_display_menu_moveitem(item, Menu_000305);
                u32MenuStatus = (menu<<8)|item;   
            }
            if(key == KEY_ESC)
            {
                //quite "Tag-on Sniff" mode
                if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGON)
                {
                    //write Shortcut Command
                    X_I2cSysReg.Command = SYS_REG_COMMAND_TAGONSNIFF_Q;
                    u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                }

                LCD_display_menu(menu&0x000000FF, Menu_000003);
                u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);     
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000305)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    //quite "Tag-on Sniff" mode
                    if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGON)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGONSNIFF_Q;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }

                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);     
                }
                else if (item == 1)  //item--Start 
                {
                    if (u8SniffNonceCounter == 0)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGONSNIFF;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;
                    }
                }
                else if (item == 2)  //crack
                {
                    //quite "Tag-on Sniff" mode
                    if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGON)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGONSNIFF_Q;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }

                    printf("Mfkey64 nonces: 0x%02x\n", u8SniffNonceCounter);
                    if (u8SniffNonceCounter & 0x80) {  //sniff OK
                        printf("Mfkey64 write file\n");
                        sleep_ms(10);
                        // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
                        multicore_reset_core1();
                        write_file_part(FAT12_FileName_SNIFFOFF, 1024, sizeof(ar_nr_all), ar_nr_all);
                        // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
                        multicore_launch_core1(core1_entry);
                    } 
                    
                    IOO_NFC_LED_OFF;
                    sleep_ms(10);

                    //read SNIFFOFF.BIN
                    res_readfile = read_file_part(FAT12_FileName_SNIFFOFF, 1024, sizeof(ar_nr_all), ar_nr_all, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_MFKEY64;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                        u16MfkeyTimerCounter = 1;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    }                     
                } 
            }            
        }
        break;

        case 0x000306:  //Tools Tag-off Sniff
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000306)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                //LCD_display_menu_moveitem(item, Menu_000306);
                //u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000306)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                //LCD_display_menu_moveitem(item, Menu_000306);
                //u32MenuStatus = (menu<<8)|item;
            }
            if ( (key == KEY_DOWN)||(key == KEY_UP) )
            {
                LCD_display_menu_moveitem(item, Menu_000306);
                u32MenuStatus = (menu<<8)|item;    
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000306)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    //quite "Tag-off Sniff" mode
                    if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGOFF)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGOFFSNIFF_Q;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }

                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);    
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000306)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    //quite "Tag-off Sniff" mode
                    if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGOFF)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGOFFSNIFF_Q;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }

                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);    
                }
                else if (item == 1)  //item--Start 
                {
                    if (u8SniffNonceCounter == 0)
                    {
                        //read SNIFFOFF.BIN
                        res_readfile = read_file_part(FAT12_FileName_SNIFFOFF, 0, 1024, u8TagSimData, &u32CurrentFileSize);
                        if (res_readfile == FR_OK){
                            //show uid
                            LCD_partial_refresh_string(LCD_LINE_UID, 0, "UID:");
                            LCD_partial_refresh_hex(LCD_LINE_UID, 4, u8TagSimData, 0, 4);
                            //write Shortcut Command
                            X_I2cSysReg.Command = SYS_REG_COMMAND_TAGOFFSNIFF;
                            u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;
                        } else {
                            printf("can't open file: %d\n", res_readfile);
                            LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                        }                        
                    }
                    //else{
                    //    u8SniffNonceCounter = 0;
                    //}    
                }
                else if (item == 2)  //crack
                {
                    //quite "Tag-off Sniff" mode
                    if (u8TagMf1Mode == TAG_MIFARE1_SNIFF_TAGOFF)
                    {
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_TAGOFFSNIFF_Q;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }

                    printf("Mfkey32 nonces: 0x%02x\n", u8SniffNonceCounter);
                    if (u8SniffNonceCounter & 0x80) {  //sniff OK
                        printf("Mfkey32 write file\n");
                        sleep_ms(10);
                        // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
                        multicore_reset_core1();
                        write_file_part(FAT12_FileName_SNIFFOFF, 1024 + sizeof(ar_nr_all), sizeof(ar_nr_resp), ar_nr_resp);
                        // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
                        multicore_launch_core1(core1_entry);
                    }
                    IOO_NFC_LED_OFF;
                    sleep_ms(10); 

                    //read SNIFFOFF.BIN
                    res_readfile = read_file_part(FAT12_FileName_SNIFFOFF, 1024 + sizeof(ar_nr_all), sizeof(ar_nr_resp), ar_nr_resp, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_MFKEY32;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                        u16MfkeyTimerCounter = 1;
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    }                     
                } 
            }            
        }
        break;

        case 0x000307:  //Tools Dict
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000307)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000307);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000307)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000307);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000307)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    //quite "Dict" mode
                    //write Shortcut Command
                    X_I2cSysReg.Mf1CrackStatus = 0;  //clear status

                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000307)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    //quite "Dict" mode
                    //write Shortcut Command
                    X_I2cSysReg.Mf1CrackStatus = 0;  //clear status

                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                }
                else if (item == 1)  //item--Start 
                {
                    
                    //read MF1_DICT.NFC
                    res_readfile = Mfkey_line_read_by_index(FAT12_FileName_MF1_Dict, 0, 512, p64_mf_key_file, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        
                        printf("read key: %lu\n", u32CurrentFileSize);
                        //for (uint32_t i = 0; i < u32CurrentFileSize; i++) {
                        //    printf("key[%lu] = 0x%016llX\n", i, p64_mf_key_file[i]);
                        //}
                        X_I2cSysReg.Command = SYS_REG_COMMAND_DICT;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;

                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    } 
                    
                    //X_I2cSysReg.Command = SYS_REG_COMMAND_DICT;
                    //u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                    
                }
            }            
        }
        break;

        case 0x000308:  //Tools Scan_Mf1
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000308)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000308);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000308)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000308);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000308)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000308)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);
                }
                else if (item == 1)  //item--Normal 
                {
                    if (Mfkey_read_OneToAll()){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_SCAN_MF1;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }
                    else{
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");   
                    }                          
                }
            }            
        }
        break;

        case 0x000309:  //Tools FDT
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000309)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000309);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000309)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000309);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000309)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000309)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000003);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Scan 
                {
                    if (Mfkey_read_OneToAll()){
                        //write Shortcut Command
                        X_I2cSysReg.Command = SYS_REG_COMMAND_FDT_MF1;
                        u32I2cSwapCore0 = (I2cSysReg_Shortcut_Addr << 16) | 0x02;                        
                    }
                    else{
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");   
                    }
                } 
            }            
        }
        break;

        case 0x000401:  //Upgrade -- DFU
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000401)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000401);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000401)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000401);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000401)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000401)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--DFU Mode 
                {
                    LCD_display_menu(3, Menu_000401_status);
                    u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    //reboot to bootsel
                    reset_usb_boot(0, 0);  
                } 
            }
        }
        break;

        case 0x000402:  //Format Disk --
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000402)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000402);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000402)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000402);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000402)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000402)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Format Disk 
                {
                    LCD_display_menu(3, Menu_000402_status);
                    u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    // 参数1(pc): 设为0，表示执行标准启动流程 (从Flash开始)
                    // 参数2(sp): 设为0，将被忽略
                    // 参数3(delay_ms): 延迟10000ms后重启，给一个小延迟让系统稳定
                    watchdog_reboot(0, 0, 1000);
                    flash_fat_initialize();
                    //watchdog_reboot(0, 0, 1000);
                } 
            }
        }
        break;

        case 0x000403:  //Reboot --
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000403)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000403);
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000403)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000403);
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000403)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000403)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Reboot 
                {
                    LCD_display_menu(3, Menu_000403_status);
                    u32MenuStatus = (u32MenuStatus<<8)|0x03;
                    // 参数1(pc): 设为0，表示执行标准启动流程 (从Flash开始)
                    // 参数2(sp): 设为0，将被忽略
                    // 参数3(delay_ms): 延迟1000ms后重启，给一个小延迟让系统稳定
                    watchdog_hw->scratch[2] = APP_REBOOT_MAGIC;
                    watchdog_reboot(0, 0, 1000);
                } 
            }
        }
        break;

        case 0x000404:  //Interface --
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000404)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000404);
                if (bInterface) LCD_partial_refresh_string(1,16,"V");
                else LCD_partial_refresh_string(2,16,"V");
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000404)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000404);
                if (bInterface) LCD_partial_refresh_string(1,16,"V");
                else LCD_partial_refresh_string(2,16,"V");
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000404)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000404)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--Interface USB 
                {
                    LCD_set_ble(BLE_CMD_BLEOFF);
                    bInterface = true;
                    LCD_partial_refresh_string(1,16,"V");
                    LCD_partial_refresh_string(2,16," ");   
                }
                else if (item == 2)  //item--Interface BLE 
                {
                    LCD_set_ble(BLE_CMD_BLEON);
                    bInterface = false;
                    LCD_partial_refresh_string(2,16,"V");
                    LCD_partial_refresh_string(1,16," ");    
                } 
            }
        }
        break;

        case 0x000405:  //LCD Contrast --
        {
            uint8_t backlight;
            if (key == KEY_DOWN)
            {
                backlight = LCD_get_backlight();
                if (backlight < 0xF8)
                {
                    backlight += 0x08;
                    LCD_set_backlight(backlight);
                }
                LCD_partial_refresh_dec(1, 0, backlight , 3);   
            }
            if (key == KEY_UP)
            {
                backlight = LCD_get_backlight();
                if (backlight > 0x20)
                {
                    backlight -= 0x08;
                    LCD_set_backlight(backlight);
                }
                LCD_partial_refresh_dec(1, 0, backlight , 3);   
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000405)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000405)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
        }
        break;

        case 0x000406:  //USB Mode --
        {
            if (key == KEY_DOWN)
            {
                if (item == (strlen(Menu_000406)/SCREEN_CHAR_PER_LINE) - 1) item = 1;
                else item ++;
                LCD_display_menu_moveitem(item, Menu_000406);
                //LCD_partial_refresh_string(usb_get_mode() + 1,16,"V");
                u32MenuStatus = (menu<<8)|item;
            }
            if (key == KEY_UP)
            {
                if (item == 1) item = (strlen(Menu_000406)/SCREEN_CHAR_PER_LINE - 1);
                else item --;
                LCD_display_menu_moveitem(item, Menu_000406);
                //LCD_partial_refresh_string(usb_get_mode() + 1,16,"V");
                u32MenuStatus = (menu<<8)|item;
            }
            if(key == KEY_ESC)
            {
                //if(item == (strlen(Menu_000406)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
            }
            if(key == KEY_ENTER)
            {
                if(item == (strlen(Menu_000406)/SCREEN_CHAR_PER_LINE) - 1)  //back to upper menu
                {
                    LCD_display_menu(menu&0x000000FF, Menu_000004);
                    u32MenuStatus = ((u32MenuStatus&0xFFFF0000)>>8)|(menu&0x000000FF);  
                }
                else if (item == 1)  //item--MSC+CDC Mode
                {
                    //read README.TXT
                    res_readfile = read_file_part("README.TXT", 0, 16, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u8TagSimData[0] = 'R';
                        u8TagSimData[1] = 'E';  
                        u8TagSimData[2] = 'S';
                        write_file_part("README.TXT", 0, 16, u8TagSimData); 
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    } 
                    
                    LCD_partial_refresh_string(1,16,"V");
                    LCD_partial_refresh_string(2,16," "); 
                    LCD_partial_refresh_string(3,16," ");   
                }
                else if (item == 2)  //item--MSC Mode
                {
                    //read README.TXT
                    res_readfile = read_file_part("README.TXT", 0, 16, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u8TagSimData[0] = 'M';
                        u8TagSimData[1] = 'S';  
                        u8TagSimData[2] = 'C';
                        write_file_part("README.TXT", 0, 16, u8TagSimData); 
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    }

                    LCD_partial_refresh_string(2,16,"V");
                    LCD_partial_refresh_string(1,16," "); 
                    LCD_partial_refresh_string(3,16," ");    
                } 
                else if (item == 3)  //item--CDC Mode 
                {
                    //read README.TXT
                    res_readfile = read_file_part("README.TXT", 0, 16, u8TagSimData, &u32CurrentFileSize);
                    if (res_readfile == FR_OK){
                        u8TagSimData[0] = 'C';
                        u8TagSimData[1] = 'D';  
                        u8TagSimData[2] = 'C';
                        write_file_part("README.TXT", 0, 16, u8TagSimData); 
                    } else {
                        printf("can't open file: %d\n", res_readfile);
                        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
                    }
                    
                    LCD_partial_refresh_string(3,16,"V");
                    LCD_partial_refresh_string(1,16," "); 
                    LCD_partial_refresh_string(2,16," ");    
                } 
            }
        }
        break;
    }
}

extern uint8_t u8I2cDataBuf[256];  //the buffer to store the data received from I2C master

/* ---------- GetVersion 响应结构体 ---------- */
typedef struct {
    uint8_t fixed_header;        /* Byte 0: 固定头部 - 0x00 */
    uint8_t vendor_id;           /* Byte 1: 厂商 ID */
    uint8_t product_type;        /* Byte 2: 产品类型（低半字节是关键） */
    uint8_t product_subtype;     /* Byte 3: 产品子类型 */
    uint8_t major_version;       /* Byte 4: 主版本号 */
    uint8_t minor_version;       /* Byte 5: 次版本号 */
    uint8_t storage_size;        /* Byte 6: 存储大小编码 */
    uint8_t protocol_type;       /* Byte 7: 协议类型 */
    bool     valid;              /* 响应是否有效 */
} get_version_response_t;

static void X_ScanRFOff()  //useless
{
    //write RFOn register to OFF RF field
    X_I2cMiscReg.RFOn = MISC_REG_RFON_OFF;
    u32I2cSwapCore0 = (I2cMiscReg_SetRFOn_Addr << 16) | 0x01;
    sleep_ms(1);
    //X_NFCFiledOff();
}

static void X_ScanResetCore1()
{
    // 1. 复位 Core 1（它会彻底停止，不再访问 Flash）
    multicore_reset_core1();
    sleep_ms(1);
    // 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）
    multicore_launch_core1(core1_entry);
    sleep_ms(1);
}

static int16_t X_ScanISO14A()
{
    uint8_t cmd_buf[18], rx_buf[18], uid[10], m_crc, uid_size=4, sak;
    uint16_t rx_len, nfc_status, i;
    int16_t val;

    //write mode register to ISO14443A reader mode
    //set to default mode
    X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);
    //set to reader mode, no tag type enabled
    X_I2cSysReg.Mode = SYS_REG_MODE_READER|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);

    //write RF config register
    X_I2cSysReg.RfConfig = SYS_REG_RFCONFIG_READER_ISO14A_106K|SYS_REG_RFCONFIG_TAG_ISO14443A_106K;

    //write FWI register
    X_I2cSysReg.FWI = 0x0009;

    //write TxCrcEn register
    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_DISABLE;
    //write RxCrcEn register
    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_DISABLE;
   //write TxLastBit register
    X_I2cMiscReg.TxLastBit = MISC_REG_TXLASTBIT_DEFAULT;
    //write Thru register
    X_I2cMiscReg.Thru = MISC_REG_THRU_DISABLE;

    //write RFOn register
    X_I2cMiscReg.RFOn = MISC_REG_RFON_ON;
    u32I2cSwapCore0 = (I2cMiscReg_SetRFOn_Addr << 16) | 0x01;
    sleep_ms(10);

    //write 7bits command to FIFO, for example, REQA-WUPA command
    //write TxCrcEn register
    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_DISABLE;
    //write RxCrcEn register
    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_DISABLE;
   //write TxLastBit register
    X_I2cMiscReg.TxLastBit = MISC_REG_TXLASTBIT_7;

    for (i=0;i<3;i++){
        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
        u8I2cDataBuf[0] = 0x52; //REQA command
        u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x01;  //write 1 byte to FIFO
        sleep_ms(2);  //实际0.35ms
        nfc_status = X_I2cSysReg.NFCStatus;
        if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
            rx_len = X_I2cSysReg.RxLen;
            if (rx_len == 2) {
                printf("ATQA: %02X %02X\n", u8I2cDataBuf[0], u8I2cDataBuf[1]);
                break;
            }
        }
    }
    if (i == 3){
        val = -1;
        goto __exit;
    }

    //write TxLastBit register
    X_I2cMiscReg.TxLastBit = MISC_REG_TXLASTBIT_0;

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x93; //Anticollision command
    u8I2cDataBuf[1] = 0x20; //NV
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x02;  //write 2 bytes to FIFO
    sleep_ms(3);  //实际0.7ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len == 5) {
            printf("UID: ");
            for (i = 0; i < 5; i++) {
                uid[i] = u8I2cDataBuf[i];
                printf("%02X ", uid[i]);
            }
            printf("\n");
            m_crc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
            if (m_crc != uid[4]) {
                printf("XOR error: calculated %02X, received %02X\n", m_crc, uid[4]);
                val = -5;
                goto __exit;
            }
        }
        else{
            val = -4;
            goto __exit;
        }
    }
    else {
        val = -3;
        goto __exit;
    }

    if (uid[0] == 0x88){
        uid_size = 7;
        //write TxCrcEn register
        X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_14A_ENABLE;
        //write RxCrcEn register
        X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_14A_ENABLE;

        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
        u8I2cDataBuf[0] = 0x93; //Anticollision command
        u8I2cDataBuf[1] = 0x70; //NV
        u8I2cDataBuf[2] = uid[0]; //0x88
        u8I2cDataBuf[3] = uid[1]; //UID0
        u8I2cDataBuf[4] = uid[2]; //UID1
        u8I2cDataBuf[5] = uid[3]; //UID22
        u8I2cDataBuf[6] = uid[4]; //BBC1
        u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x07;  //write 7 bytes to FIFO
        sleep_ms(5);  //实际1.15ms
        nfc_status = X_I2cSysReg.NFCStatus;
        if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
            rx_len = X_I2cSysReg.RxLen;
            if (rx_len == 1){
                printf("SEL-SAK-CL1: %02x \n", u8I2cDataBuf[0]);
                {
                    //write TxCrcEn register
                    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_DISABLE;
                    //write RxCrcEn register
                    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_DISABLE;

                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
                    u8I2cDataBuf[0] = 0x95; //Anticollision command
                    u8I2cDataBuf[1] = 0x20; //NV
                    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x02;  //write 2 bytes to FIFO
                    sleep_ms(3);  //实际0.7ms3
                    nfc_status = X_I2cSysReg.NFCStatus;
                    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
                        rx_len = X_I2cSysReg.RxLen;
                        if (rx_len == 5) {
                            printf("UID: ");
                            for (i = 0; i < 5; i++) {
                                uid[5+i] = u8I2cDataBuf[i];
                                printf("%02X ", uid[5+i]);
                            }
                            printf("\n");
                            m_crc = uid[5] ^ uid[6] ^ uid[7] ^ uid[8];
                            if (m_crc != uid[9]) {
                                printf("XOR error: calculated %02X, received %02X\n", m_crc, uid[9]);
                                val = -25;
                                goto __exit;
                            }
                            else{
                                    //write TxCrcEn register
                                    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_14A_ENABLE;
                                    //write RxCrcEn register
                                    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_14A_ENABLE;

                                    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
                                    u8I2cDataBuf[0] = 0x95; //Anticollision command
                                    u8I2cDataBuf[1] = 0x70; //NV
                                    u8I2cDataBuf[2] = uid[5]; //UID3
                                    u8I2cDataBuf[3] = uid[6]; //UID4
                                    u8I2cDataBuf[4] = uid[7]; //UID5
                                    u8I2cDataBuf[5] = uid[8]; //UID6
                                    u8I2cDataBuf[6] = uid[9]; //BBC2
                                    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x07;  //write 7 bytes to FIFO
                                    sleep_ms(5);  //实际1.15ms
                                    nfc_status = X_I2cSysReg.NFCStatus;
                                    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
                                        rx_len = X_I2cSysReg.RxLen;
                                        if (rx_len == 1){
                                            printf("SEL-SAK-CL2: %02x \n", u8I2cDataBuf[0]);
                                            sak = u8I2cDataBuf[0];
                                        }
                                        else{
                                            val = -26;
                                            goto __exit;
                                        }
                                    }
                                    else {
                                        val = -27;
                                        goto __exit;
                                    }
                            }
                        }
                        else{
                            val = -24;
                            goto __exit;
                        }
                    }
                    else {
                        val = -23;
                        goto __exit;
                    }
                }
            }
            else
            {
                val = -7;
                goto __exit;
            }
        }
        else {
            printf("SEL-SAK-CL1 status: %04X", nfc_status);
            val = -6;
            goto __exit;
        }
    }
    else {
        uid_size = 4;
        //write TxCrcEn register
        X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_14A_ENABLE;
        //write RxCrcEn register
        X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_14A_ENABLE;

        X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
        u8I2cDataBuf[0] = 0x93; //Anticollision command
        u8I2cDataBuf[1] = 0x70; //NV
        u8I2cDataBuf[2] = uid[0]; //UID0
        u8I2cDataBuf[3] = uid[1]; //UID1
        u8I2cDataBuf[4] = uid[2]; //UID2
        u8I2cDataBuf[5] = uid[3]; //UID3
        u8I2cDataBuf[6] = uid[4]; //BBC
        u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x07;  //write 7 bytes to FIFO
        sleep_ms(5);  //actual 1.15ms
        nfc_status = X_I2cSysReg.NFCStatus;
        if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
            rx_len = X_I2cSysReg.RxLen;
            if (rx_len == 1){
                printf("SEL-SAK-CL: %02x \n", u8I2cDataBuf[0]);
                {
                    sak = u8I2cDataBuf[0];   
                }
            }
            else
            {
                val = -7;
                goto __exit;
            }
        }
        else{
            printf("SEL-SAK-CL status: %04X", nfc_status);
            val = -8;
            goto __exit;    
        }
    }

    //return 0;
    val = 0;

    LCD_set_buzzeron(24000, 10);
    if (uid_size == 7){
        LCD_partial_refresh_hex(LCD_LINE_UID, 0, uid, 1, 3); 
        LCD_partial_refresh_hex(LCD_LINE_UID, 6, uid, 5, 4);
        LCD_partial_refresh_string(LCD_LINE_UID, 14, "      ");       
    }
    if (uid_size == 4){
        LCD_partial_refresh_hex(LCD_LINE_UID, 0, uid, 0, 4);
        LCD_partial_refresh_string(LCD_LINE_UID, 8, "            ");        
    }


    //GetVersion command (optional, for further identification)
    get_version_response_t version_response;
    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x60; //GetVersion command
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x01;  //write 1 byte to FIFO
    sleep_ms(5);  //实际1.25ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len == 8){
            printf("GetVersion: ");
            for (i = 0; i < 8; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
            version_response.fixed_header = u8I2cDataBuf[0];
            version_response.vendor_id = u8I2cDataBuf[1];
            version_response.product_type = u8I2cDataBuf[2];
            version_response.product_subtype = u8I2cDataBuf[3];
            version_response.major_version = u8I2cDataBuf[4];
            version_response.minor_version = u8I2cDataBuf[5];
            version_response.storage_size = u8I2cDataBuf[6];
            version_response.protocol_type = u8I2cDataBuf[7];
            version_response.valid = true;
        }
    }
    else {
        printf("GetVersion status: %04X\n", X_I2cSysReg.NFCStatus);
        version_response.valid = false;
    }
    
/*==============================================================================
 * SAK编码规则 (AN10833 Table 5):
 *   - MIFARE Ultralight C:  SAK = 0x00 (双倍UID)
 *   - MIFARE Classic 1K:    SAK = 0x08 (bit4 = 1)
 *   - MIFARE Classic 4K:    SAK = 0x18 (bit5, bit4 = 1)
 *   - MIFARE Classic 1K CL2: SAK = 0x08 (双倍UID, Cascade Level 2)
 *   - MIFARE Classic 4K CL2: SAK = 0x18 (双倍UID, Cascade Level 2)
 *   - MIFARE Plus:          SAK = 0x08 或 0x18
 *   - MIFARE DESFire:       SAK = 0x20 (bit6 = 1)
 *   - 支持ISO14443-4:      SAK bit6 = 1
 *   - 支持NFC:             SAK bit7 = 1
 *============================================================================*/

   
    /* 先区分MIFARE Ultralight C和Ntag21x */
    if(version_response.valid == true){
        uint8_t product_low = version_response.product_type & 0x0F;  /* 低半字节 */
        uint8_t subtype     = version_response.product_subtype;
        uint8_t major_ver   = version_response.major_version;
        uint8_t storage     = version_response.storage_size;

        /* 首先区分大系列：看 product_low */
        if (product_low == 0x04) {  /* NTAG 系列 */
            if (subtype == 0x02 && major_ver == 0x01) {
                if (storage == 0x0F){
                    printf("NTAG213 detected\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "NTAG213:           ");    
                }      
                else if (storage == 0x11){
                    printf("NTAG215 detected\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "NTAG215:           ");  
                } 
                else if (storage == 0x13){
                    printf("NTAG216 detected\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "NTAG216:           ");  
                } 
                else{
                    printf("NTAG (unknown)\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Unknown NTAG:      ");
                }
            }
            else{
                printf("NTAG (unknown)\n");
                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Unknown NTAG:      ");
            }
        }
        else if (product_low == 0x03) {  /* MIFARE Ultralight 系列 */
            /* 判断是否为 EV1 */
            if (major_ver == 0x01) {
                if (storage == 0x0B){
                    printf("MIFARE Ultralight EV1 (48B) detected\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_UL EV1:         ");
                }      
                else if (storage == 0x0E){
                    printf("MIFARE Ultralight EV1 (128B) detected\n");
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_UL EV1:         ");    
                } 
                else{
                    printf("MIFARE Ultralight EV1 (unknown) detected\n"); 
                    LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_UL EV1:         ");   
                }                      
            } else {
                /* 可能为 Ultralight C 或更老版本，需结合其他信息 */
                printf("MIFARE Ultralight (legacy) detected\n");
                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_UL Legacy:      ");
            }    
        }
        
        goto __exit;        
    }

    else{
        /* MIFARE Classic 1K (单倍UID): SAK=0x08 (仅bit4=1) */
        if (sak== 0x08 && uid_size == 4) {
            printf("MIFARE Classic 1K detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF1_4B1K:          ");
            goto __exit;
        }
        
        /* MIFARE Classic 4K (单倍UID): SAK=0x18 (bit5和bit4=1) */
        if (sak == 0x18 && uid_size == 4) {
            printf("MIFARE Classic 4K detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF1_4B4K:          ");
            goto __exit;
        }
        
        /* MIFARE Classic 1K (双倍UID, CL2): SAK=0x08, 7字节UID */
        if (sak == 0x08 && uid_size == 7) {
            printf("MIFARE Classic 1K CL2 detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF1_7B1K:          ");
            goto __exit;
        }
        
        /* MIFARE Classic 4K (双倍UID, CL2): SAK=0x18, 7字节UID */
        if (sak == 0x18 && uid_size == 7) {
            printf("MIFARE Classic 4K CL2 detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF1_7B4K:          ");
            goto __exit;
        }
        
        /* MIFARE DESFire / DESFire EV1: SAK=0x20 (bit6=1) */
        if (sak == 0x20) {
            printf("MIFARE DESFire / DESFire EV1 detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_DESFire:        ");
            goto __exit;
        }
        
        /* SmartMX with MIFARE Classic: SAK=0x28 (bit6 + bit4) */
        if (sak == 0x28) {
            printf("SmartMX with MIFARE Classic detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_SmartMX:        ");
            goto __exit;
        }

        //Ultralight or NTAG
        if (sak == 0x00){ 
            printf("Ultralight or NTAG detected\n");
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "MF_UL Legacy:      ");
            goto __exit;
        }

        printf("Unknown card type detected: SAK=0x%02X, UID size=%d\n", sak, uid_size);
        LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Unknown ISO14A:    ");        
    }

__exit:

    X_ScanRFOff();
    return val;
}

static int16_t X_ScanISO14B()
{
    uint8_t rx_buf[256], uid[8];
    uint16_t rx_len, nfc_status, i;
    int16_t val;

    //write mode register to ISO14443B reader mode
    //set to default mode
    X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(10);
    //set to reader mode, no tag type enabled
    X_I2cSysReg.Mode = SYS_REG_MODE_READER|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);

    //write RF config register
    X_I2cSysReg.RfConfig = SYS_REG_RFCONFIG_READER_ISO14B_106K|SYS_REG_RFCONFIG_TAG_ISO14443B_106K;

    //write TxCrcEn register
    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_14B_ENABLE;
    //write RxCrcEn register
    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_14B_ENABLE;

    //write FWI register
    X_I2cSysReg.FWI = 0x0000;
    //write EGT register, only valid when 14B is enabled
    X_I2cMiscReg.EGT = MISC_REG_EGT_6;
    
    //write RFOn register
    X_I2cMiscReg.RFOn = MISC_REG_RFON_ON;
    u32I2cSwapCore0 = (I2cMiscReg_SetRFOn_Addr << 16) | 0x01;
    sleep_ms(10);

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x05; //WUPB command
    u8I2cDataBuf[1] = 0x00; //only one response is expected
    u8I2cDataBuf[2] = 0x00; //Request Code: 0x00 (no request), 0x01 (request for response), 0x02 (request for system code)
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x03;  //write 3 bytes to FIFO
    sleep_ms(10);  //实际3ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len){
            printf("WUPB recv: ");
            for (i=0; i<rx_len; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
        }
        else{
            val = -2;
            goto __exit;
        }
    }
    else {
        val = -1;
        goto __exit;
    }

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x1D; //attribute request command
    u8I2cDataBuf[1] = 0x00;
    u8I2cDataBuf[2] = 0x00; //Request Code: 0x00 (no request), 0x01 (request for response), 0x02 (request for system code)
    u8I2cDataBuf[3] = 0x00; //
    u8I2cDataBuf[4] = 0x00; //
    u8I2cDataBuf[5] = 0x00; //
    u8I2cDataBuf[6] = 0x08;
    u8I2cDataBuf[7] = 0x01;
    u8I2cDataBuf[8] = 0x08;
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x09;  //write 9 bytes to FIFO
    sleep_ms(10);  //实际2.8ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len){
            printf("ATTR recv: ");
            for (i=0; i<rx_len; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
        }
        else{
            val = -4;
            goto __exit;
        }
    }
    else {
        val = -3;
        goto __exit;
    }

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x00; //select command, cascade level 1
    u8I2cDataBuf[1] = 0x36; //PUPI is 4 bytes and the first byte is 0x36 for China ID card
    u8I2cDataBuf[2] = 0x00;
    u8I2cDataBuf[3] = 0x00;
    u8I2cDataBuf[4] = 0x08;
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x05;  //write 5 bytes to FIFO
    sleep_ms(10);//实际3.26ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len == 10){
            printf("SELECT recv: ");
            for (i=0; i<rx_len; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
            for (i=0; i<8; i++) uid[i] = u8I2cDataBuf[i];

            LCD_set_buzzeron(24000, 10);
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "CHINA ID-II:       ");
            LCD_partial_refresh_hex(LCD_LINE_UID, 0, uid, 0, 8);
        }
        else{
            val = -6;
            goto __exit;
        }
    }
    else {
        val = -5;
        goto __exit;
    }

    val = 0;

    __exit:
    X_ScanRFOff();
    return val;
}

static int16_t X_ScanISO15()
{
    uint8_t rx_buf[256], uid[8];
    uint16_t rx_len, nfc_status, i;
    int16_t val;

    //write mode register to ISO15693 reader mode
    //set to default mode
    X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);
    //set to reader mode, no tag type enabled
    X_I2cSysReg.Mode = SYS_REG_MODE_READER|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);

    //write RF config register
    X_I2cSysReg.RfConfig = SYS_REG_RFCONFIG_READER_ISO15_26K_ASK100|SYS_REG_RFCONFIG_TAG_ISO15693_26K_ASK;

    //write TxCrcEn register
    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_ISO15_ENABLE;
    //write RxCrcEn register
    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_ISO15_ENABLE;

    //write RFOn register
    X_I2cMiscReg.RFOn = MISC_REG_RFON_ON;
    u32I2cSwapCore0 = (I2cMiscReg_SetRFOn_Addr << 16) | 0x01;
    sleep_ms(10);

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x26; 
    u8I2cDataBuf[1] = 0x01;//ISO15693_INVENTORY
    u8I2cDataBuf[2] = 0x00; //AFI, 0 means all
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x03;  //write 3 bytes to FIFO
    sleep_ms(10);  //实际5.8ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len == 10){
            printf("ISO15 INVENTORY recv: ");
            for (i=0; i<rx_len; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
            for (i=0; i<8; i++) uid[i] = u8I2cDataBuf[i+2];

            LCD_set_buzzeron(24000, 10);
            if ( (uid[7] == 0xE0) && (uid[6] == 0x07) ) //Ti
            {
                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Tag-it HF-I Plus:  ");
            }    
            else if ( (uid[7] == 0xE0) && (uid[6] == 0x04) ) //nxp
            {
            	switch (uid[5])
                {
                    case 0x01:
                        switch((uid[4]&0x18))
                        {
                            case 0x08:
                                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "ICODE SLIX2:       ");
                                break;
                            case 0x10:
                                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "ICODE SLIX:        ");
                                break;
                            case 0x18:
                                break;
                            case 0x00:
                                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "ICODE SLI:         ");
                                break;
                        }
                        break;
                    case 0x02:
                        LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "ICODE SLIX-S:      ");
                        break;
                    case 0x03:
                        LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "ICODE SLIX-L:      ");		
                        break;
                }
            }
            else if ( (uid[7] == 0xE0) && (uid[6] == 0x02) )
            {
                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "LRI2k:              ");
            }
            else{
                LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Unknown ISO15:     ");   
            }
            LCD_partial_refresh_hex(LCD_LINE_UID, 0, uid, 0, 8);
        }
        else{
            val = -2;
            goto __exit;
        }
    }
    else {
        val = -1;
        goto __exit;
    }

    val = 0;

    __exit:
    X_ScanRFOff();
    return val;
}

static int16_t X_ScanFelica()
{
    uint8_t rx_buf[256], uid[8];
    uint16_t rx_len, nfc_status, i;
    int16_t val;

    //write mode register to Felica reader mode
    //set to default mode
    X_I2cSysReg.Mode = SYS_REG_MODE_DEFAULT|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(10);
    //set to reader mode, no tag type enabled
    X_I2cSysReg.Mode = SYS_REG_MODE_READER|SYS_REG_MODE_TAG_NONE;
    u32I2cSwapCore0 = (I2cSysReg_SetMode_Addr << 16) | 0x02;
    sleep_ms(1);

    //write RF config register
    X_I2cSysReg.RfConfig = SYS_REG_RFCONFIG_READER_FELICA_212K|SYS_REG_RFCONFIG_TAG_FELICA_212K;

    //write Slot register
    X_I2cMiscReg.Slot = MISC_REG_SLOT_0;

    //write TxCrcEn register
    X_I2cSysReg.TxCrcEn = SYS_REG_TXCRCEN_FELICA_ENABLE;
    //write RxCrcEn register
    X_I2cSysReg.RxCrcEn = SYS_REG_RXCRCEN_FELICA_ENABLE;
   //write TxLastBit register
    X_I2cMiscReg.TxLastBit = MISC_REG_TXLASTBIT_DEFAULT;
    //write Thru register
    X_I2cMiscReg.Thru = MISC_REG_THRU_DISABLE;

    //write RFOn register
    X_I2cMiscReg.RFOn = MISC_REG_RFON_ON;
    u32I2cSwapCore0 = (I2cMiscReg_SetRFOn_Addr << 16) | 0x01;
    sleep_ms(10);

    X_I2cSysReg.NFCStatus = SYS_REG_NFCSTATUS_DEFAULT;
    u8I2cDataBuf[0] = 0x06; //Polling command for Felica, 212Kbps, System Code: 0xFFFF (all)
    u8I2cDataBuf[1] = 0x00;
    u8I2cDataBuf[2] = 0xFF;
    u8I2cDataBuf[3] = 0xFF;
    u8I2cDataBuf[4] = 0x00; //Time Slot=0, only one response is expected
    u8I2cDataBuf[5] = 0x00; //Request Code: 0x00 (no request), 0x01 (request for response), 0x02 (request for system code)
    u32I2cSwapCore0 = (I2cDataReg_Addr << 16) | 0x06;  //write 6 bytes to FIFO
    sleep_ms(10);  //实际4ms
    nfc_status = X_I2cSysReg.NFCStatus;
    if (nfc_status & SYS_REG_NFCSTATUS_RECV_DONE) {
        rx_len = X_I2cSysReg.RxLen;
        if (rx_len){
            printf("Polling recv: ");
            for (i=0; i<rx_len; i++) {
                printf("%02X ", u8I2cDataBuf[i]);
            }
            printf("\n");
            for (i=0; i<8; i++) uid[i] = u8I2cDataBuf[i+2];

            LCD_set_buzzeron(24000, 10);
            LCD_partial_refresh_string(LCD_LINE_TAGTYPE, 0, "Felica:            ");
            LCD_partial_refresh_hex(LCD_LINE_UID, 0, uid, 0, 8);
        }
        else{
            val = -2;
            goto __exit;
        }
    }
    else {
        val = -1;
        goto __exit;
    }

    val = 0;

    __exit:
    X_ScanRFOff();
    return val;
}

void X_TimerInit()
{
    add_repeating_timer_ms(200, statustimer_callback, NULL, &statustimer);
    add_repeating_timer_ms(20, keyscantimer_callback, NULL, &keyscantimer);
}

const uint8_t HexNumberMap[] = {0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x41,0x42,0x43,0x44,0x45,0x46};
void X_TimerTask()
{
    static uint8_t scantimer;
    uint8_t u8SniffNonceCounterTemp;
    uint8_t i;

    if (bStatus)
    {
        adc_select_input(ADC_VBAT-26);
        uint16_t adc_raw = adc_read();                    // 读取原始值 (0-4095)[reference:8]
        //const float CONVERSION_FACTOR = 3.3f / 4095.0f;   // 计算每个单位对应的电压[reference:9]
        //float voltage = adc_raw * CONVERSION_FACTOR;      // 转换为电压值 (0-3.3V)
        //printf("Raw: %d, Voltage: %.2f V\n", adc_raw, voltage);  //2540 -- 2.05V -- 4.1V
        char userdot[3];
        if (adc_raw>=2600)  {userdot[1] = 0x0A;userdot[2] = 0x0B;}       //100%  >=4.2V
        else if (adc_raw>=2480)  {userdot[1] = 0x08;userdot[2] = 0x09;}  //75% >=4.0V
        else if (adc_raw>=2388)  {userdot[1] = 0x06;userdot[2] = 0x07;}  //50% >=3.85V
        else if (adc_raw>=2295)  {userdot[1] = 0x04;userdot[2] = 0x05;}  //25% >=3.7V
        else {userdot[1] = 0x02;userdot[2] = 0x03;}                      //0%
        //userdot[1] = 0x02;userdot[2] = 0x03;
        if (bInterface)  userdot[0] = ' ';
        else userdot[0] = 0x0C;//BLE dot
        LCD_partial_refresh_string(0, 17, userdot);

        if (bReaderScan)
        {
            scantimer++;
            if (scantimer%4 ==0)    X_ScanFelica();
            if (scantimer%4 ==1)    X_ScanISO14B(); 
            if (scantimer%4 ==2)    X_ScanISO15();
            if (scantimer%4 ==3)    X_ScanISO14A();
        }

        if (bDarkSideCollect)
        {
            char darksidecollectcounter[] = {"000 00000 00000    "};
            darksidecollectcounter[0] = HexNumberMap[(nDarksideCounter.nack%1000)/100];
            darksidecollectcounter[1] = HexNumberMap[(nDarksideCounter.nack%100)/10];
            darksidecollectcounter[2] = HexNumberMap[(nDarksideCounter.nack%10)];

            darksidecollectcounter[4] = HexNumberMap[(nDarksideCounter.nt%100000)/10000];
            darksidecollectcounter[5] = HexNumberMap[(nDarksideCounter.nt%10000)/1000];
            darksidecollectcounter[6] = HexNumberMap[(nDarksideCounter.nt%1000)/100];
            darksidecollectcounter[7] = HexNumberMap[(nDarksideCounter.nt%100)/10];
            darksidecollectcounter[8] = HexNumberMap[(nDarksideCounter.nt%10)];

            darksidecollectcounter[10] = HexNumberMap[(nDarksideCounter.loop%100000)/10000];
            darksidecollectcounter[11] = HexNumberMap[(nDarksideCounter.loop%10000)/1000];
            darksidecollectcounter[12] = HexNumberMap[(nDarksideCounter.loop%1000)/100];
            darksidecollectcounter[13] = HexNumberMap[(nDarksideCounter.loop%100)/10];
            darksidecollectcounter[14] = HexNumberMap[(nDarksideCounter.loop%10)];

            if (u16DarkSideCollectStatus == 0x8000){
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "collect done       ");
                bDarkSideCollect = false;
            }
            else if (u16DarkSideCollectStatus == 0x8001){
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "tag not found      ");
                bDarkSideCollect = false;
            }
            else if (u16DarkSideCollectStatus == 0x8002){
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "recv nt error      ");
                bDarkSideCollect = false;
            }
            else if (u16DarkSideCollectStatus == 0x8003){
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "No matching nt     ");
                bDarkSideCollect = false;
            }
            else if (u16DarkSideCollectStatus == 0x8004){
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "tag removed        ");
                bDarkSideCollect = false;
            }
            LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, darksidecollectcounter);
        }

        if (u8TagMf1Mode  == TAG_MIFARE1_SNIFF_TAGOFF)
        {
            //show uid
            //LCD_partial_refresh_hex(LCD_LINE_UID, 0, u8TagSimData, 0, 4);
            char mfkeynonce[] = "collect nonces:  ";
            //show noncecounter
            u8SniffNonceCounterTemp = (u8SniffNonceCounter&0x0F);
            //LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "collect nonces:    ");
            //LCD_partial_refresh_hex(LCD_LINE_CONUTER, 15, &u8SniffNonceCounterTemp, 0, 1);
            mfkeynonce[16] = 0x30 + u8SniffNonceCounterTemp;
            LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, mfkeynonce);

            if (u8SniffNonceCounterTemp < ((ATTACK_KEY_COUNT * 2))) IOO_NFC_LED_OFF;

            if (u8SniffNonceCounter == (ATTACK_KEY_COUNT * 2)){
                //trigger Core1 quit TAG_MIFARE1_SNIFF_TAGOFF mode
                for(uint8_t i=0;i<u8SniffNonceCounter;i++)
                {
                    printf("mfkey32v2: %08x %08x %08x %08x %02x %02x\n",\
                                ar_nr_resp[i].cuid,ar_nr_resp[i].nonce,\
                                ar_nr_resp[i].nr,ar_nr_resp[i].ar,ar_nr_resp[i].sector,ar_nr_resp[i].keytype);
                }
                u8SniffNonceCounter |= 0x80;
                IOO_NFC_LED_ON;

                //00 00 FF 03 FD D5 20 08 03 00 -- trigger host means finishing tag_off sniff
                u8CDCTxBuf[0] = 0x00;
                u8CDCTxBuf[1] = 0x00;
                u8CDCTxBuf[2] = 0xFF;
                u8CDCTxBuf[3] = 0x03;
                u8CDCTxBuf[4] = 0xFD;
                u8CDCTxBuf[5] = 0xD5;
                u8CDCTxBuf[6] = 0x20;
                u8CDCTxBuf[7] = 0x08;
                u8CDCTxBuf[8] = 0x03;
                u8CDCTxBuf[9] = 0x00;
                if (bInterface) u16LenToHost = 10;
                else X_PN532UartTrans(u8CDCTxBuf, 10);
            }
        }

        if (u8TagMf1Mode  == TAG_MIFARE1_SNIFF_TAGON)
        {
            char mfkeynonce[] = "collect nonces:  ";
            //show noncecounter
            u8SniffNonceCounterTemp = (u8SniffNonceCounter&0x0F);
            //LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "collect nonces:    ");
            //LCD_partial_refresh_hex(LCD_LINE_CONUTER, 15, &u8SniffNonceCounterTemp, 0, 1);
            mfkeynonce[16] = 0x30 + u8SniffNonceCounterTemp;
            LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, mfkeynonce);

            if (u8SniffNonceCounterTemp < (ATTACK_KEY_COUNT)) IOO_NFC_LED_OFF;

            if (u8SniffNonceCounter == (ATTACK_KEY_COUNT)){
                //trigger Core1 quit TAG_MIFARE1_SNIFF_TAGOFF mode
                for(uint8_t i=0;i<u8SniffNonceCounter;i++)
                {
                    printf("mfkey64: %08x %08x %08x %08x %08x %02x %02x\n",\
                                ar_nr_all[i].cuid,ar_nr_all[i].nonce,\
                                ar_nr_all[i].nr,ar_nr_all[i].ar,ar_nr_all[i].at,\
                                ar_nr_all[i].sector,ar_nr_all[i].keytype);   
                }
                u8SniffNonceCounter |= 0x80;
                IOO_NFC_LED_ON;

                //00 00 FF 03 FD D5 20 04 07 00 -- trigger host means finishing tag_off sniff
                u8CDCTxBuf[0] = 0x00;
                u8CDCTxBuf[1] = 0x00;
                u8CDCTxBuf[2] = 0xFF;
                u8CDCTxBuf[3] = 0x03;
                u8CDCTxBuf[4] = 0xFD;
                u8CDCTxBuf[5] = 0xD5;
                u8CDCTxBuf[6] = 0x20;
                u8CDCTxBuf[7] = 0x04;
                u8CDCTxBuf[8] = 0x07;
                u8CDCTxBuf[9] = 0x00;
                if (bInterface) u16LenToHost = 10;
                else X_PN532UartTrans(u8CDCTxBuf, 10);
            }
        }
        
        if (u16MfkeyTimerCounter)
        {
            if (u16MfkeyTimerCounter & 0x8000)
            {
                //display key
                extern MfClassicNonce n;

                uint8_t key_temp[6];
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "found  key         ");
                num_to_bytes(n.key, 6, key_temp);
                LCD_partial_refresh_string(LCD_LINE_KEY, 0, "key:");
                LCD_partial_refresh_hex(LCD_LINE_KEY, 4, key_temp, 0, 6);   

                u16MfkeyTimerCounter = 0; 
                X_I2cSysReg.Mf1CrackStatus = 0;  //clear status               
            }
            else
            {
                u16MfkeyTimerCounter ++;
                //LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "000s 1/4 Rnd:00/16 ");
                char nestedcounter[] = {"000s 1/4 Rnd:00/16 "};
                //display seconds
                //if ((u16MfkeyTimerCounter%5) == 0)
                {
                    //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 0, u16MfkeyTimerCounter/5, 3);
                    nestedcounter[0] = HexNumberMap[((u16MfkeyTimerCounter/5)%1000)/100];
                    nestedcounter[1] = HexNumberMap[((u16MfkeyTimerCounter/5)%100)/10];
                    nestedcounter[2] = HexNumberMap[((u16MfkeyTimerCounter/5)%10)];  
                    //display group
                    //LCD_display_dec(4, 4,  false, (X_I2cSysReg.Mf1CrackStatus >> 8) & 0x0F, 1);  //display group
                    nestedcounter[5] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 8) & 0x0F)%10)];
                    //diaplay round
                    //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 13, (X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF, 2);
                    nestedcounter[13] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%100)/10];
                    nestedcounter[14] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%10)]; 

                    LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, nestedcounter);                    
                }
            }

        }

        if (u16ScanMf1Status)
        {
            switch (u16ScanMf1Status)
            {
                case 0x8000:
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "PRNG_STATIC     ");
                break;

                case 0x8001:
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "PRNG_WEAK       ");
                break;

                case 0x8002:
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "PRNG_HARD       ");
                break;
                
                case 0x80FF:
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "Tag not found   ");
                break;

                case 0x8010://display FDT
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "FDT:            ");
                    LCD_partial_refresh_dec(LCD_LINE_NOTICE, 5, u16TagRespFDT + 9, 5);
                break;

                case 0x8011://4.AUTH err
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "Auth error      ");
                break;

                case 0x8012://5.READ BLOCK err
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "Read block error");
                break;

                case 0x8020://Nested scan ok
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "OK              ");
                break;

                case 0x8021://Nested scan err
                    LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "Error           ");
                break;

                default:
                break;
            }
            u16ScanMf1Status = 0;

        }

        if (u16StaticNestedTimerCounter)
        {
            //display key
            extern MfClassicNonce n;

            if (u16StaticNestedTimerCounter & 0x8000)
            {
                uint8_t key_temp[6];
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "found    key");
                LCD_partial_refresh_dec(LCD_LINE_NOTICE, 6, n.found_count, 2);
                for (i=0;i<n.found_count;i++)
                {
                    num_to_bytes(n.found_keys[i], 6, key_temp);
                    LCD_partial_refresh_string(LCD_LINE_KEY+i, 0, "key:");
                    LCD_partial_refresh_hex(LCD_LINE_KEY+i, 4, key_temp, 0, 6);   
                }
                u16StaticNestedTimerCounter = 0;                  
            }
            else
            {
                
                u16StaticNestedTimerCounter ++;
                //LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "000s 00 Rnd: 00/16 ");
                char nestedcounter[] = {"000s 00 Rnd: 00/16 "};
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 0, u16StaticNestedTimerCounter/5, 3);  //display seconds
                nestedcounter[0] = HexNumberMap[((u16StaticNestedTimerCounter/5)%1000)/100];
                nestedcounter[1] = HexNumberMap[((u16StaticNestedTimerCounter/5)%100)/10];
                nestedcounter[2] = HexNumberMap[((u16StaticNestedTimerCounter/5)%10)];
                //display group
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 5, (n.found_count), 2);  //display found
                nestedcounter[5] = HexNumberMap[((n.found_count)%100)/10];
                nestedcounter[6] = HexNumberMap[((n.found_count)%10)];
                //diaplay round
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 13, (X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF, 2);  //display round
                nestedcounter[13] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%100)/10];
                nestedcounter[14] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%10)];

                LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, nestedcounter);
            }

        }
        
        if (u16NestedTimerCounter)
        {
            if (u16NestedTimerCounter & 0x8000)
            {
                extern NestedCtx nctx;

                uint8_t key_temp[6];
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "found    key");
                LCD_partial_refresh_dec(LCD_LINE_NOTICE, 6, nctx.key_count, 2);
                
                for (i=0;i<nctx.key_count;i++)
                {
                    num_to_bytes(nctx.keys[i], 6, key_temp);
                    LCD_partial_refresh_string(LCD_LINE_KEY+i, 0, "key:");
                    LCD_partial_refresh_hex(LCD_LINE_KEY+i, 4, key_temp, 0, 6);   
                }

                u16NestedTimerCounter = 0;                  
            }
            else
            {
                u16NestedTimerCounter ++;
                //LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "0000s 00/00        ");
                char nestedcounter[] = {"0000s Rnd:00/00    "};
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 0, u16NestedTimerCounter/5, 4);  //display seconds
                nestedcounter[0] = HexNumberMap[((u16NestedTimerCounter/5)%10000)/1000];
                nestedcounter[1] = HexNumberMap[((u16NestedTimerCounter/5)%1000)/100];
                nestedcounter[2] = HexNumberMap[((u16NestedTimerCounter/5)%100)/10];
                nestedcounter[3] = HexNumberMap[((u16NestedTimerCounter/5)%10)];
                //diaplay round
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 6, (X_I2cSysReg.Mf1CrackStatus >> 0) & 0x0F, 2);  //display round
                nestedcounter[10] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%100)/10];
                nestedcounter[11] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 0) & 0xFF)%10)];
                //LCD_partial_refresh_dec(LCD_LINE_CONUTER, 9, (X_I2cSysReg.Mf1CrackStatus >> 8) & 0x0F, 2);  //display toutal round 
                nestedcounter[13] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 8) & 0xFF)%100)/10];
                nestedcounter[14] = HexNumberMap[(((X_I2cSysReg.Mf1CrackStatus >> 8) & 0xFF)%10)]; 
                
                LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, nestedcounter);
            }

        }

        if (u16DarkSideTimerCounter)
        {
            if (u16DarkSideTimerCounter & 0x8000)
            {
                extern DarksideCtx dctx;

                uint8_t key_temp[6];
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "found    key       ");
                LCD_partial_refresh_dec(LCD_LINE_NOTICE, 6, dctx.key_count, 2);
                
                for (i=0;i<dctx.key_count;i++)
                {
                    num_to_bytes(dctx.keys[i], 6, key_temp);
                    LCD_partial_refresh_string(LCD_LINE_KEY+i, 0, "key:");
                    LCD_partial_refresh_hex(LCD_LINE_KEY+i, 4, key_temp, 0, 6);   
                }

                u16DarkSideTimerCounter = 0;                  
            }
            else
            {
                u16DarkSideTimerCounter ++;

                char darksidecounter[] = {"000s               "};

                darksidecounter[0] = HexNumberMap[((u16DarkSideTimerCounter/5)%1000)/100];
                darksidecounter[1] = HexNumberMap[((u16DarkSideTimerCounter/5)%100)/10];
                darksidecounter[2] = HexNumberMap[((u16DarkSideTimerCounter/5)%10)];
                
                LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, darksidecounter);
            }

        }

        if ((X_I2cSysReg.Mf1CrackStatus & SYS_REG_COMMAND_DICT_CRACK_STATUS) == SYS_REG_COMMAND_DICT_CRACK_STATUS)
        {
            if ((X_I2cSysReg.Mf1CrackStatus & 0x0FFF)  == 0x0FFF)
            {
                LCD_partial_refresh_string(LCD_LINE_NOTICE, 0, "Tag not found   ");
                X_I2cSysReg.Mf1CrackStatus = 0;  //clear status   
            }
            else
            {
                if ((X_I2cSysReg.Mf1CrackStatus & 0x0E00) == 0x0E00)  //finished
                {
                    extern void num_to_bytes(uint64_t n, size_t len, uint8_t* dest);

                    uint8_t key_temp[6];
                    num_to_bytes(p64_mf_key_file[X_I2cSysReg.Mf1CrackStatus & 0x01FF], 6, key_temp);
                    LCD_partial_refresh_string(LCD_LINE_KEY, 0, "key:");
                    LCD_partial_refresh_hex(LCD_LINE_KEY, 4, key_temp, 0, 6);

                    X_I2cSysReg.Mf1CrackStatus = 0;  //clear status   
                }
                else
                {
                    LCD_partial_refresh_string(LCD_LINE_CONUTER, 0, "try keys:  ");
                    LCD_partial_refresh_dec(LCD_LINE_CONUTER, 11, (X_I2cSysReg.Mf1CrackStatus & 0x0FFF), 5);                    
                }
            }
        }
        
        bStatus = false;
    }
     
    if (bKeyScan)
    {
        uint8_t key;

        //gSetWorkMode = UARTSETWORKMODE_FLAG | (u8I2cDataBuf[PN532Frame_DATA0 + 1]<<16) | (u8I2cDataBuf[PN532Frame_DATA0 + 2]<<8) | u8I2cDataBuf[PN532Frame_DATA0 + 3];
        //printf("UartSetWorkMode loop: %08X\n", gSetWorkMode);
        if (gSetWorkMode)  //uart set work mode
        {
            uint8_t u8workmode;
            uint8_t u8worktype;
            uint8_t u8workindex;

            
            u8workindex = (gSetWorkMode & 0x000000FF);
            u8worktype = ((gSetWorkMode>>8) & 0x000000FF);
            u8workmode = ((gSetWorkMode>>16) & 0x000000FF);
            printf("UartSetWorkMode loop: %08X mode: %02X type: %02X index: %02X\n", gSetWorkMode, u8workmode, u8worktype, u8workindex);

            gSetWorkMode = gSetWorkMode - 0x10000000;  //F-->D, delay 20ms*2
            #if 1
            switch(u8workmode)
            {
                
                case 0x01:  //PN532 
                    uint8_t item;
                    uint32_t menu;
                    
                    item = (u32MenuStatus&0x000000FF);
                    menu = (u32MenuStatus >> 8);              
                    if ((gSetWorkMode & 0xF0000000) == 0xD0000000)  //first key
                    {
                        //if in reader mode, quit scan reader mode
                        if (bReaderScan){
                            bReaderScan = false; 
                            X_KeyFunction(KEY_DOWN);
                        }
                        else{
                            //if in Emulator mode
                            switch(menu)
                            {
                                case 0x000101:  //Emulator--MF1_4B1K menu
                                case 0x000102:  //Emulator--MF1_4B4K menu
                                case 0x000103:  //Emulator--MF1_7B1K menu
                                case 0x000104:  //Emulator--MF1_7B4K menu
                                case 0x000105:  //Emulator--NTAG21X menu
                                case 0x000106:  //Emulator--ISO15 menu
                                    X_KeyFunction(KEY_ENTER);
                                    gSetWorkMode = 0;  //uart set mode finished
                                break;

                                default:
                                break;
                            }
                            //if in Sniff mode
                            switch(menu)
                            {
                                case 0x000305:
                                case 0x000306:
                                    X_KeyFunction(KEY_DOWN);
                                default:
                                break;
                            }    
                        }
                    }
                    if ((gSetWorkMode & 0xF0000000) == 0xC0000000)  //sencond key
                    {
                        X_KeyFunction(KEY_ENTER);
                        gSetWorkMode = 0;  //uart set mode finished
                    }
                break;
                
                case 0x02:  //emulator
                    
                    if ((gSetWorkMode & 0xF0000000) == 0xD0000000)  //first key
                    {
                        switch(u8worktype)  //byte-8
                        {
                            case 0x01:  //Emulator -- MF1_4B1K
                                u32MenuStatus = 0x00000101;
                            break;
                            case 0x02:  //Emulator -- NTAG21X
                                u32MenuStatus = 0x00000105;
                            break;
                            case 0x03:  //Emulator -- ISO15
                                u32MenuStatus = 0x00000106;
                            break;
                            case 0x04:  //Emulator --   
                            break;        
                        }
                        X_KeyFunction(KEY_ENTER);
                    }
                    

                    if ((gSetWorkMode & 0xF0000000) == 0xC0000000)  //sencond key
                    {
                        for (i=0;i<u8workindex;i++) X_KeyFunction(KEY_DOWN);
                        gSetWorkMode = 0;  //uart set mode finished
                    }
                    
                break;
                
                case 0x03:  //sniff
                    switch(u8worktype)
                    {
                        case 0x01:  //Sniff -- MF1_4B1K
                            if ((gSetWorkMode & 0xF0000000) == 0xD0000000)  //first key
                            {
                                if (u8workindex){  //Tag_on
                                    u32MenuStatus = 0x00000305;
                                }   
                                else{  //Tag_off
                                    u32MenuStatus = 0x00000306;
                                }
                                X_KeyFunction(KEY_ENTER);
                            }
                            if ((gSetWorkMode & 0xF0000000) == 0xC0000000)  //sencond key
                            {
                                X_KeyFunction(KEY_ENTER);
                                gSetWorkMode = 0;  //uart set mode finished
                            }
                        break;

                        default:
                        break;
                    }
                    
                break;
                
            }
            #endif
        }
        else  //normal mode
        {
            key = LCD_get_digtalio()&0x000F;
            //printf("key :%02x\n", key);

            if (key == 0x0b)  //key enter
            {
                if ((u16KeyTimeValue & 0x07) == 0x03)
                {
                    u16KeyTimeValue = u16KeyTimeValue + 0x0100;
                    //if (u16KeyTimeValue == 0x0203) X_KeyFunction(KEY_ENTER); //press last twice
                    if (u16KeyTimeValue == 0x3003) X_KeyFunction(KEY_ENTER_LONG);  //long press, 0x30*20ms = 960ms
                }
                else
                {
                    if (u16KeyTimeValue == 0x0000) u16KeyTimeValue = 0x0003;
                }
            }
            else if (key == 0x0e)  //key up
            {
                if ((u16KeyTimeValue & 0x07) == 0x02)
                {
                    u16KeyTimeValue = u16KeyTimeValue + 0x0100;
                    if (u16KeyTimeValue == 0x0202) //press last twice
                    {
                        X_KeyFunction(KEY_UP);
                        //printf("key up ...\n");
                    }                
                }
                else
                {
                    if (u16KeyTimeValue == 0x0000) u16KeyTimeValue = 0x0002;
                }
            }
            else if (key == 0xd)  //key down
            {
                if ((u16KeyTimeValue & 0x07) == 0x01)
                {
                    u16KeyTimeValue = u16KeyTimeValue + 0x0100;
                    if (u16KeyTimeValue == 0x0201) //press last twice
                    {
                        X_KeyFunction(KEY_DOWN);
                        //printf("key down ...\n");
                    }                
                }
                else
                {
                    if (u16KeyTimeValue == 0x0000) u16KeyTimeValue = 0x0001;
                }
            }
            else if (key == 0x7)  //key esc
            {
                if ((u16KeyTimeValue & 0x07) == 0x04)
                {
                    u16KeyTimeValue = u16KeyTimeValue + 0x0100;
                    if (u16KeyTimeValue == 0x0204) //press last twice
                    {
                        X_KeyFunction(KEY_ESC);
                        //printf("key esc ...\n");
                    }                
                }
                else
                {
                    if (u16KeyTimeValue == 0x0000) u16KeyTimeValue = 0x0004;
                }
            }
            else  //no key press
            {
                if (u16KeyTimeValue & 0xFF00)
                {
                    if ((u16KeyTimeValue & 0x0003) == 0x0003){
                        if (((u16KeyTimeValue & 0xFF00)>0x0100) && ((u16KeyTimeValue & 0xFF00)<0x1900)){  //short press
                            X_KeyFunction(KEY_ENTER);
                        }
                    }
                    //u16KeyTimeValue = u16KeyTimeValue - 0x0100;
                    u16KeyTimeValue = 0x0000;
                }
                else
                    u16KeyTimeValue = 0x0000;
            }
        }

        bKeyScan = false;
    }
}


//以下为读取模拟卡片汉字名称///////////////////////////////////////////
/**
 * @brief 读取TXT文件（ANSI编码）的第 line_index 行（行号从0开始）
 * @param path        文件路径
 * @param line_index  目标行号（0 = 第一行）
 * @param out_buf     输出缓冲区
 * @param out_buf_size 缓冲区大小
 * @param out_len      输出参数：实际读取的字节数（不含 '\0'
 * @return FR_OK 成功；FR_NO_FILE 无此文件；其他为错误码
 */
FRESULT HZread_line_by_index(const char* path, uint32_t line_index,
                            uint8_t* out_buf, uint32_t out_buf_size,
                            uint32_t* out_len) {
    FIL file;
    FRESULT res;
    UINT br;
    uint8_t ch;
    uint32_t current_line = 0;
    uint32_t pos = 0;
    uint8_t prev_ch = 0;

    if (out_len) *out_len = 0;   // 默认长度为0

    res = f_open(&file, path, FA_READ);
    if (res != FR_OK) return res;

    while (1) {
        res = f_read(&file, &ch, 1, &br);
        if (res != FR_OK) { f_close(&file); return res; }
        if (br == 0) break;   // 文件结束

        // 检测 \r\n 换行
        if (prev_ch == 0x0D && ch == 0x0A) {
            if (current_line == line_index) {
                // 找到目标行，去掉末尾的 \r
                if (pos > 0 && out_buf[pos - 1] == 0x0D) pos--;
                out_buf[pos] = '\0';
                if (out_len) *out_len = pos;   // 返回实际长度
                f_close(&file);
                return FR_OK;
            }
            current_line++;
            pos = 0;          // 重置，准备读下一行
            prev_ch = 0;
            continue;
        }

        // 只在目标行时存储数据
        if (current_line == line_index) {
            if (pos < out_buf_size - 1) {
                out_buf[pos++] = ch;
            }
        }
        prev_ch = ch;
    }

    // 文件结束，处理最后一行（可能没有 \r\n 结尾）
    if (current_line == line_index && pos > 0) {
        out_buf[pos] = '\0';
        if (out_len) *out_len = pos;   // 返回实际长度
        f_close(&file);
        return FR_OK;
    }

    f_close(&file);
    return FR_NO_FILE;   // 没有这一行
}

#include "ff.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * @brief 从文本文件中读取指定数量的 48-bit 数据，用于读取key
 * 
 * 文件格式规则：
 *   - 以 '#' 开头的行是注释行，长度不限，完全跳过
 *   - 非 '#' 开头的有效行，恰好 12 个十六进制字符（0-9, A-F, a-f）
 *   - 行结束符为 \n、\r 或 \r\n
 *   - 每行 12 个字符解析为一个 48-bit 数据（大端序）
 * 
 * @param path        文件路径 (例如 "0:/DATA.TXT")
 * @param start_line  起始有效行索引（从 0 开始，0 表示第一个有效行）
 * @param count       需要读取的有效行数量
 * @param out_buffer  输出缓冲区（uint64_t 数组，每个元素存放一个 48-bit 数据）
 * @param out_count   输出参数：实际读取到的有效行数量
 * @return FRESULT    操作结果 (FR_OK 表示成功)
 */
FRESULT Mfkey_line_read_by_index(const char* path, uint32_t start_line, uint32_t count,
                        uint64_t* out_buffer, uint32_t* out_count) {
    FIL file;
    FRESULT res;
    UINT br;
    uint8_t ch;
    uint32_t valid_line_count = 0;   // 已成功解析的有效行总数（用于跳过起始行）
    uint32_t stored_count = 0;       // 已存入缓冲区的有效行数
    uint8_t line_buf[12];            // 只存储有效行的 12 个字符
    uint32_t line_len = 0;
    bool skip_line = false;          // 是否跳过当前行（# 开头或超长）
    bool line_start = true;          // 是否处于行首

    if (out_count) *out_count = 0;
    if (count == 0) return FR_OK;    // 不需要读取

    res = f_open(&file, path, FA_READ);
    if (res != FR_OK) {
        return res;
    }

    while (stored_count < count) {
        res = f_read(&file, &ch, 1, &br);
        if (res != FR_OK) {
            f_close(&file);
            if (out_count) *out_count = stored_count;
            return res;
        }
        if (br == 0) {
            // 文件结束，处理最后一行（可能没有换行符）
            if (!skip_line && line_len == 12) {
                uint64_t value = 0;
                bool valid = true;
                for (int i = 0; i < 12; i++) {
                    char c = line_buf[i];
                    uint8_t nibble;
                    if (c >= '0' && c <= '9') nibble = c - '0';
                    else if (c >= 'A' && c <= 'F') nibble = c - 'A' + 10;
                    else if (c >= 'a' && c <= 'f') nibble = c - 'a' + 10;
                    else { valid = false; break; }
                    value = (value << 4) | nibble;
                }
                if (valid) {
                    if (valid_line_count >= start_line) {
                        out_buffer[stored_count++] = value;
                    }
                    valid_line_count++;
                }
            }
            break;
        }

        // ---------- 换行符处理 ----------
        if (ch == '\n' || ch == '\r') {
            if (!skip_line && line_len == 12) {
                uint64_t value = 0;
                bool valid = true;
                for (int i = 0; i < 12; i++) {
                    char c = line_buf[i];
                    uint8_t nibble;
                    if (c >= '0' && c <= '9') nibble = c - '0';
                    else if (c >= 'A' && c <= 'F') nibble = c - 'A' + 10;
                    else if (c >= 'a' && c <= 'f') nibble = c - 'a' + 10;
                    else { valid = false; break; }
                    value = (value << 4) | nibble;
                }
                if (valid) {
                    if (valid_line_count >= start_line) {
                        out_buffer[stored_count++] = value;
                    }
                    valid_line_count++;
                }
            }
            // 重置行状态，准备读取下一行
            line_len = 0;
            skip_line = false;
            line_start = true;
            if (stored_count >= count) break;
            continue;
        }

        // ---------- 行首检查 ----------
        if (line_start) {
            skip_line = (ch == '#');
            line_start = false;
        }

        // ---------- 字符存储 ----------
        if (!skip_line) {
            if (line_len < 12) {
                line_buf[line_len++] = ch;
            } else {
                // 有效行超过 12 字符，该行无效
                skip_line = true;
            }
        }
        // 注意：skip_line == true 时字符被丢弃，注释行可任意长
    }

    f_close(&file);
    if (out_count) *out_count = stored_count;
    return FR_OK;
}

/*
* 每次读取512个key，少于512个返回实际数量
*/
uint32_t Mfkey_read_by_index(uint32_t index)//512 keys step
{
    uint32_t key_count;
    //read MF1_DICT.NFC
    res_readfile = Mfkey_line_read_by_index(FAT12_FileName_MF1_Dict, index*512, 512, p64_mf_key_file, &key_count); 
    if (res_readfile == FR_OK){                    
        printf("read key: %lu\n", key_count);
        //for (uint32_t i = 0; i < u32CurrentFileSize; i++) {
        //    printf("key[%lu] = 0x%016llX\n", i, p64_mf_key_file[i]);
        //}
        return key_count;
    } else {
        printf("can't open file: %d\n", res_readfile);
        #if 0
        LCD_partial_refresh_string(LCD_LINE_ERROR, 0, "read file error!");
        #endif
    }   
}

/*
* 读取“知一密破解”的配置信息，依次为：已知密钥(8 bytes) 块号 认证方式 目标块号 认证方式 
*/
bool Mfkey_read_OneToAll()
{
    uint8_t buf[12];
    uint32_t size;
    res_readfile = read_file_part(FAT12_FileName_ONETOALL, 0, 12, buf, &size);
    if (res_readfile == FR_OK){                    
        //初始化MF1攻击核心结构体
        mf1_attack_core.keyKnown = bytes_to_num(buf, 8);
        mf1_attack_core.blkKnown = buf[8];
        mf1_attack_core.typKnown = buf[9];
        mf1_attack_core.targetBlock = buf[10];
        mf1_attack_core.targetType = buf[11];
        printf("keyKnown: = 0x%016" PRIX64 "\n", mf1_attack_core.keyKnown);
        printf("blkKnown: = %d\n", mf1_attack_core.blkKnown);
        printf("typKnown: = 0x%02x\n", mf1_attack_core.typKnown);
        printf("targetBlock: = %d\n", mf1_attack_core.targetBlock);
        printf("targetType: = 0x%02x\n", mf1_attack_core.targetType);

        return true;
    } else {
        printf("can't open file: %d\n", res_readfile);
        return false;
    }         
}