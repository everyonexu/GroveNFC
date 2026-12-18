#ifndef _FLASH_H_
#define _FLASH_H_

#include <ctype.h>
#include <math.h>
#include <hardware/flash.h>
#include <hardware/sync.h>
#include <pico/stdlib.h>
#include <stdio.h>
#include <string.h>

#include "libNFC/X_Core0.h"

/* remove to X_Core0.h
//the last 64K+128K to save tags' data, 
//the first 64K for tags' data in I2C mode
//the last 128K for FAT12

#define FLASH_FAT_OFFSET       0x1E0000  //2MB Flash -- 0x200000
#define FLASH_FAT_BLOCK_SIZE   4096
#define FAT_BLOCK_NUM          256//256--128K  //128--64KB
#define FAT_BLOCK_SIZE         512

#define FLASH_TARGET_OFFSET (FLASH_FAT_OFFSET - (64*1024))  //((2048-256) * 1024) = 0x1C0000  //
*/

void flash_fat_initialize(void);
bool flash_fat_read(int block, uint8_t *buffer);
bool flash_fat_write(int block, uint8_t *buffer);

#endif
