#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"

#include "hardware/i2c.h"
#include "hardware/adc.h"

#include "LCD_Hardware.h"
#include "LCD_Driver.h"

static void LCD_wait_busy()
{
  while (gpio_get(GPIO_I2CBUSY_BLE)) {
    ;
  }
}

void LCD_pin_init() 
{
    // I2C Initialisation. Using it at 400Khz.
    i2c_init(i2c1, 200*1000);
    gpio_set_function(GPIO_I2CSDA_BLE, GPIO_FUNC_I2C);
    gpio_set_function(GPIO_I2CSCL_BLE, GPIO_FUNC_I2C);
    gpio_pull_up(GPIO_I2CSDA_BLE);
    gpio_pull_up(GPIO_I2CSCL_BLE);
    // For more examples of I2C use see https://github.com/raspberrypi/pico-examples/tree/master/i2c

    adc_gpio_init(ADC_VBAT);

    gpio_init(GPIO_I2CBUSY_BLE);
    gpio_set_dir(GPIO_I2CBUSY_BLE, GPIO_IN);
    gpio_pull_down(GPIO_I2CBUSY_BLE);
}

/////////////////////basic function/////////////////////////////////////
//i2c_write_blocking(I2C_PORT, I2C_SLAVE_ADDR, buf, 3, false);
//i2c_write_blocking(I2C_PORT, I2C_SLAVE_ADDR, reg_buf, 1, true); // true to keep master control of bus
//i2c_read_blocking(I2C_PORT, I2C_SLAVE_ADDR, buf, 8, false);
void LCD_set_line_color(uint8_t line, uint16_t fgcolor, uint16_t bgcolor, uint8_t type)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x00;  //register addr
  buf[1] = fgcolor>>8;
  buf[2] = fgcolor&0xFF;
  buf[3] = bgcolor>>8;
  buf[4] = bgcolor&0xFF;
  buf[5] = type;
  buf[6] = line;
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 7, false);  
}

void LCD_show_line(uint8_t line, uint16_t fgcolor, uint16_t bgcolor, uint8_t type, const uint8_t *data)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x80;  //register addr
  for(uint8_t i=0; i<20; i++) buf[1+i] = data[i];
  buf[21] = line;
  if (line == 0){  //userdot dont change
    buf[18] = 0x00;buf[19] = 0x00;buf[20] = 0x00;
  }
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 22, false);
  
  LCD_set_line_color(line, fgcolor, bgcolor, type);
}

void LCD_set_backlight(uint8_t brightness)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x0C;  //register addr
  buf[1] = 0x00;
  buf[2] = brightness;
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 3, false);
}

uint8_t LCD_get_backlight()
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x0C;  //register addr
  //i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, true); // true to keep master control of bus
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, false); // must stop for CH584/5, PS-20261024
  i2c_read_blocking(i2c1, BLE_SLAVE_ADDR, buf, 2, false);

  //printf("key scan: %02x %02x\n", buf[0], buf[1]);

  return buf[1];  
}

void LCD_set_buzzeron(uint16_t freq, uint16_t time)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x08;  //register addr
  buf[1] = freq>>8;
  buf[2] = freq&0xFF;
  buf[3] = time>>8;
  buf[4] = time&0xFF;
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 5, false);
}

uint16_t LCD_get_digtalio()
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x12;  //register addr
  //i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, true); // true to keep master control of bus
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, false); // must stop for CH584/5, PS-20261024
  i2c_read_blocking(i2c1, BLE_SLAVE_ADDR, buf, 2, false);

  //printf("key scan: %02x %02x\n", buf[0], buf[1]);

  return ((buf[0]<<8) + buf[1]);
}

void LCD_set_ble(uint8_t cmd)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x18;  //register addr
  buf[1] = cmd;
  buf[2] = 0x00;
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 3, false);
}

uint16_t LCD_get_ble()
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x18;  //register addr
  //i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, true); // true to keep master control of bus
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, false); // must stop for CH584/5, PS-20261024
  i2c_read_blocking(i2c1, BLE_SLAVE_ADDR, buf, 2, false);

  //printf("key scan: %02x %02x\n", buf[0], buf[1]);

  return ((buf[0]<<8) + buf[1]);  
}

uint8_t LCD_get_extdevice()
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x0C;  //register addr
  //i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, true); // true to keep master control of bus
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 1, false); // must stop for CH584/5, PS-20261024
  i2c_read_blocking(i2c1, BLE_SLAVE_ADDR, buf, 2, false);

  //printf("key scan: %02x %02x\n", buf[0], buf[1]);

  return buf[0];  
}
/*
  key “ENTER” to the current_item of menu
*/
void LCD_display_menu(uint8_t current_item, const char *menu)
{
  uint8_t i;  
  uint8_t ascii_buf[SCREEN_CHAR_PER_LINE];

  for (i=0; i<(strlen(menu)/SCREEN_CHAR_PER_LINE); i++){
    if (current_item == i)  LCD_show_line(i, SELECT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII, &menu[i*SCREEN_CHAR_PER_LINE]); 
    else   LCD_show_line(i, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII, &menu[i*20]); 
    //printf("refresh lcd: %0d\n", i);
  }

  memset(ascii_buf, ' ', SCREEN_CHAR_PER_LINE);
  for (; i<SCREEN_CHAR_ROW_CNT; i++){
    LCD_show_line(i, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII, ascii_buf);
    //printf("refresh lcd space: %0d\n", i);    
  } 
}

/*

*/
void LCD_display_menu_moveitem(uint8_t current_item, const char *menu)
{
  uint8_t line, max_line;

  line = current_item;
  max_line = (strlen(menu)/SCREEN_CHAR_PER_LINE) - 1;
  //refresh 3 lines: current prev next
  LCD_set_line_color(line, SELECT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);
  if (max_line > 2)
  {
    if (line == 1)
    {
      LCD_set_line_color(line + 1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII); 
      LCD_set_line_color(max_line, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);
    }
    else if (line == max_line)
    {
      LCD_set_line_color(line - 1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII); 
      LCD_set_line_color(1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);   
    }
    else
    {
      LCD_set_line_color(line - 1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII); 
      LCD_set_line_color(line + 1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);
    }    
  }
  else
  {
    if (line == 1)
      LCD_set_line_color(2, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);
    if (line == 2)
      LCD_set_line_color(1, DEFAULT_ITEM_COLOR, BACK_GROUND_COLOR, DOT_ASCII);
  }
}


void LCD_partial_refresh_line(uint8_t line, const uint8_t *data)
{
  uint8_t buf[32];

  LCD_wait_busy();
  buf[0] = 0x80;  //register addr
  for(uint8_t i=0; i<20; i++) buf[1+i] = data[i];
  buf[21] = line;
  i2c_write_blocking(i2c1, BLE_SLAVE_ADDR, buf, 22, false);  
}

const uint8_t u8HexNumberMap[] = {0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x41,0x42,0x43,0x44,0x45,0x46};
void LCD_partial_refresh_hex(uint8_t line, uint8_t row, const uint8_t *data, uint16_t start, uint16_t len)
{
  uint8_t ascii_row; 
  uint8_t ascii_buf[SCREEN_CHAR_PER_LINE];

  ascii_row = row;
  memset(ascii_buf, 0x00, SCREEN_CHAR_PER_LINE);
  for (uint16_t i=0; i<len;i++){
    ascii_buf[ascii_row] = u8HexNumberMap[data[start + i]>>4];
    ascii_row += 1;
    ascii_buf[ascii_row] = u8HexNumberMap[data[start + i]&0x0F];
    ascii_row += 1;
  }

  LCD_partial_refresh_line(line, ascii_buf);
}

void LCD_partial_refresh_dec(uint8_t line, uint8_t row, uint16_t number, uint8_t dig_n)
{
  uint8_t ascii_row; 
  uint8_t ascii_buf[SCREEN_CHAR_PER_LINE];

  ascii_row = row;
  memset(ascii_buf, 0x00, SCREEN_CHAR_PER_LINE);
    if (dig_n == 5){
    ascii_buf[ascii_row] = u8HexNumberMap[number/10000];
    ascii_row += 1;    
  }
  if (dig_n >= 4){
    ascii_buf[ascii_row] = u8HexNumberMap[(number%10000)/1000];
    ascii_row += 1;
  }
  if (dig_n >= 3){
    ascii_buf[ascii_row] = u8HexNumberMap[(number%1000)/100];
    ascii_row += 1;
  }
  if (dig_n >= 2){
    ascii_buf[ascii_row] = u8HexNumberMap[(number%100)/10];
    ascii_row += 1;
  }
  ascii_buf[ascii_row] = u8HexNumberMap[number%10];
  ascii_row += 1;

  LCD_partial_refresh_line(line, ascii_buf);
}

void LCD_partial_refresh_string(uint8_t line, uint8_t row, const char *chr)
{
  uint8_t ascii_row; 
  uint8_t ascii_buf[SCREEN_CHAR_PER_LINE];

  ascii_row = row;
  memset(ascii_buf, 0x00, SCREEN_CHAR_PER_LINE);
  for (uint16_t i=0; i<strlen(chr);i++){
    ascii_buf[ascii_row] = chr[i];
    ascii_row += 1;
  }
  LCD_partial_refresh_line(line, ascii_buf);
}
