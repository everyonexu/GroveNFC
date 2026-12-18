#ifndef __XLCDDRIVER_H__
#define __XLCDDRIVER_H__

#define LCD565_RED     0xF800
#define LCD565_GREEN   0x07E0
#define LCD565_BLUE    0x001F
#define LCD565_WHITE   0xFFFF
#define LCD565_BLACK   0x0000
#define LCD565_YELLOW  0xFFE0
#define LCD565_GRAY    0x7BEF

#define SCREEN_CHAR_ROW_CNT     16  // ASCII 6*8 dots
#define SCREEN_CHAR_PER_LINE    20  // 128 dots only display 20 characters

#define DOT_ASCII       0
#define DOT_HZ_UPPER    1
#define DOT_HZ_LOWER    2

#define BACK_GROUND_COLOR       LCD565_BLACK
#define DEFAULT_ITEM_COLOR      LCD565_GRAY  
#define SELECT_ITEM_COLOR       LCD565_WHITE       
#define ALARM_INFO_COLOR        LCD565_RED
#define NOTIC_INFO_COLOR        LCD565_YELLOW

#define LCD_LINE_NOTICE     5
#define LCD_LINE_ERROR      6
#define LCD_LINE_CONUTER    4
#define LCD_LINE_KEY        6
#define LCD_LINE_UID        5
#define LCD_LINE_TAGTYPE    4
#define LCD_LINE_HZNAME0    4
#define LCD_LINE_HZNAME1    5

#define BLE_CMD_BLEOFF      0
#define BLE_CMD_BLEON       1
#define BLE_CMD_RESET       2
#define BLE_CMD_SHOWLOGO0   3
#define BLE_CMD_SHOWLOGO1   4


extern void LCD_pin_init();
extern void LCD_set_line_color(uint8_t line, uint16_t fgcolor, uint16_t bgcolor, uint8_t type);
extern void LCD_show_line(uint8_t line, uint16_t fgcolor, uint16_t bgcolor, uint8_t type, const uint8_t *data);
extern void LCD_set_backlight(uint8_t brightness);
extern uint8_t LCD_get_backlight();
extern void LCD_set_buzzeron(uint16_t freq, uint16_t time);
extern uint16_t LCD_get_digtalio();
extern void LCD_set_ble(uint8_t cmd);
extern uint16_t LCD_get_ble();
extern uint8_t LCD_get_extdevice();

extern void LCD_display_menu(uint8_t current_item, const char *menu);
extern void LCD_display_menu_moveitem(uint8_t current_item, const char *menu);
extern void LCD_partial_refresh_line(uint8_t line, const uint8_t *data);
extern void LCD_partial_refresh_dec(uint8_t line, uint8_t row, uint16_t number, uint8_t dig_n);
extern void LCD_partial_refresh_hex(uint8_t line, uint8_t row, const uint8_t *data, uint16_t start, uint16_t len);
extern void LCD_partial_refresh_string(uint8_t line, uint8_t row, const char *chr);

extern bool bLanguage;

#endif