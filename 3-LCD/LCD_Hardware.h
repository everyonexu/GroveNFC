//I2C drive BLE-Chip
//BLE-Chip drive LCD

#define GPIO_I2CSDA_BLE 	    22
#define GPIO_I2CSCL_BLE         23
#define GPIO_I2CBUSY_BLE        26  //pull-down, high means BLE-Chip is busy

#define GPIO_UARTTX_BLE         24
#define GPIO_UARTRX_BLE         25

#define ADC_VBAT                28

#define BLE_SLAVE_ADDR  (0x48>>1)  //7bit