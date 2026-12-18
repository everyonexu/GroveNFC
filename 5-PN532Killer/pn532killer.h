#ifndef _PN532KILLER_H__
#define _PN532KILLER_H__

#include <stdint.h>

/*
* 通信方式更改：
* 1. Core0通过I2cSysReg_Shortcut_Addr触发Core1执行相关动作
* 2. Core0通过查询I2cSysReg_GetNFCStatus_Addr状态是否动作完成并有数据返回
* 3. Core0与Core1之间，通过uint8_t u8I2cDataBuf[256]交换数据，仅交换有效部分
* 4. 有效部分：LEN LCS TFI DATA
* 5. 校验检查及生成，由Core0完成
* 完整帧格式：00-00-FF-LEN-LCS-TFI-DATAn-DCS-00
* 校验[TFI+DATAn+DCS]=0x00
* LEN指TFI+DATAn
*/

/*
* 定义有效数据的位置
*/
#define PN532Frame_LEN      0
#define PN532Frame_LCS      1
#define PN532Frame_TFI      2
#define PN532Frame_DATA0    3

extern void X_InitPN532Reg();
extern int16_t X_CheckPn532Frame(uint16_t recv_len);
extern void X_PN532RespToHostTask();
#endif