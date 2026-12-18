#ifndef _PN532REG_H__
#define _PN532REG_H__

#include <stdint.h>

// Register addresses
#define PN53X_REG_Control_switch_rng 0x6106  //0 1 0 0 0 0 0 1

#define PN53X_REG_CIU_Mode 0x6301  //0 0 1 1 1 0 1 1
#define PN53X_REG_CIU_TxMode 0x6302  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_RxMode 0x6303  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TxControl 0x6304  //1 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TxAuto 0x6305  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TxSel 0x6306  //0 0 0 1 0 0 0 0
#define PN53X_REG_CIU_RxSel 0x6307  //1 0 0 0 0 1 0 0
#define PN53X_REG_CIU_RxThreshold 0x6308  //1 0 0 0 0 1 0 0
#define PN53X_REG_CIU_Demod 0x6309  //0 1 0 0 1 1 0 1
#define PN53X_REG_CIU_FelNFC1 0x630A  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_FelNFC2 0x630B  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_MifNFC 0x630C  //0 1 1 0 0 0 1 0
#define PN53X_REG_CIU_ManualRCV 0x630D  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TypeB 0x630E  //0 0 0 0 0 0 0 0
// #define PN53X_REG_- 0x630F
// #define PN53X_REG_- 0x6310
#define PN53X_REG_CIU_CRCResultMSB 0x6311  //1 1 1 1 1 1 1 1
#define PN53X_REG_CIU_CRCResultLSB 0x6312  //1 1 1 1 1 1 1 1
#define PN53X_REG_CIU_GsNOFF 0x6313  //1 0 0 0 1 0 0 0
#define PN53X_REG_CIU_ModWidth 0x6314  //0 0 1 0 0 1 1 0
#define PN53X_REG_CIU_TxBitPhase 0x6315  //1 0 0 0 0 1 1 1
#define PN53X_REG_CIU_RFCfg 0x6316  //0 1 0 0 1 0 0 0
#define PN53X_REG_CIU_GsNOn 0x6317  //1 0 0 0 1 0 0 0
#define PN53X_REG_CIU_CWGsP 0x6318  //0 0 1 0 0 0 0 0
#define PN53X_REG_CIU_ModGsP 0x6319  //0 0 1 0 0 0 0 0
#define PN53X_REG_CIU_TMode 0x631A  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TPrescaler 0x631B  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TReloadVal_hi 0x631C  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TReloadVal_lo 0x631D  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TCounterVal_hi 0x631E  //x x x x x x x x
#define PN53X_REG_CIU_TCounterVal_lo 0x631F  //x x x x x x x x
// #define PN53X_REG_- 0x6320
#define PN53X_REG_CIU_TestSel1 0x6321  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TestSel2 0x6322  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TestPinEn 0x6323  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TestPinValue 0x6324  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TestBus 0x6325  //x x x x x x x x
#define PN53X_REG_CIU_AutoTest 0x6326  //0 1 0 0 0 0 0 0
#define PN53X_REG_CIU_Version 0x6327  //1 0 0 0 0 0 0 0
#define PN53X_REG_CIU_AnalogTest 0x6328  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_TestDAC1 0x6329  //0 0 X X X X X X
#define PN53X_REG_CIU_TestDAC2 0x632A  //0 0 X X X X X X
#define PN53X_REG_CIU_TestADC 0x632B  //X X X X X X X X
// #define PN53X_REG_- 0x632C
// #define PN53X_REG_- 0x632D
// #define PN53X_REG_- 0x632E
#define PN53X_REG_CIU_RFlevelDet 0x632F  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_SIC_CLK_en 0x6330  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_Command 0x6331  //or FFD1  //0 0 1 0 0 0 0 0
#define PN53X_REG_CIU_CommIEn 0x6332  //or FFD2  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_DivIEn 0x6333  //or FFD3  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_CommIrq 0x6334  //or FFD4  //0 0 0 1 0 1 0 0
#define PN53X_REG_CIU_DivIrq 0x6335  //or FFD5  //0 0 0 X 0 0 X X
#define PN53X_REG_CIU_Error 0x6336  //or FFD6  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_Status1 0x6337  //or FFDF  //0 0 1 0 0 X 0 1
#define PN53X_REG_CIU_Status2 0x6338  //or FFE9  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_FIFOData 0x6339  //or FFEA  //X X X X X X X X
#define PN53X_REG_CIU_FIFOLevel 0x633A  //or FFEB  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_WaterLevel 0x633B  //or FFEC  //0 0 0 0 1 0 0 0
#define PN53X_REG_CIU_Control 0x633C  //or FFED  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_BitFraming 0x633D  //or FFEE  //0 0 0 0 0 0 0 0
#define PN53X_REG_CIU_Coll 0x633E  //or FFEF  //1 0 1 X X X X X

//IO
#define PN53X_SFR_P3 0xFFB0
#define PN53X_SFR_P3CFGA 0xFFFC
#define PN53X_SFR_P3CFGB 0xFFFD
#define PN53X_SFR_P7CFGA 0xFFF4
#define PN53X_SFR_P7CFGB 0xFFF5
#define PN53X_SFR_P7 0xFFF7

/* defines */
#define PN53X_CACHE_REGISTER_MIN_ADDRESS 	PN53X_REG_CIU_Mode
#define PN53X_CACHE_REGISTER_MAX_ADDRESS 	PN53X_REG_CIU_Coll
#define PN53X_CACHE_REGISTER_SIZE 		((PN53X_CACHE_REGISTER_MAX_ADDRESS - PN53X_CACHE_REGISTER_MIN_ADDRESS) + 1)

extern uint8_t PN523RegControlSwitchRng;
extern uint8_t PN532RegCiu[PN53X_CACHE_REGISTER_SIZE];

#define PN532Reg(x) (x-PN53X_CACHE_REGISTER_MIN_ADDRESS)

#endif
