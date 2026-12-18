#include "X_mf1_toolbox.h"
#include "X_Mifare.h"
#include "X_Crapto1.h"
#include "X_Crypto1.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"
#include "libNFC/ISO14A/X_14443A_HW.h"
#include "2-NFC/ISO14A/X_ISO14A_App.h"

#include "4-I2C/X_I2c.h"
#include "4-I2C/X_RegPara.h"
#include "4-I2C/I2C_Function.h"

extern uint64_t *p64_mf_key_file;//UI_Timer.c, uint64_t *p64_mf_key_file = (uint64_t *)u8TagSimData;
extern uint32_t Mfkey_read_by_index(uint32_t index);//UI_Timer.c, 512 keys step
void X_dict_demo()
{
	uint8_t res, CardNo[10];
	uint32_t key_count, key_trycount;

	key_trycount = 0;
	for (uint32_t k=0; ; k++)
	{
		key_count = Mfkey_read_by_index(k);
		if (key_count == 0)
		{
			printf("No more keys in the dictionary\n");
			goto	__quit;
		}

		X_NFCFiledOn();
		RF14443A_Carrier_On_Delay(1000); //2.36ms   //32/fc
		X_PIOCapture1Init();

		//step 1     
		res = X_RF14443A_GetUid(CardNo);
		if(res != 0){
			printf("Tag not found\n");
			X_I2cSysReg.Mf1CrackStatus = SYS_REG_COMMAND_DICT_CRACK_STATUS | 0x0FFF;
			goto	__quit;
		}

		X_RF14443A_Halt();

		for (uint16_t i=0;i<key_count;i++)
		{
			key_trycount ++;
			X_I2cSysReg.Mf1CrackStatus = SYS_REG_COMMAND_DICT_CRACK_STATUS | key_trycount;

			printf("try key: %d %d\n", i, key_trycount);
			//step 2: fast select
			X_RF14443A_Reqa();
			X_RF14443A_SelCL1(CardNo);
			//3.AUTH
			res = mifare_auth_func(CardNo, 0x60, p64_mf_key_file[i], 60);
			if(res != 0){
				//goto	__quit;
			}
			else
			{
				printf("Found key: %016llX\n", p64_mf_key_file[i]);
				X_I2cSysReg.Mf1CrackStatus = SYS_REG_COMMAND_DICT_CRACK_STATUS | i  | 0x0E00;  //3584
				goto	__quit;
			}
			//4.HALT
			X_RF14443A_Halt();		
		}		
	}    
	
__quit:
	X_PIOCapture1Deinit();
    X_NFCFiledOff();
}