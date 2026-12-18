#ifndef _PN532CMDEXT_H__
#define _PN532CMDEXT_H__

#define PN532_ERROR_PARAMETER                                               (0x2f)

//Frames structure
//00-00-FF-LEN-LCS-D4-CC-Optional Input Data-DCS-00
//00-00-FF-LEN-LCS-D5-CC+1-Optional Output Data-DCS-00
//LEN: From TFI(D4/D5) to Data
//DCS: TFI(D4/D5) + CC/CC+1 + Data + DCS = 0x00
//CC: Command, CC-Host to PN532 CC+1-PN532 to Host


////////////////////////////////////////////////
////Proprietary commands by PaulShaw, PS-20240221
#define	PN532_MISCCMD_UartSetWorkMode		0xAC  //PS-20240510

//r/w work mode, format:reader-type(1byte) + emul-type(1 byte) + sniff-type(1 byte) +
//(cardindex 0x55 block 01)
//Bit0-14443A  Bit1-14443B  Bit2-15693  Bit3-LF125K
//default: reader-0x0F、emul-0x0D(not support 14443B)、sniff-0x0D
#define PN532_MISCCMD_ReadConfig			0x18
#define PN532_MISCCMD_WriteConfig			0x1A


//r/w emulator data, format:type(1byte) + cardindex(1byte) + sector(1byte) + block(1byte) + data(n bytes)
//write copyright message to Flash(cardindex 0x55), it means I own killer
#define PN532_MISCCMD_ReadEmulator			0x1C
#define PN532_MISCCMD_WriteEmulator			0x1E


//read sniff data, format:type(1byte) + Tag(1byte) + data
#define PN532_MISCCMD_ReadSniffData			0x20
#define PN532_MISCCMD_ClearSniffData		0x22
///////////////////////////////////////////////

//read userdefine data
#define PN532_MISCCMD_ReadUserDefData			0x24

//format: PN532_ERROR_NONE/PN532_ERROR_INVAL
#define	PN532_MISCCMD_VerifyKiller			0xAA

//////////////////////////////////////////////////////////////////////////////////////


//RF Communication command
//Reader Modulate Mode，4bytes
#define PN532_RFCMD_RF15693Configuration 		0x34
#define PN532_RFCMD_RFLF125Configuration 		0x36

///////////////////////////////////////////////////////////////////////////////////
//externed command for PN532 emulator
//Mifare1
//15693
//M1\1K7B\4K\4K7B\CUID\UID\FUID\UFUID\GDM\GTU\NTAG\ultralight
#define PN532_EMUCMD_MifareMode		0xA0
	///////////////////////////////read data when enter,and write data when exit
	//emulator mode --00: exit;	0x: M1\1K7B\4K\4K7B\CUID\UID\FUID\UFUID\GDM\GTU\
		//card index --
	//write data --80:block/sector
		//card index --
			//card block/sector
				//data
	//read data --81:block/sector
#define PN532_EMUCMD_NtagMode	0xA2
#define PN532_EMUCMD_15693Mode	0xA4

////////////////////////////////////////////////////////////////////////////////////


#endif
