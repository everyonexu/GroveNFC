#ifndef _PN532CMD_H__
#define _PN532CMD_H__


//Frames structure
//00-00-FF-LEN-LCS-D4-CC-Optional Input Data-DCS-00
//00-00-FF-LEN-LCS-D5-CC+1-Optional Output Data-DCS-00
//LEN: From TFI(D4/D5) to Data
//DCS: TFI(D4/D5) + CC/CC+1 + Data + DCS = 0x00
//CC: Command, CC-Host to PN532 CC+1-PN532 to Host
#define PN532_FRAME_PREAMBLE	0x00
#define PN532_FRAME_STARTCODE0	0x00
#define PN532_FRAME_STARTCODE1	0xFF
#define PN532_FRAME_POSTAMBLE	0x00
////////////////////////////////////////////////

#define PN532_FRAME_HOSTTOPN532             0xD4
#define PN532_FRAME_PN532TOHOST             0xD5

//Miscellaneous commands
#define PN532_MISCCMD_Diagnose 				0x00
#define PN532_MISCCMD_GetFirmwareVersion 	0x02
#define PN532_MISCCMD_GetGeneralStatus 		0x04
#define PN532_MISCCMD_ReadRegister 			0x06
#define PN532_MISCCMD_WriteRegister 		0x08
#define PN532_MISCCMD_ReadGPIO				0x0C
#define PN532_MISCCMD_WriteGPIO				0x0E
#define PN532_MISCCMD_SetSerialBaudRate		0x10
#define PN532_MISCCMD_SetParameters			0x12
#define PN532_MISCCMD_SAMConfiguration		0x14
#define PN532_MISCCMD_PowerDown				0x16
////////////////////////////////////////////////


//RF Communication command
#define PN532_RFCMD_RFConfiguration 		0x32
#define PN532_RFCMD_RFRegulationTest 		0x58

	//Initiator
#define PN532_RFCMD_InJumpForDEP			0x56
#define PN532_RFCMD_InJumpForPSL			0x46
#define PN532_RFCMD_InListPassiveTarget		0x4A
#define PN532_RFCMD_InATR					0x50
#define PN532_RFCMD_InPSL					0x4E
#define PN532_RFCMD_InDataExchange			0x40
#define PN532_RFCMD_InCommunicateThru		0x42
#define PN532_RFCMD_InDeselect				0x44
#define PN532_RFCMD_InRelease				0x52
#define PN532_RFCMD_InSelect				0x54
#define PN532_RFCMD_InAutoPoll				0x60

	//Target
#define PN532_RFCMD_TgInitAsTarget			0x8C
#define PN532_RFCMD_TgSetGeneralBytes		0x92
#define PN532_RFCMD_TgGetData				0x86
#define PN532_RFCMD_TgSetData				0x8E
#define PN532_RFCMD_TgSetMetaData			0x94
#define PN532_RFCMD_TgGetInitiatorCommand	0x88
#define PN532_RFCMD_TgResponseToInitiator	0x90
#define PN532_RFCMD_TgGetTargetStatus		0x8A

//Error handling
//In some of the commands detailed hereafter, there is a status byte returned by the
//PN532 reflecting if the RF communication has been successful or not. In case of
//unsuccessful command, only the status byte is sent back to the host controller.

/* Official PN532 Errors Definitions */
#define PN532_ERROR_NONE                                                (0x00)
// Time Out, the target has not answered
#define PN532_ERROR_TIMEOUT                                             (0x01)
// A CRC error has been detected by the CIU
#define PN532_ERROR_CRC                                                 (0x02)
// A Parity error has been detected by the CIU
#define PN532_ERROR_PARITY                                              (0x03)
// During an anti-collision/select operation (ISO/IEC14443-3 Type A and
// ISO/IEC18092 106 kbps passive mode), an erroneous Bit Count has been
// detected
#define PN532_ERROR_COLLISION_BITCOUNT                                  (0x04)
// Framing error during MIFARE operation
#define PN532_ERROR_MIFARE_FRAMING                                      (0x05)
// An abnormal bit-collision has been detected during bit wise
// anti-collision at 106 kbps
#define PN532_ERROR_COLLISION_BITCOLLISION                              (0x06)
// Communication buffer size insufficien
#define PN532_ERROR_NOBUFS                                              (0x07)
// RF Buffer overflow has been detected by the CI
#define PN532_ERROR_RFNOBUFS                                            (0x09)
// In active communication mode, the RF field has not been switched on
// in time by the counterpart (as defined in NFCIP-1 standard
#define PN532_ERROR_ACTIVE_TOOSLOW                                      (0x0a)
// RF Protocol error
#define PN532_ERROR_RFPROTO                                             (0x0b)
// Temperature error: the internal temperature sensor has detected
// overheating, and therefore has automatically switched off the
// antenna drivers
#define PN532_ERROR_TOOHOT                                              (0x0d)
// Internal buffer overflow
#define PN532_ERROR_INTERNAL_NOBUFS                                     (0x0e)
// Invalid parameter (range, format...)
#define PN532_ERROR_INVAL                                               (0x10)
// DEP Protocol: The PN533 configured in target mode does not support
// the command received from the initiator (the command received is not
// one of the following: ATR_REQ, WUP_REQ, PSL_REQ, DEP_REQ, DSL_REQ,
// RLS_REQ)
#define PN532_ERROR_DEP_INVALID_COMMAND                                 (0x12)
// DEP Protocol, MIFARE or ISO/IEC14443-4: The data format does not
// match to the specification.  Depending on the RF protocol used, it
// can be: Bad length of RF received frame, Incorrect value of PCB or
// PFB, Invalid or unexpected RF received frame, NAD or DID incoherence.
#define PN532_ERROR_DEP_BADDATA                                         (0x13)
// MIFARE: Authentication error
#define PN532_ERROR_MIFARE_AUTH                                         (0x14)
// Target or Initiator does not support NFC Secur
#define PN532_ERROR_NOSECURE                                            (0x18)
// I2C bus line is Busy. A TDA transaction is on going
#define PN532_ERROR_I2CBUSY                                             (0x19)
// ISO/IEC14443-3: UID Check byte is wrong
#define PN532_ERROR_UIDCHECKSUM                                         (0x23)
// DEP Protocol: Invalid device state, the system is in a state which
// does not allow the operation
#define PN532_ERROR_DEPSTATE                                            (0x25)
// Operation not allowed in this configuration (host controller
// interface)
#define PN532_ERROR_HCIINVAL                                            (0x26)
// This command is not acceptable due to the current context of the
// PN533 (Initiator vs. Target, unknown target number, Target not in the
// good state, ...)
#define PN532_ERROR_CONTEXT                                             (0x27)
// The PN533 configured as target has been released by its initiator
#define PN532_ERROR_RELEASED                                            (0x29)
// PN533 and ISO/IEC14443-3B only: the ID of the card does not match,
// meaning that the expected card has been exchanged with another one.
#define PN532_ERROR_CARDSWAPPED                                         (0x2a)
// PN533 and ISO/IEC14443-3B only: the card previously activated has
// disappeared.
#define PN532_ERROR_NOCARD                                              (0x2b)
// Mismatch between the NFCID3 initiator and the NFCID3 target in DEP
// 212/424 kbps passive.
#define PN532_ERROR_MISMATCH                                            (0x2c)
// An over-current event has been detected
#define PN532_ERROR_OVERCURRENT                                         (0x2d)
// NAD missing in DEP frame
#define PN532_ERROR_NONAD                                               (0x2e)
/* End: Official PN532 Errors Definitions */

// Other Error Definitions
#define PN532_STATUS_ERROR                                              (-1)
#define PN532_STATUS_OK                                                 (0)

#define PN532_MIFARE_ISO14443A              (0x00)

// Mifare Commands
#define MIFARE_CMD_AUTH_A                   (0x60)
#define MIFARE_CMD_AUTH_B                   (0x61)
#define MIFARE_CMD_READ                     (0x30)
#define MIFARE_CMD_WRITE                    (0xA0)
#define MIFARE_CMD_TRANSFER                 (0xB0)
#define MIFARE_CMD_DECREMENT                (0xC0)
#define MIFARE_CMD_INCREMENT                (0xC1)
#define MIFARE_CMD_STORE                    (0xC2)
#define MIFARE_ULTRALIGHT_CMD_WRITE         (0xA2)

#define MIFARE_UID_MAX_LENGTH               MIFARE_UID_TRIPLE_LENGTH
#define MIFARE_UID_SINGLE_LENGTH            (4)
#define MIFARE_UID_DOUBLE_LENGTH            (7)
#define MIFARE_UID_TRIPLE_LENGTH            (10)
#define MIFARE_KEY_LENGTH                   (6)
#define MIFARE_BLOCK_LENGTH                 (16)

// NTAG2xx Commands
#define NTAG2XX_BLOCK_LENGTH                (4)

// Prefixes for NDEF Records (to identify record type)
#define NDEF_URIPREFIX_NONE                 (0x00)
#define NDEF_URIPREFIX_HTTP_WWWDOT          (0x01)
#define NDEF_URIPREFIX_HTTPS_WWWDOT         (0x02)
#define NDEF_URIPREFIX_HTTP                 (0x03)
#define NDEF_URIPREFIX_HTTPS                (0x04)
#define NDEF_URIPREFIX_TEL                  (0x05)
#define NDEF_URIPREFIX_MAILTO               (0x06)
#define NDEF_URIPREFIX_FTP_ANONAT           (0x07)
#define NDEF_URIPREFIX_FTP_FTPDOT           (0x08)
#define NDEF_URIPREFIX_FTPS                 (0x09)
#define NDEF_URIPREFIX_SFTP                 (0x0A)
#define NDEF_URIPREFIX_SMB                  (0x0B)
#define NDEF_URIPREFIX_NFS                  (0x0C)
#define NDEF_URIPREFIX_FTP                  (0x0D)
#define NDEF_URIPREFIX_DAV                  (0x0E)
#define NDEF_URIPREFIX_NEWS                 (0x0F)
#define NDEF_URIPREFIX_TELNET               (0x10)
#define NDEF_URIPREFIX_IMAP                 (0x11)
#define NDEF_URIPREFIX_RTSP                 (0x12)
#define NDEF_URIPREFIX_URN                  (0x13)
#define NDEF_URIPREFIX_POP                  (0x14)
#define NDEF_URIPREFIX_SIP                  (0x15)
#define NDEF_URIPREFIX_SIPS                 (0x16)
#define NDEF_URIPREFIX_TFTP                 (0x17)
#define NDEF_URIPREFIX_BTSPP                (0x18)
#define NDEF_URIPREFIX_BTL2CAP              (0x19)
#define NDEF_URIPREFIX_BTGOEP               (0x1A)
#define NDEF_URIPREFIX_TCPOBEX              (0x1B)
#define NDEF_URIPREFIX_IRDAOBEX             (0x1C)
#define NDEF_URIPREFIX_FILE                 (0x1D)
#define NDEF_URIPREFIX_URN_EPC_ID           (0x1E)
#define NDEF_URIPREFIX_URN_EPC_TAG          (0x1F)
#define NDEF_URIPREFIX_URN_EPC_PAT          (0x20)
#define NDEF_URIPREFIX_URN_EPC_RAW          (0x21)
#define NDEF_URIPREFIX_URN_EPC              (0x22)
#define NDEF_URIPREFIX_URN_NFC              (0x23)

#define PN532_GPIO_VALIDATIONBIT            (0x80)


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

void X_PN532UartFunction();


#endif
