#ifndef X_AMIIBO_DEMO
#define X_AMIIBO_DEMO

#include <stdint.h>

extern bool X_AmiiboLoadKeyFile();
extern uint16_t X_AmiiboDecryptSource(uint16_t item);
extern void X_AmiiboEncryptNewUid();

#endif
