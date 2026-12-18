#ifndef HAVE_NFC3D_AMIIBO_H
#define HAVE_NFC3D_AMIIBO_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "keygen.h"

#define NFC3D_AMIIBO_SIZE 520
#define NFC3D_NTAG215_SIZE	540

#pragma pack(1)
typedef struct {
	nfc3d_keygen_masterkeys data;
	nfc3d_keygen_masterkeys tag;
} nfc3d_amiibo_keys;
#pragma pack()

bool nfc3d_amiibo_unpack(const nfc3d_amiibo_keys * amiiboKeys, const uint8_t * tag, uint8_t * plain);
void nfc3d_amiibo_pack(const nfc3d_amiibo_keys * amiiboKeys, const uint8_t * plain, uint8_t * tag);

/* 原来是从文件加载，改为从内存缓冲区加载 */
bool nfc3d_amiibo_load_keys(nfc3d_amiibo_keys * amiiboKeys, const uint8_t * keyData, size_t keyLen);

void nfc3d_amiibo_copy_app_data(const uint8_t * src, uint8_t * dst);

#endif