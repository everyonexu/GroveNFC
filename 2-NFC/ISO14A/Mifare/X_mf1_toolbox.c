
#include "X_mf1_toolbox.h"

#include "libNFC/X_Core0.h"
#include "libNFC/Comm/X_Comm.h"
#include "libNFC/ISO14A/X_14443A_HW.h"
#include "2-NFC/ISO14A/X_ISO14A_App.h"

/*
const uint8_t OddByteParity2[256] = {
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0,
  1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1
};
static inline bool oddparity8(const uint8_t x) {
	return OddByteParity2[x];
}*/
extern int16_t mifare_authblock_encrypted(struct Crypto1State *pcs, uint8_t encrypted, uint8_t AuthMode, uint8_t block_id, uint8_t *buffer);
extern uint8_t Halt_Func(uint8_t is_encry, struct Crypto1State *pcs);
extern uint64_t bytes_to_num(uint8_t *src, uint32_t len);
extern void num_to_bytes(uint64_t n, size_t len, uint8_t* dest);

mf1_attack_core_t mf1_attack_core;

/**
* @brief    : Send the MiFare instruction
* @param    :pcs     : crypto1st handle
* @param    :encrypted : Whether these data need to be encrypted by Crypto1
* @param    :cmd     : The instructions that will be sent, for example, 0x60 indicates verification A key
* @param    :data    : The data that will be sent, such as 0x03 indicates verification 1 sector
* @param    :answer  : Card response data stored array
* @param    :answer_parity  : Card response data for the stagnant school inspection storage
* @retval   : The length of the card response data, this length is the length of the bit, not the length of Byte
* PS-20260906:
* 参数status，应该是没有作用，原函数中有返回值，但仅判断有无接收数据错误，若错误便返回
* 参数answer_max_bit，可能与对方的硬件有关，在GroveNFC中似乎没有必要，或者可以判断接收结果与预期值是否相符
*/
uint8_t send_cmd(struct Crypto1State *pcs, uint8_t encrypted, uint8_t cmd, uint8_t data, uint8_t *status, uint8_t *answer, uint8_t *answer_parity, uint16_t answer_max_bit)
{
    // Here we set directly to static
    static uint8_t pos;
    static int16_t len;
    static uint8_t dcmd[4];
    static uint8_t ecmd[4];
    static uint8_t par[4];

    dcmd[0] = cmd;
    dcmd[1] = data;

    AppendCrcA(dcmd, 2);

    memcpy(ecmd, dcmd, 4);

    len = 0;

    if (pcs && encrypted) {
        for (pos = 0; pos < 4; pos++) {
            ecmd[pos] = crypto1_byte(pcs, 0x00, 0) ^ dcmd[pos];
            par[pos] = filter(pcs->odd) ^ oddparity8(dcmd[pos]);
        }
        printf("send_cmd: %02X\n", encrypted);
        RF14443A_Reader_SendData(ecmd, par, 1, 4, 0);
	    len = RF14443A_Reader_RecvData(answer, 9, 1, 200);//200*128/13.56=1.888ms
        //此处应返回answer_parity
        if (len > 0){
            for (uint16_t i=0;i<len;i++) answer_parity[i] = u8MfPar[i];
        }
    } else {
        for (pos = 0; pos < 4; pos++) {
			par[pos] = oddparity(dcmd[pos]);
        }
        printf("send_cmd clear_txt: %02X %02X %02X %02X\n", dcmd[0], dcmd[1], dcmd[2], dcmd[3]);
        RF14443A_Reader_SendData(dcmd, par, 1, 4, 0);
	    len = RF14443A_Reader_RecvData(answer, 9, 0, 200);//200*128/13.56=1.888ms
        //未加密，无须返回answer_parity
    }

    printf("send_cmd recv: %d\n", len);
    // There is a problem with communication, do not continue the next task
    if (len <= 0) {
        return len;
    }

    if (encrypted == CRYPT_ALL) {
        if (len == 8) {
            uint16_t res = 0;
            res |= (crypto1_bit(pcs, 0, 0) ^ BIT(answer[0], 0)) << 0;
            res |= (crypto1_bit(pcs, 0, 0) ^ BIT(answer[0], 1)) << 1;
            res |= (crypto1_bit(pcs, 0, 0) ^ BIT(answer[0], 2)) << 2;
            res |= (crypto1_bit(pcs, 0, 0) ^ BIT(answer[0], 3)) << 3;
            answer[0] = res;
        } else {  //len == 4?
            for (pos = 0; pos < len % 8; pos++)
                answer[pos] = crypto1_byte(pcs, 0x00, 0) ^ answer[pos];
        }
    }

    return len;
}

/**
* @brief    : Advanced verification process
* @param    :pcs      : crypto1st handle
* @param    :uid      : Card's UID number
* @param    :blockNo  : Verified block number
* @param    :keyType  : Type type, 0x60 (A key) or 0x61 (B secret)
* @param    :ui64Key  : The U64 value of the secret of the card
* @param    :isNested : Is it currently nested verification?
* @param    :ntptr    : Store the address of NT, if it is passed into NULL, it will not be saved
* @retval   : Verification returns 0, the verification is unsuccessful to return the non -0 value
*
*/
int authex(struct Crypto1State *pcs, uint32_t uid, uint8_t blockNo, uint8_t keyType, uint64_t ui64Key, uint8_t isNested, uint32_t *ntptr)
{
    static uint8_t status;                                      // tag response status
    static uint16_t len;                                        // tag response length
    static uint32_t pos, nt, ntpp;                              // Supplied tag nonce
    static const uint8_t nr[]   = { 0x12, 0x34, 0x56, 0x78 };   // Use a fixed card to random NR, which is Nonce Reader.
    uint8_t par[]               = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t mf_nr_ar[]          = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t answer[]            = { 0x00, 0x00, 0x00, 0x00 };
    uint8_t parity[]            = { 0x00, 0x00, 0x00, 0x00 };

	len = send_cmd(pcs, isNested, keyType, blockNo, &status, answer, parity, U8ARR_BIT_LEN(answer));
	if (len != 4)  //4bytes = 32bits
	{
		printf("authex err1\n");
		return 1;
	}

    // Save the tag nonce (nt)
	nt = bytes_to_num(answer, 4);
	printf("nt: %08X\n", nt);

    //  ----------------------------- crypto1 create
    if (isNested) {
        crypto1_deinit(pcs);
    }

    // Init cipher with key
    crypto1_init(pcs, ui64Key);

	//AUTH_NESTED=2
    if (isNested == AUTH_NESTED) {
        // decrypt nt with help of new key
        nt = crypto1_word(pcs, nt ^ uid, 1) ^ nt;
    } else {
        // Load (plain) uid^nt into the cipher
        crypto1_word(pcs, nt ^ uid, 0);
    }

    // save Nt
    if (ntptr)
        *ntptr = nt;

    // Generate (encrypted) nr+parity by loading it into the cipher (Nr)
    for (pos = 0; pos < 4; pos++) {
        mf_nr_ar[pos] = crypto1_byte(pcs, nr[pos], 0) ^ nr[pos];
        par[pos] = filter(pcs->odd) ^ oddparity8(nr[pos]);
    }

    // Skip 32 bits in pseudo random generator
    nt = prng_successor(nt, 32);

    // ar+parity
    for (pos = 4; pos < 8; pos++) {
        nt = prng_successor(nt, 8);
        mf_nr_ar[pos] = crypto1_byte(pcs, 0x00, 0) ^ (nt & 0xff);
        par[pos] = filter(pcs->odd) ^ oddparity8(nt);
    }

    // We don't need Status, because normal communication will return 32bit data
    //pcd_14a_reader_bits_transfer(mf_nr_ar, 64, par, answer, parity, &len, U8ARR_BIT_LEN(answer));
	RF14443A_Reader_SendData(mf_nr_ar, par, 1, 8, 0);
	len = RF14443A_Reader_RecvData(answer, 9, 1, 200);//200*128/13.56=1.888ms

    if (len == 4) {  //4bytes = 32bits
        ntpp = prng_successor(nt, 32) ^ crypto1_word(pcs, 0, 0);
        if ( ntpp == (bytes_to_num(answer, 4)) )
        {
            // Successful verification!
            printf("authex OK\n");
            return 0;//STATUS_HF_TAG_OK;
        }
        else
        {
            // fail
            printf("authex err2\n");
            return 2;//STATUS_MF_ERR_AUTH;
        }
    }

    // fail!
    printf("authex err3\n");
    return 3;//STATUS_MF_ERR_AUTH;
}

/**
* @brief    : Calculate the step of PRNG to verify whether the random number is predictable
* If it is predictable, then DarkSide attack may be supported
* And may support Nested attack
* @param    :nonce  : Measured random number
* @retval   :   true = weak prng
*               false = hardened prng
*
*/
static bool check_lfsr_prng(uint32_t nonce) {
    // Give the initial coordinate value
    uint32_t msb = nonce >> 16;
    uint32_t lsb = nonce & 0xffff;
    //The coordinates are passed in direct operation, and the rumors are also indirectly spread by the passing parameters.
    nonce_distance(&msb, &lsb);
    return ((65535 - msb + lsb) % 65535) == 16;
}

/**
* @brief    : Calculate the distance value of the random number, and calculate the multi -type table based on real -time
*               Official comment:x,y valid tag nonces, then prng_successor(x, nonce_distance(x, y)) = y
* @param    :msb :The random number is high, the result is completed, the pointer is completed
* @param    :lsb :The random number is low, and the result is completed
* @retval   : none
*
*/
void nonce_distance(uint32_t *msb, uint32_t *lsb) {
    uint16_t x = 1, pos;
    uint8_t calc_ok = 0;

    for (uint16_t i = 1; i; ++i) {
        // Calculate coordinates to obtain polynomial step operation results
        pos = (x & 0xff) << 8 | x >> 8;
        // To judge the coordinates, we take out the corresponding value and set the logo bit with the value of the value
        if ((pos == *msb) & !(calc_ok >> 0 & 0x01)) {
            *msb = i;
            calc_ok |= 0x01;
        }
        if ((pos == *lsb) & !(calc_ok >> 1 & 0x01)) {
            *lsb = i;
            calc_ok |= 0x02;
        }
        // If the calculation of both values is completed, we will end the operation directly,
        // to reduce unnecessary subsequent CPU performance loss
        if (calc_ok == 0x03) {
            return;
        }
        x = x >> 1 | (x ^ x >> 2 ^ x >> 3 ^ x >> 5) << 15;
    }
}

/**
* @brief    : Calculate the distance between the two random numbers
* @param    :from   : From which random number
* @param    :to     :Which random number is over
* @retval   : Distance value
*
*/
uint32_t measure_nonces(uint32_t from, uint32_t to) {
    // Give the initial coordinate value
    uint32_t msb = from >> 16;
    uint32_t lsb = to >> 16;
    // The coordinates are passed in direct operation, and the rumors are also indirectly spread by the passing parameters.
    nonce_distance(&msb, &lsb);
    return (65535 + lsb - msb) % 65535;
}

/**
* @brief    : Intermediate value measurement
* @param    :src    :Measurement source
* @param    :length :The number of measurement sources
* @retval   : Median
*
*/
uint32_t measure_median(uint32_t *src, uint32_t length) {
    uint32_t len = length;
    uint32_t minIndex;
    uint32_t temp, i;

    if (length == 1) {
        return src[0];
    }

    for (i = 0; i < len; i++) {
        //i is the end of the sequence that has been arranged
        minIndex = i;
        for (int j = i + 1; j < len; j++) {
            if (src[j] < src[minIndex]) {
                minIndex = j;
            }
        }
        if (minIndex != i) {
            temp = src[i];
            src[i] = src[minIndex];
            src[minIndex] = temp;
        }
    }
    return src[length / 2 - 1];
}

/**
* @brief    :The distance should be measured before the Nested attack. If the distance is appropriate, you can quickly crack
* @param    :u64Key  : The U64 value of the secret of the card
* @param    :block    :Verified block number
* @param    :type     :Type type, 0x60 (A key) or 0x61 (B secret)
* @param    :distance : Final distance
* @retval   : Operating result
*
*/
uint8_t measure_distance(uint64_t u64Key, uint8_t block, uint8_t type, uint32_t *distance) {
    struct Crypto1State mpcs = {0, 0};
    struct Crypto1State *pcs = &mpcs;
    uint32_t distances[DIST_NR] = { 0x00 };
    uint32_t uid;
    uint32_t nt1, nt2;
    uint8_t index = 0;
    uint8_t res;

    uid = bytes_to_num(mf1_attack_core.u8Mf1ToolBoxUidArray, 4);
    printf("UID: %08X\n", uid);
    
    do {
        // Reset card communication
        Halt_Func(0, NULL);
        printf("Halt tag at first ...\n");

        //1.WUPA/REQA
        uint16_t resp = X_RF14443A_Reqa();//success return ATQA
        if(resp == 0xFFFF){
            return 1;
        }

        //3.SEL UID -- Quick select
        res = X_RF14443A_SelCL1(mf1_attack_core.u8Mf1ToolBoxUidArray);//success return SAK
        if(res == 0xFF){
            return 3;
        }

        // Perform the first verification in order to obtain the unblocked NT1
        res = authex(pcs, uid, block, type, u64Key, AUTH_FIRST, &nt1);
        if ( res!= 0) {
            printf("Auth failed 1\n");
            return 4;
        }
        // Met the nested verification to obtain the encrypted NT2_ENC
        res = authex(pcs, uid, block, type, u64Key, AUTH_NESTED, &nt2);
        if ( res!= 0) {
            printf("Auth failed 2\n");
            return 5;
        }        

        // Determine whether the two random numbers are the same, under normal circumstances,
        // We can't bring the same random number, because PRNG is updating chip at any time
        // If you really encounter the same NT, then it can only be explained that this card is a ST card for special firmware
        if (nt1 == nt2) {
            printf("StaticNested: %08x vs %08x\n", nt1, nt2);
            *distance = 0;
            return 0;
        }
        // After the measurement is completed, store in the buffer
        distances[index++] = measure_nonces(nt1, nt2);
        // NRF_LOG_INFO("dist = %"PRIu32"\n\n", distances[index - 1]);
    } while (index < DIST_NR);

    printf("3 distances: %d %d %d\n", distance[0], distance[1], distance[2]);
    //The final calculation of the distance between the two NTs and spread it directly
    *distance =  measure_median(distances, DIST_NR);
    // You need to return the OK value to successfully log in
    return 0;
}


//前置工作

/**
* @brief    :Determine whether this card supports StaticNESTED attack
* @retval   : If support, return nested_tag_is_static
* If support, return nested_tag_is_static, if not support,
* 判断是否为StaticNESTED卡片 -- 需要调用staticnested_recover_key()函数
*/
#include "X_mf1_staticnested.h"
extern uint8_t staticnested_recover_key(uint64_t keyKnown, uint8_t blkKnown, uint8_t typKnown, uint8_t targetBlock, uint8_t targetType, mf1_staticnested_core_t *sncs); 

uint8_t check_static_prng() {
    
    printf("check_static\n");

    uint8_t res = 0;

    RF14443A_Carrier_On_Delay(1000); //2.36ms   //32/fc
    X_PIOCapture1Init();

    if (0 == staticnested_recover_key(mf1_attack_core.keyKnown, mf1_attack_core.blkKnown, mf1_attack_core.typKnown, mf1_attack_core.targetBlock, mf1_attack_core.targetType, &staticnested_core))
    {
        printf("check_static ok..\n");

        printf("check_static uid: %08X \n", staticnested_core.uid);

        printf("check_static nt0: %08X \n", staticnested_core.nt0);
        printf("check_static nr0: %08X \n", staticnested_core.nr0);
       
        printf("check_static nt1: %08X \n", staticnested_core.nt1);
        printf("check_static nr1: %08X \n", staticnested_core.nr1);
    
        if (staticnested_core.nt0 == staticnested_core.nt1)
        {
            res = 0;  //成功
        }
        else 
        {
            printf("check_static nt0!=nt1..\n");
            res = 2;  //不相同
        }
    }
    else
    {
        printf("staticnested err..\n");
        res = 1;  //未检测到卡片或未检测到mifare1卡片
    }

    X_PIOCapture1Deinit();
    X_NFCFiledOff();

    return res;
}

/**
* @brief    : Determine whether this card supports the most common, weaker, and easiest nested attack, or static, or hardnested
* @retval   : critical result
* 判断卡片类型，以决定后续的处理
*/
uint8_t check_prng_type(mf1_prng_type_t *prng_type) {
    uint8_t status;
    uint32_t nt1;

    // First, check whether the card is a StaticNESTED card
    status = check_static_prng();
    if (status != 0) {
        if (status == 1) {
            printf("check_prng_type: No card or not a mifare1 card\n");
            return status;
        } else if (status == 2) {
            printf("check_prng_type: nt0!=nt1\n");
        } else {
            printf("check_prng_type: Unknown error\n");
        }    
    }
    else {
        printf("check_prng_type: nt0==nt1\n");
        *prng_type = PRNG_STATIC;
        return 0;
    }

    // Non -Static card, you can continue to run down logic
    // ------------------------------------
    //此处正常操作，应该是再次获取nt，来判断是否为弱随机数卡片，还是强随机数卡片
    //但因为上一次我们已经获得了两次nt，可以直接使用其中的一个nt来判断是否为弱随机数卡片，还是强随机数卡片

    //Calculate the effectiveness of NT
    if (check_lfsr_prng(staticnested_core.nt0)) {
        // NRF_LOG_INFO("The tag support Nested\n");
        *prng_type = PRNG_WEAK;
    } else {
        // NRF_LOG_INFO("The tag support HardNested\n");
        // NT is unpredictable and invalid.
        *prng_type = PRNG_HARD;
    }
    
    return 0;
}

uint8_t X_scanmf1_demo()
{
    uint8_t res;
    mf1_prng_type_t nested_prng_type;

    //初始化MF1攻击核心结构体
    //mf1_attack_core.keyKnown = 0x0000FFFFFFFFFFFF;
    //mf1_attack_core.blkKnown = 0x04;
    //mf1_attack_core.typKnown = 0x60;
    //mf1_attack_core.targetBlock = 60;
    //mf1_attack_core.targetType = 0x60;

    //1. 先判断类型 -- 决定后续的处理
    res = check_prng_type(&nested_prng_type);
    //0 -- StaticNESTED, 1 -- No card or not a mifare1 card, 2 -- nt0!=nt1, 3 -- Unknown error, 4 -- Weak PRNG, 5 -- Hard PRNG

    mf1_attack_core.prng_type = nested_prng_type;

    if (res == 1) return 0xFF;  //No card or not a mifare1 card
    else
    {
        return nested_prng_type;  //Success
    }
}