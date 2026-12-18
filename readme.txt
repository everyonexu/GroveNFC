//////////////////////////////////////////////////////////////////////////////////////////
Flash存储区域统一定义在"1-USB/flash.h"
-------置顶Flash地址分配---------
#define FLASH_FAT_OFFSET       0x1E0000  //文件系统，2MB的最后128K
#define FLASH_TARGET_OFFSET ((2048-256) * 1024)  //兼容I2C方式的纯数据存储，紧挨文件系统的128K

//PS-20260205
直通数据PN532_RFCMD_InCommunicateThru的“E0 50”命令，未知其意义，若不执行该动作，
则PN532_RFCMD_InListPassiveTarget动作无正确返回(原处理方式为多次执行Reqa来规避)
///////////////////////////////////////////////////////////////////////////////////////////
20261125：
1、USB可调整配置描述符，可枚举为MSC+CDC(默认)、MSC、CDC，防止苹果电脑接管MSC之后CDC无效
2、菜单Setting-USB Mode用于选择该配置；配置存于README.TXT文件，头三个字节RES MSC CDC对应以上三种配置

20261112:
1、Core1延时增加到5us，打印I2C handle..；
2、scan type的bug修正-KEY_ESC；
3、format disk之后会重启-原看门狗启动放在格式化之后，结果不起作用--原因不明

20261109：
1、库更新至LibSRC-20261109 -- PIO采用固定加载于地址0，切换的时候不再使用add&remove，避免加载过程中的地址偏移

20261031：
1、增加OneToAll.bin文件
2、DarkSide采集数据、恢复密钥、状态显示，均OK
3、Nested、StaticNested、DarkSide、Mfkey64(Tag-On)、Mfkey32(Tag-Off)，本地解码及显示均OK
4、偶发LCD显示异常 -- I2C clk 由400K调整为200K
5、偶发LCD重启显示 -- BLE部分重启(调整为200K并没有改善)

20261030：
1、模拟卡和Amiibo，汉字显示OK -- 有文件显示，无文件则不显示
2、增加X_crackdemo.h，方便编译时选择demo数据/实际采集数据
3、各demo数据恢复密钥时间：
    Nested: 288s, 应为270s？
    StaticNested: 57s
    DarkSide: 4s
    demo data in file "SNIFFOFF.BIN" Mfkey64: 45s
    demo data in file "SNIFFOFF.BIN" Mfkey32: 19s
4、考虑增加一个文件，用于“知一密破解”，存储已知key block authmode、目标block authmode、目标block authmode
5、考虑darkside增加采集步骤的显示

20261029：
1、增加BLE/USB选中标识 OK
2、增加调节LCD背光 OK
3、电池图标及BLE图标 OK
4、显示各级菜单时，line0的最后三个图标位置不刷新--LCD_show_line
5、修正u8CommInCommunicateThru()中返回u8I2cDataBuf[PN532Frame_LCS]值错误的bug，系未用0x100减PN532Frame_LEN
6、功耗120-130mA

20261028:
1、增加单独的函数检测BLE&LCD是否在线，确定是否支持BLE<-->UART；
2、增加单独的读取LCD背光亮度函数
3、增加启动之后检查BLE配置状态，OFF模式则关闭BLE；

20261027：
1、指定各类信息的显示位置
2、Nested的参数NestedCtx nctx设置为全局变量，用于显示恢复出来的多个密钥
3、有时？恢复密钥的速度明显变慢：Nested 270s-->330s Mfkey32 19.6s-->24s
4、重新上电跑本地数据，Nested 仍然 270s Mfkey32 仍然 20s；可能有内存泄露的问题？
5、BLE OK -- 接收超时36us
6、增加判断冷启动、uf2启动、看门狗启动，用于是否刷新LCD
7、待增加USB/BLE配置、LCD背光配置

20261026：
1、原LCD_9632版本功能基本移植OK -- 破解时的状态刷新待改进(重复多次刷一行导致部分字符闪烁)
2、待增加重启(无论什么原因)重新刷新LCD
3、待增加开关BLE
4、待增加UART

20261024：
1、更改为TFT LCD 128*128版本，实际由CH584去驱动LCD，当作文本显示器使用
2、I2C控制CH584显示、背光、蜂鸣器、按键
3、CH584 I2C从机读取时，写读取寄存器后应Stop，然后再启动读取


20261015：
1、增加对ISO15 nxp模拟标签的私有命令支持
2、增加定义ISO15模拟标签类型 -- 暂时未用到
3、ISO15模拟标签代码中，返回数据改为统一处理，不再在每个命令中独自返回 -- 减少占用RAM和Flash 160字节
4、random_number 返回 "00-00"，获得密码"19 05 14 07"

20261014：
1、ISO15模拟nxp标签时，Taginfo会发送nxp私有命令AB来获取标签信息--待修正

20261012：
1、移植Darkside OK；Demo三组数据，恢复时间分别为：3.49s 7.68s 6.25s

20261010：
1、更新库至LibSRC-20261010-V2.3.0 -- ISO14A增加FDT返回值，用于检测Mifare 1卡片的响应时间 -- 可以区分模拟卡
2、增加显示FDT OK
3、模拟MF1时，检查权限部分，也放在SRAM中运行，此处会增加占用SRAM 400 bytes -- FDT会由10降低为9
4、nested更新为“提前退出版本” -- Demo数据第二轮过后解出5个key，然后退出，不再查找剩余的可能性
5、“提前退出版本”实际采集nonce恢复密钥OK
6、Demo数据耗时对比 -- 总共产生9对ntp&ks1，其中第二对恢复出5组密钥
	新版本：round 0至132秒，round 1至270秒，退出
	旧版本：round 0至132秒，round 1至270秒 ... 141x结束

20261006：-- 必须先扫描卡类型，里面有初始化MF1攻击核心结构体
1、适应Nested的需要，mf1_attack_core_t中增加mf1_prng_type_t prng_type，uint32_t distance;
2、uint32_t distance，理论用途如下： 
    典型用途是：在后续密钥恢复时，知道 nt1 到 nt2 之间 PRNG 大致前进了多少步（即距离 d），
    从而在枚举 prng_successor(nt1, d) 时把搜索范围限制在 d 附近，而不是从 0 到 65535 全范围枚举，以缩小候选 nt2 的集合，加速恢复。
3、增加卡类型的判断，后面做分支处理  -- 在卡类型判断中，初始化MF1攻击核心结构体
4、恢复密钥，迁移至mfkey.c；之前速度比单独跑慢，可能是放在I2C_Function.c里面，有些内联函数没有展开导致？
5、恢复X_Crypto1.h，不再合并在X_Crapto1.h
6、移植nested，大约180s跑一对可能的组合 -- 由全部跑一遍改为只跑前3对(12 pairs需要跑2150秒) -- 未能恢复正确的密钥
    for(uint32_t pi = 0; pi < search_count; pi++) {  //only search NESTED_MAX_SEARCH_PAIRS
    //for(uint32_t pi = 0; pi < ctx->num_pairs; pi++) {  //search all pairs
7、只跑前3轮，回退至正常版本
8、dist限制在+-3的情况，依然不能恢复
9、恢复到原来 -- 改为："至少匹配2对"改成"必须全匹配"  PS-20261006
10、恢复到原来 -- 改为：把多数票改成全匹配 PS-20261006
11、内部静态函数，全部放到RAM中执行 -- 更改之前RAM占用51656，更改之后RAM占用54888；执行时间看起来没有差异
12、改用Demo数据，查看结果是否相符 -- 恢复出5个密钥，与PC端相符，耗时1412s

20261004：
1、增加菜单0308，用于测试关闭Core1对功耗的影响；
2、意外发现功耗降低了？103-99-95-91-87，大部分95-91-87，CC表测试平均电流96mA
3、Core1停机，约88mA，仅减少8mA

20261003：
1、尝试MF1破解的采集数据与恢复密钥分开；
2、共同的uid keyKnown blkKnown typKnown targetKey targetBlock targetType；放置在一个结构体中-mf1_attack_core
3、采集部分：
    HardNested之前已完成分离；
    mfkey32在模拟中已完成；
    mfkey64在模拟中已完成；
4、移植单独的staticnested，又出现nt最后一个字节变成00的情况 -- 原来曾通过printf("get nt1: %08X\n", nt1)解决过；新的解决方法：
    三个变量设置为static -- static uint32_t uid, nt1, nt2;
    mf1_staticnested_core_t 结构体内均为32bits，避免恢复密钥时的再次转换
5、移植单独的nested，出现与staticnested一样的问题--nt最后一个字节变成00，用static uint32_t uid, nt1, nt2解决
6、移植单独的darkside，原来的X_darkside_demo()，第一行是X_NFCFiledOff();？？ -- 修正为X_NFCFiledOn();
7、待增加darkside状态显示、hardnested状态显示、nested状态显示


20261002：
1、更新库，运行在339MHz才打印输出Flash UID；检测到README.TXT中未支持本地解密功能时将IO输出能力降低
2、故可删除main中第一步的初始化调试串口输出
3、增加两个I2C寄存器，用于MF1攻击和破解时的状态记录
4、字典破解显示尝试次数，成功后显示密钥或尝试次数
5、StaticNested显示耗时、密钥数量、轮数，成功后显示耗时恢复密钥的数量
6、Mfkey显示组数和轮数，成功后显示耗时及密钥

20261001：
1、更新库，将Flash区域划分放在Core0.h中；该API也已上传到Github
2、增加Mifare1字典攻击，速度--512 keys 3045902 us(单KEYA，无log输出)；512 keys 3957480 us(单KEYA)

20260930：
1、增加StaticNested -- 扫描所有可能密钥的情况下，约108-09秒可恢复出密钥
2、gen1仅扫描一个密钥，约53秒可恢复出密钥；最快测试到6秒、27秒
3、增加的fudan可能有问题，并没有被实际调用--先改名不使用

20260929：
1、README.TXT格式
	第一行EN或CN，表明英文版还是中文版，中文版即可支持汉字显示
	第二行依据Flash OTP加密结果再次加密得到16字节，用于是否支持本地解密功能
	第三行及以后xxxx
	About中显示Flash UID，
    本修改用于兼容之前的加密，并且使用本加密确定是否支持本地解密功能
2、因上述1的原因，修改库文件，增加再次加密的检验 -- 注意Flash地址，如果调整了文件大小，需要在库中对应调整
3、上电调试串口输出SN，用于兼容之前的加密；因初始化前后的主频不一致，故分别在其前后调用一次调试串口的初始化

20260928：
1、移植mfkey32 OK，但速度比纯净版(仅跑mfkey)慢一半(第一组数据85秒 --> 147.6秒)
2、filter函数用查表更快(第一组数据147.6秒 --> 184秒)
3、以上系修改后未使用内联函数，修改为内联函数之后，稍慢一点(第一组数据85.07秒 --> 90.95秒)，约慢7%
4、Mfkey32&64均OK；整体看起来速度是FlipperZero的5倍
5、20261005补计
	.\mfkey32v2.exe  b5914b42   0ee86442   e3909538   6eb111e6   d5a56976   ea4da6d0   63b4076f
	此条数据运行时间对比：
	FlipperZero：100秒
	GroveNFC：19.6秒

20260918：
1、分文件夹存储、长文件名、文件名大小写，均OK
2、文件名统一在X_FAT12.h中使用宏定义说明
3、从Amiibo/key_retail.bin读取加密数据验证OK
4、Amiibo相关源文件统一放在Amiibo文件夹下面，不再区分include和src
5、Amiibo功能完成 -- 增加长按确认键，用于切换不同UID的数据
6、Tools下增加python版本Amiibo数据合成工具

20260917：
1、移植Amiibo，解密原数据，用新UID加密后输出OK；待后续密钥从key_retail.bin加载；
2、似乎并不需要520字节填满 -- Chai数据，仅00-27H，28H为LOCK2-3，29H为CNT0-CNT1；仍能被TagMo识别为Chai
3、可能2的结果，是因为将数据修改之后，原判断Ntag215的标志字节被修改，回复了错误型号所导致 -- 确实如此，已修正
4、方便将结果输出为与TagInfo一致，删除原util.c及printhex，修改输出格式
5、删除version.c&version.h

20260914：
1、统一为拨轮往右为增加，往左为减小
2、增加可选项--是否支持显示汉字，仅在MF1_4B1K中做演示

20260913:
1、模拟15693时，只要读取了其中的一个，其他的便无法模拟，原因有两个：
    A. 库中接收到EOF即认为有写入动作
    B. A导致写入时先移除PIO引起gWriteToFile -- 该部分代码移除后发现了A问题
    C. 库中不能简单以EOF判定为写入动作，应判断EOF前一个命令是否为u8TagRecvCmd[1] - ISO15693_WRITEBLOCK(0x21)
    D. 更新NFCLib(LibSRC-20260913-V2.3.0)
2、Flash存储区域统一定义在"1-USB/flash.h"
3、第一行菜单最后两个字符位置不刷新，留给电池电量使用
4、电量图标显示OK
5、About菜单显示软硬件版本OK
    
20260912：
1、因将USB CDC分拆成Core0处理需要操作Flash部分，Core1处理其他部分；不成功，故恢复20260911版本
2、gSetWorkMode记录通过UART设置的工作模式，每20ms?模拟执行一次按键动作，直到进入指定的模式
3、待完整测试三种写入方式是否会导致异常：X_NFCWriteTagData(仅模拟卡状态) X_I2cWriteFlashTask X_I2cWriteFileTask
4、因改变了设置工作模式的处理方式，X_RemoveTagPIO没有必要了
5、MifareOne Tool扫描卡片时，部分命令提示Length checksum mismatch，待检查

20260911：
1、I2C模拟标签时，写入标签数据，需要运行在Core0，将其单独列为一个函数，主循环中调用
2、PN532_MISCCMD_UartSetWorkMode，三种模式切换OK -- 待更改
3、嗅探指示灯OK；嗅探上传解码OK；嗅探数据保存于SNIFFOFF.BIN；
4、USB CDC 读写模拟卡数据
    A. 增加返回的错误类型 PN532_ERROR_PARAMETER
    B. 增加变量gWriteToFile用于在Core0中将数据写入文件？？？
5、从模拟卡状态直接退回PN532状态，此时没有将修改过的数据写入文件！！！
6、宜将设置工作模式细分 -- 模拟卡模式、嗅探模式、退出以上两种模式，用命令来区分与PN532的不同--待明天完成
    因模拟卡模式被改写后，退出到默认模式无法完成数据解写入；也考虑不能通过USB CDC 读写模拟卡数据或者该部分操作仅在Core0完成，而不进入Core1

20260910
1、根据文件readme.txt中的头两个字符，EN开机显示Github链接；CN开机显示B站链接
2、增加重启菜单项

20260909B：
1、修正Bug -- 原Core1回复数据长度为0 ，仍有数据发出；但原设计目的是数据长度为0，表示异常
2、尝试设置工作模式 -- 步骤及两核之间交互太多且不易同步
3、特殊菜单值一键(确认键，实际未判断键值)进入 -- 已完成PN532模式及模拟MF1_4B1K，其他部分待完成
4、为防止两核之间不同步，Core1返回数据后，延迟50ms后设置键值为确认健 -- 会否有两核同时调用sleep_ms的风险？


20260909A：
1、MifareOneTool GUI版本，扫描卡片 OK、知一密破解 OK、HardNested采集Nonce OK
2、HardNested采集Nonce 速度可达39秒采集3703个，即一秒95个

20260908B：
1、增加PN532Killer -- 因此暂时移除CLI部分(未删除文件，仅不参与编译)
2、USB CDC 接收正常、发送正常、解码帧正常
3、发送到Host时，需要等待前一包数据发送完成
4、MifareOneTool GUI版本 “检测连接”用到的命令全部OK

20260908A：
1、无卡嗅探 TAGOFFSNIFF OK；
2、有卡嗅探 TAGONSNIFF OK；

20260907：
1、从mf1_toolbox.c移植Nested；暂不理解distance参数形成的逻辑，只是流程上跑通；
2、从GroveNFC项目中移植原已跑通的DarkSide -- 
    A. 修改一项：获取Nt方式，Nt只跑16次，找出重复次数最多的；
    B. 增加一项：卡片移除直接退出；
3、HardNested从PN532Killer移植OK -- 额外开辟9字节结构体缓冲hardnested_core(Attack_HardNested_EN有效时X_Mifare.c中才会对该变量进行操作)
4、HardNested速度，大约22秒2000个
5、待完成无卡嗅探&有卡嗅探

20260906：
1、从mf1_toolbox.c移植，StaticNested 完成 -- 但nt1必须printf("get nt1: %08X\n", nt1)才正确，否则最后一个字节变为00

20260905：
1、增加ISO14A类型显示，待转存至文件
2、按键UP&DOWN合并处理
3、StaticNested 完成
4、Nested添加未完成 -- 欠缺distance参数部分
5、待完成HardNested和DarkSide
6、移植自PN532Killer的版本，简化太多，宜重新从mf1_toolbox.c移植

20260904：
1、IIC增加快捷方式寄存器，用于快速进入Reader&Tag模式 -- 暂时无用途；
2、昨日Bug，系扫描15后，未卸载其PIO -- 代码中看着无异常，但实际没有发送出关射频场的命令
3、移除扫描15中的发送接收部分，能正常发出关射频场的命令
4、扫描到15 Tag时，能正常发出关射频场的命令 -- 一直处于busy状态？延迟80ms后正常
5、更新NFC Lib(LibSRC-20260904-V2.3.0) -- 14B不再卡死；15等待时间缩短；14A缩短到检测SOF延迟时间(减少1.18us--16/fs)
6、14A 发送GetVersion会导致不能移除14A PIO，导致14B无法读取 -- 原因如下
    A. 发送采用了固定超时2000：recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, recv_nbit, 0, 2000);
    B. 修改为设定值之后OK：recv_len = RF14443A_Reader_RecvData(u8I2cDataBuf, recv_nbit, 0, X_I2cSysReg.FWI + 9);

20260903：
1、扫描无法正常读取的解决方法：
    A. 每次读取前，复位并重新加载Core1 -- 不重新加载也不影响
    B. 每种类型扫描结束后，除Core1关闭RF场之外，Core0也执行一次关闭(扫描顺序不同，Core1并不能完全关闭RF场)
    C. 以上处理后，单独14B OK；但四种一起时，仅14B不行，但逻辑分析仪上波形有，估计14B接收解码的问题
    D. 14B原上升沿下降沿均触发，扫描过其他类型之后，仅再下降沿触发，无上升沿触发，过导致解码错误--原因不明
    E. 通过IIC操作，可以正常读取四类卡片
2、待更改为每写一个寄存器即触发一次Core1，完全模拟IIC触发的方式


20260902：
1、基于NFC Lib(LibSRC-20260901-V2.3.0)
2、multicore_reset_core1();multicore_launch_core1(core1_main);使用场景：
    A. 直接操作Flash的时候；比如格式化磁盘、存储配置、IIC EEPROM写入等
    B. 文件系统操作；宜调用write_file_part前后使用，避免其他地方操作引起Core1状态混乱
3、MF1_4B1K MF1_4B4K MF1_7B1K MF1_7B4K NTAG21X ISO15, 写入OK(修改Mifare1模拟卡部分，支持4K)
4、PM3测试FDT：读取Block数据--“hf mf rdbl --blk 0 -k FFFFFFFFFFFF” 显示FDT--“hf 14a list --frame”
    读取Mifare1 Block的结果：第一次1396，此后结果为1204或1268，对应卡片为1188或1252
5、单独扫描四种类型均OK
6、异常：
    A. Felica ISO15 ISO14A时，仅ISO14A无法读取
    B. ISO14B Felica ISO15时，仅Felica正常读取
    C. ISO14A ISO14B Felica ISO15时，任何一种都无法读取且极易卡死

20260901：
1、MF1 Ntag 15693，从文件读取数据，模拟卡OK
2、待增加模拟卡数据被更改时，写入到文件(Flash)
3、待增加读取各种卡并显示UID及类型
4、待增加模拟身份证

20260831：
1、UI操作从文件中读取数据，模拟MF1_4B1K OK
2、虽然开了128K的文件空间，但大于64K无法写入--#define  DISK_BLOCK_NUM  256
    --usb_msc_drive.c 中 #define  DISK_BLOCK_NUM  128
    --int32_t tud_msc_write10_cb 中判断 if (lba >= DISK_BLOCK_NUM)
3、设置菜单增加进入DFU模式、格式化磁盘，OK

20260830：
1、添加两个32*32的二维码(Github 29*29，Bilibili 25*25)

20260829：
1、写Flash之前，// 1. 复位 Core 1（它会彻底停止，不再访问 Flash）multicore_reset_core1();
2、写Flash完成，// 3. 重新启动 Core 1（此时 Flash 总线已恢复，从 Flash 取指完全安全）multicore_launch_core1(core1_main);
3、注意 -- 所有写Flash的动作，均需在core0上完成；core1不要对变量进行初始化，完全依赖core0 
4、基于NFC Lib(LibSRC-20260829-V2.3.0) 
5、完成从主菜单进入下一级菜单并原路返回，刷新放在Timer中进行 
6、Emulator读取文件错误处理OK；待读取正确的并显示出来

20260828：
1、基于SDK 2.3.0
2、已增加LCD UI、FAT12文件系统
3、IIC操作OK
4、IIC操作时，通过U盘方式改写文件会挂掉 -- 待后续改进
5、既然NFC全部翻入SRAM中运行不可行，考虑更新NFC Lib(目前基于LibSRC-20260821-V2.3.0)
6、待增加IIC Register，选择模拟卡模式及SLot
7、Deepseek说明当core0有写Flash操作时，core1部分必须全部在SRAM中运行，否则会挂掉
8、依据以上情况，是否分成四种类型来处理？或者单核运行所有？

初始情况：
1、基于SDK 2.1.0的Pico_NFC-20260703
2、待增加LCD UI、FAT12文件系统
3、IIC、 USB CDC、UI，三种操作方式
4、待更新NFC Lib
5、考虑FM1208的模拟
6、移除其他不相关的部分