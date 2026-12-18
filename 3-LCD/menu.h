#ifndef __XMENU_H__
#define __XMENU_H__
/*
菜单设计模式
最多三级菜单，分别用3个字节来表示，进下一级菜单，自动左移一个字节
例：
主菜单，编号为000001
    主菜单下的第三个选项，编号为000103
每个菜单下面的选项，用一个字节来表示；
从上一级菜单进入时，选中指定项
从下一级菜单返回时，自动回退上一级该主项
上下翻动时，自动补满整屏
*/

////////main menu///////////
const char Menu_000000[] = {
"\
GroveNFC            \
1.Emulator          \
2.Reader            \
3.MF1 Tools         \
4.Setting           \
5.About             "
}; 
////////////////////////////

/////////1st menu///////////
const char Menu_000001[] = {
"\
Emulator            \
1.MF1_4B1K          \
2.MF1_4B4K          \
3.MF1_7B1K          \
4.MF1_7B4K          \
5.NTAG21X           \
6.ISO15693          \
7.CHINA ID-II       \
8.Amiibo            \
0.<--               "
};

const char Menu_000002[] = {
"\
Reader              \
1.Save To E_File    \
0.<--               "
};

const char Menu_000003[] = {
"\
MF1 Tools           \
1.Nested            \
2.StaticNested      \
3.HardNested        \
4.Darkside          \
5.Tag-on Sniff      \
6.Tag-off Sniff     \
7.Dictionary        \
8.Scan Type         \
9.Get FDT           \
0.<--               "
};

const char Menu_000004[] = {
"\
Setting             \
1.Upgrade           \
2.Format Disk       \
3.Reboot            \
4.Interface         \
5.LCD Contrast      \
6.USB Mode          \
0.<--               "
};

const char Menu_000005[] = {
"\
System Info         \
HW:V1.2-20260428    \
FW:20261125         \
0.<--               "
};

/////////////////////////////

/////////2nd menu////////////

/*emulator data file not exist*/
const char Menu_0001xx_FileErr[] = {
"\
Emulator            \
File open failed    \
or other errors!    \
0.<--               "
};
/*MF1_4B1K list*/
/*current/total -- 0001/1023*/
/*UID*/
const char Menu_000101[] = {
"\
E-MF1_4B1K          \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000102[] = {
"\
E-MF1_4B4K          \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000103[] = {
"\
E-MF1_7B1K          \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000104[] = {
"\
E-MF1_7B4K          \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000105[] = {
"\
E-NTAG21X           \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000106[] = {
"\
E-ISO15693          \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000107[] = {
"\
E-CHINA ID-II       \
       /            \
                    \
<Enter> to exit     "
};
const char Menu_000108[] = {
"\
E-Amiibo            \
       /            \
                    \
<Enter> to exit     "
};

const char Menu_000301[] = {
"\
Nested              \
1.Scan              \
2.Decode            \
0.<--               "
};

const char Menu_000302[] = {
"\
StaticNested        \
1.Scan              \
2.Decode            \
0.<--               "
};

const char Menu_000303[] = {
"\
HardNested          \
1.Scan              \
2.Decode            \
0.<--               "
};

const char Menu_000304[] = {
"\
Darkside            \
1.Scan              \
2.Decode            \
0.<--               "
};

const char Menu_000305[] = {
"\
Tag-on Sniff        \
1.Start             \
2.Decode            \
0.<--               "
};

const char Menu_000306[] = {
"\
Tag-off Sniff       \
1.Start             \
2.Decode            \
0.<--               "
};

const char Menu_000307[] = {
"\
Dictionary          \
1.Scan              \
0.<--               "
};

const char Menu_000308[] = {
"\
Scan Type           \
1.Scan              \
0.<--               "
};

const char Menu_000309[] = {
"\
Get FDT             \
1.Scan              \
0.<--               "
};

const char Menu_000401[] = {
"\
Upgrade             \
1.Continue          \
0.<--               "
};
const char Menu_000402[] = {
"\
Format Disk         \
1.Continue          \
0.<--               "
};
const char Menu_000403[] = {
"\
Reboot              \
1.Continue          \
0.<--               "
};
const char Menu_000404[] = {
"\
Interface           \
1.USB               \
2.BLE               \
0.<--               "
};
const char Menu_000405[] = {
"\
LCD Contrast        \
                    \
<Enter> to exit     "
};
const char Menu_000406[] = {
"\
USB Mode            \
1.MSC + CDC         \
2.MSC Only          \
3.CDC Only          \
0.<--               "
};
const char Menu_000401_status[] = {
"\
                    \
DFU mode...         \
                    \
                    "
};
const char Menu_000402_status[] = {
"\
                    \
Formatting...       \
                    \
                    "
};
const char Menu_000403_status[] = {
"\
                    \
Restartting..       \
                    \
                    "
};

#endif