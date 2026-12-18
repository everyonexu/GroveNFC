/**
 * RP2040 启动/复位原因获取与带魔术数的主动重启
 *
 * 硬件上没有"UF2 烧写完成"这一复位源：bootrom 写完 UF2 后是用看门狗定时器
 * (WATCHDOG.REASON.TIMER) 重启芯片的，因此统一归类为 BOOT_REASON_BOOTROM。
 * 复位后可见的标志位：
 *   CHIP_RESET.HAD_POR / HAD_RUN / HAD_PSM_RESTART   (RO，每次复位自动刷新)
 *   WATCHDOG.REASON.TIMER / FORCE                    (非看门狗复位时读为 0)
 *   WATCHDOG.SCRATCH0..7                             (仅 POR 清零，其余复位保留)
 */
#ifndef _BOOT_REASON_H
#define _BOOT_REASON_H

#include <stdint.h>

// SCRATCH2：bootrom 只用 SCRATCH0/1（reset_usb_boot 参数）和 SCRATCH4..7
// （watchdog_reboot 跳转信息），SCRATCH2/3 空闲，用它做我们自己的标记。
#define APP_REBOOT_MAGIC     0x5a5aa5a5u

// SCRATCH4 的取值语义（来自 pico-sdk / bootrom 实现，只读参考）
#define SCRATCH4_JUMP_MAGIC  0xb007c0d3u  // bootrom/SDK 跳到指定地址启动
#define SCRATCH4_WDT_ENABLE  0x6ab73121u  // SDK watchdog_enable() 写的标记
#define SCRATCH4_PLAIN_REBOOT 0x00000000u // watchdog_reboot(pc=0) 与 bootrom 烧写后重启

typedef enum {
    BOOT_REASON_POR = 0,     ///< 上电 / 掉电欠压(BOR)   HAD_POR
    BOOT_REASON_RUN_PIN,     ///< RUN 引脚（复位按键）   HAD_RUN
    BOOT_REASON_DEBUG,       ///< 调试口 rescue reset    HAD_PSM_RESTART
    BOOT_REASON_BOOTROM,     ///< bootrom 重启：拖入 UF2 烧写完成 / picotool reboot
    BOOT_REASON_JUMP,        ///< bootrom 跳到指定地址（RAM 镜像 / reset_usb_boot）
    BOOT_REASON_APP_REBOOT,  ///< 本程序主动调 app_reboot() 重启（魔术数命中）
    BOOT_REASON_WATCHDOG,    ///< watchdog_enable() 超时
    BOOT_REASON_SOFT,        ///< 其它软复位（SYSRESETREQ 等）
} boot_reason_t;

typedef struct {
    uint32_t chip_reset;  ///< VREG_AND_CHIP_RESET.CHIP_RESET 原始值
    uint32_t wd_reason;   ///< WATCHDOG.REASON 原始值
    uint32_t scratch2;    ///< SCRATCH2，本模块的"主动重启"魔术数
    uint32_t scratch4;    ///< SCRATCH4，SDK/bootrom 写入的重启类型标记
} boot_reason_raw_t;

/**
 * 锁存复位原因。必须在 main() 最开头、stdio 初始化和任何看门狗操作之前调用：
 * watchdog_enable() 会覆盖 SCRATCH4，晚读会丢失 "bootrom 重启" 的判据。
 * 可重复调用，只有第一次生效。
 */
void boot_reason_capture(void);

boot_reason_t boot_reason_get(void);
const char *boot_reason_str(boot_reason_t reason);

/** 打印复位原因及原始寄存器值，需先初始化 stdio */
void boot_reason_print(void);

/** 取锁存时的原始寄存器快照（调试用） */
void boot_reason_get_raw(boot_reason_raw_t *out);

/**
 * 带魔术数的主动重启：先往 SCRATCH2 写魔术数，再让看门狗延时重启。
 * 下一次启动时 boot_reason_get() 会返回 BOOT_REASON_APP_REBOOT。
 * @param delay_ms 重启延时，0 表示立即；RP2040 上限约 8 s
 */
void app_reboot(uint32_t delay_ms) __attribute__((noreturn));

#endif // _BOOT_REASON_H
