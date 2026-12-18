#include <stdio.h>
#include <stdbool.h>

#include "pico/stdlib.h"
#include "hardware/watchdog.h"
#include "hardware/structs/watchdog.h"
#include "hardware/structs/vreg_and_chip_reset.h"

#include "boot_reason.h"

static bool s_captured;
static boot_reason_t s_reason;
static boot_reason_raw_t s_raw;

static boot_reason_t decode(uint32_t chip_reset, uint32_t wd_reason,
                            uint32_t scratch2, uint32_t scratch4) {
    // 1. 看门狗复位优先判断。
    //    WATCHDOG.REASON 寄存器说明明确：硬件复位(POR/BOR/RUN/PSM)会把它清零。
    //    因此 wd_reason != 0 就 100% 是看门狗引起的复位；此时 CHIP_RESET.HAD_*
    //    很可能是上一次硬复位留下的陈旧值（看门狗复位不刷新 VREG 域的这些位），
    //    不能再拿 HAD_POR 去覆盖看门狗判定。
    if (wd_reason) {
        // 优先按 SCRATCH2 区分"是不是我们自己要求的重启"
        if (scratch2 == APP_REBOOT_MAGIC) {
            return BOOT_REASON_APP_REBOOT;
        }
        if (scratch4 == SCRATCH4_JUMP_MAGIC) {
            return BOOT_REASON_JUMP;
        }
        if (scratch4 == SCRATCH4_WDT_ENABLE) {
            return BOOT_REASON_WATCHDOG;
        }
        if (scratch4 == SCRATCH4_PLAIN_REBOOT) {
            // 定时器到期 + SCRATCH4==0：bootrom 烧写完 UF2 后的重启
            // （也包括本程序自己的 watchdog_reboot(0, 0, ms)）
            return BOOT_REASON_BOOTROM;
        }
        return BOOT_REASON_WATCHDOG;
    }

    // 2. 非看门狗复位：看 VREG 域的 HAD_* 位（反映最近一次硬复位源）
    if (chip_reset & VREG_AND_CHIP_RESET_CHIP_RESET_HAD_POR_BITS) {
        return BOOT_REASON_POR;
    }
    if (chip_reset & VREG_AND_CHIP_RESET_CHIP_RESET_HAD_RUN_BITS) {
        return BOOT_REASON_RUN_PIN;
    }
    if (chip_reset & VREG_AND_CHIP_RESET_CHIP_RESET_HAD_PSM_RESTART_BITS) {
        return BOOT_REASON_DEBUG;
    }

    return BOOT_REASON_SOFT;
}

void boot_reason_capture(void) {
    if (s_captured) {
        return;
    }
    s_captured = true;

    s_raw.chip_reset = vreg_and_chip_reset_hw->chip_reset;
    s_raw.wd_reason  = watchdog_hw->reason;
    s_raw.scratch2   = watchdog_hw->scratch[2];
    s_raw.scratch4   = watchdog_hw->scratch[4];

    // 清掉自己的魔术数，避免下一次软复位时被误判成主动重启
    watchdog_hw->scratch[2] = 0;

    s_reason = decode(s_raw.chip_reset, s_raw.wd_reason, s_raw.scratch2, s_raw.scratch4);
}

boot_reason_t boot_reason_get(void) {
    boot_reason_capture();
    return s_reason;
}

void boot_reason_get_raw(boot_reason_raw_t *out) {
    boot_reason_capture();
    *out = s_raw;
}

const char *boot_reason_str(boot_reason_t reason) {
    switch (reason) {
        case BOOT_REASON_POR:        return "POR";
        case BOOT_REASON_RUN_PIN:    return "RUN";
        case BOOT_REASON_DEBUG:      return "DEBUG";
        case BOOT_REASON_BOOTROM:    return "BOOTROM";
        case BOOT_REASON_JUMP:       return "JUMP";
        case BOOT_REASON_APP_REBOOT: return "APP_REBOOT";
        case BOOT_REASON_WATCHDOG:   return "WATCHDOG";
        case BOOT_REASON_SOFT:       return "SOFT";
        default:                     return "UNKNOWN";
    }
}

void boot_reason_print(void) {
    boot_reason_capture();
    printf("[boot] reason = %s\n", boot_reason_str(s_reason));
    printf("[boot] CHIP_RESET=0x%08x  WD_REASON=0x%08x  SCRATCH2=0x%08x  SCRATCH4=0x%08x\n",
           (unsigned) s_raw.chip_reset,
           (unsigned) s_raw.wd_reason,
           (unsigned) s_raw.scratch2,
           (unsigned) s_raw.scratch4);
}

void app_reboot(uint32_t delay_ms) {
    // RP2040 看门狗硬件每 tick 递减两次(errata RP2040-E1)，load 上限约 8.3 s
    if (delay_ms > 8000u) {
        delay_ms = 8000u;
    }

    // 先写魔术数，再重启：复位后 SCRATCH2 仍然保留，可用于识别"是我自己要求的重启"
    watchdog_hw->scratch[2] = APP_REBOOT_MAGIC;

    // pc=0 表示不跳转，正常从 flash 的 boot2 启动
    watchdog_reboot(0, 0, delay_ms);

    for (;;) {
        tight_loop_contents();
    }
}
