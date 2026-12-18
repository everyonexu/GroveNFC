#ifndef __XTIMER_H__
#define __XTIMER_H__

/*
主循环中的定时任务
1、状态指示
2、按键扫描
3、LCD刷新
*/


extern uint32_t u32SysTimerCounter;

extern uint32_t u32MenuStatus;

extern uint32_t u32CurrentFileSize;
extern uint16_t u16CurrentSim;
extern uint16_t u16TotalSim;

void X_TimerInit();
void X_TimerTask();

#endif