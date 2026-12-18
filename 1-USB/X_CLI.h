#ifndef __XCLI_H__
#define __XCLI_H__

#define MAX_CMD_LEN     64
extern  char cmd_line[MAX_CMD_LEN];
extern  volatile int cmd_pos;
extern  volatile bool cmd_ready;

void cli_process(char *line);
void cdc_send_str(const char *str);

#endif