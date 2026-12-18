#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

#include "pico/stdlib.h"

#include "pico/bootrom.h"
#include "hardware/gpio.h"
#include "hardware/clocks.h"
#include "tusb.h"

#include "libNFC/X_Core0.h"
#include "X_CLI.h"

//#define MAX_CMD_LEN     64
#define MAX_ARGS        8
#define LED_PIN         IOO_RSSI_LED

void cdc_send_str(const char *str) {
    size_t len = strlen(str);
    while (len > 0) {
        size_t avail = tud_cdc_write_available();
        if (avail == 0) continue;
        size_t send = (len < avail) ? len : avail;
        size_t written = tud_cdc_write((const uint8_t*)str, send);
        str += written;
        len -= written;
    }
    tud_cdc_write_flush();
}

void cdc_printf(const char *format, ...) {
    char buf[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    cdc_send_str(buf);
}

typedef struct {
    const char *name;
    const char *desc;
    void (*func)(int argc, char **argv);
} cli_command_t;

void cmd_help(int argc, char **argv);
void cmd_reset(int argc, char **argv);
void cmd_led(int argc, char **argv);
void cmd_hf14a(int argc, char **argv);
void cmd_gpio(int argc, char **argv);
void cmd_test(int argc, char **argv);

static const cli_command_t cmd_table[] = {
    {"help",  "Show all commands", cmd_help},
    {"led",   "Control onboard LED: led on/off", cmd_led},
    {"reset", "Reset RP2040", cmd_reset},
    {"hf14a",  "Control HF14A: hf14a ***", cmd_hf14a},
    {"gpio",  "Set GPIO: gpio <pin> <0/1/on/off>", cmd_gpio},
    {"test",  "Test parser: test <num> <hex> [optional text...]", cmd_test},
};
#define CMD_COUNT (sizeof(cmd_table) / sizeof(cmd_table[0]))

static int parse_arguments(char *line, char *argv[], int max_args) {
    int argc = 0;
    char *p = line;
    int in_quote = 0;
    char *arg_start = NULL;

    while (*p) {
        if (*p == '"') {
            if (in_quote) {
                *p = '\0';
                if (argc < max_args) argv[argc++] = arg_start;
                in_quote = 0;
                arg_start = NULL;
            } else {
                arg_start = p + 1;
                in_quote = 1;
            }
            p++;
            continue;
        }

        if (!in_quote && *p == ' ') {
            if (arg_start) {
                *p = '\0';
                if (argc < max_args) argv[argc++] = arg_start;
                arg_start = NULL;
            }
            p++;
            continue;
        }

        if (!arg_start) arg_start = p;
        p++;
    }

    if (arg_start && *arg_start) {
        if (argc < max_args) argv[argc++] = arg_start;
    }

    if (in_quote) {
        argc--;
    }

    return argc;
}

void cli_process(char *line) {
    char *p = strchr(line, '\n');
    if (p) *p = '\0';
    p = strchr(line, '\r');
    if (p) *p = '\0';

    char *argv[MAX_ARGS];
    int argc = parse_arguments(line, argv, MAX_ARGS);

    if (argc == 0) return;

    for (int i = 0; i < CMD_COUNT; i++) {
        if (strcmp(argv[0], cmd_table[i].name) == 0) {
            cmd_table[i].func(argc, argv);
            return;
        }
    }
    cdc_printf("Unknown command: %s (type help)\r\n", argv[0]);
}

int parse_int(const char *str, int *out) {
    char *endptr;
    long val = strtol(str, &endptr, 0);
    if (*endptr != '\0') return -1;
    *out = (int)val;
    return 0;
}

void cmd_help(int argc, char **argv) {
    (void)argc; (void)argv;
    cdc_printf("\r\nAvailable commands:\r\n");
    for (int i = 0; i < CMD_COUNT; i++) {
        cdc_printf("  %-10s - %s\r\n", cmd_table[i].name, cmd_table[i].desc);
    }
}

void cmd_reset(int argc, char **argv) {
    (void)argc; (void)argv;
    cdc_printf("Resetting system...\r\n");
    sleep_ms(100);
    reset_usb_boot(0, 0);
}

void cmd_led(int argc, char **argv) {
    if (argc < 2) {
        cdc_printf("Usage: led on/off\r\n");
        return;
    }
    if (strcmp(argv[1], "on") == 0) {
        gpio_put(LED_PIN, 1);
        cdc_printf("LED on\r\n");
    } else if (strcmp(argv[1], "off") == 0) {
        gpio_put(LED_PIN, 0);
        cdc_printf("LED off\r\n");
    } else {
        cdc_printf("Invalid argument: %s\r\n", argv[1]);
    }
}

void cmd_hf14a(int argc, char **argv) {
    if (argc < 2) {
        cdc_printf("Usage: hf14a ***\r\n");
        return;
    }
    if (strcmp(argv[1], "on") == 0) {
        // Add code to turn on HF14A hardware here
        cdc_printf("HF14A on\r\n");
    } else if (strcmp(argv[1], "off") == 0) {
        // Add code to turn off HF14A hardware here
        cdc_printf("HF14A off\r\n");
    } else if (strcmp(argv[1], "getuid") == 0) {
        // Add code to get UID from HF14A hardware here
        cdc_printf("HF14A getuid\r\n");
    } else if (strcmp(argv[1], "ats") == 0) {
        // Add code to get ATS from HF14A hardware here
        cdc_printf("HF14A ats\r\n");
    } else {
        cdc_printf("Invalid argument: %s\r\n", argv[1]);
    }
}



void cmd_gpio(int argc, char **argv) {
    if (argc < 3) {
        cdc_printf("Usage: gpio <pin> <0/1/on/off>\r\n");
        return;
    }

    int pin;
    if (parse_int(argv[1], &pin) != 0 || pin < 0 || pin > 29) {
        cdc_printf("Invalid pin number (0-29)\r\n");
        return;
    }

    gpio_init(pin);
    gpio_set_dir(pin, GPIO_OUT);

    int value = -1;
    if (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "1") == 0) {
        value = 1;
    } else if (strcmp(argv[2], "off") == 0 || strcmp(argv[2], "0") == 0) {
        value = 0;
    }

    if (value < 0) {
        cdc_printf("Invalid value, use 0/1 or on/off\r\n");
        return;
    }

    gpio_put(pin, value);
    cdc_printf("GPIO %d set to %d\r\n", pin, value);
}

void cmd_test(int argc, char **argv) {
    if (argc < 3) {
        cdc_printf("Usage: test <number> <hex> [optional string...]\r\n");
        cdc_printf("Example: test 100 0x20 \"hello world\" extra\r\n");
        return;
    }

    int num1;
    if (parse_int(argv[1], &num1) != 0) {
        cdc_printf("Error: first argument is not a valid number\r\n");
        return;
    }

    char *endptr;
    long val = strtol(argv[2], &endptr, 16);
    if (*endptr != '\0') {
        cdc_printf("Error: second argument is not a valid hex number\r\n");
        return;
    }
    int num2 = (int)val;

    cdc_printf("Arg1 (decimal): %d\r\n", num1);
    cdc_printf("Arg2 (hex): 0x%X (%d)\r\n", num2, num2);

    if (argc >= 3) {
        cdc_printf("Extra arguments:\r\n");
        for (int i = 3; i < argc; i++) {
            cdc_printf("  arg[%d] = \"%s\"\r\n", i, argv[i]);
        }
    } else {
        cdc_printf("No extra arguments.\r\n");
    }
}

//static char cmd_line[MAX_CMD_LEN];
//static volatile int cmd_pos = 0;
//static volatile bool cmd_ready = false;

char cmd_line[MAX_CMD_LEN];
volatile int cmd_pos = 0;
volatile bool cmd_ready = false;

void tud_cdc_rx_cb(uint8_t itf) {
    (void)itf;
    while (tud_cdc_available()) {
        if (cmd_ready) {
            uint8_t discard;
            tud_cdc_read(&discard, 1);
            continue;
        }

        uint8_t ch;
        tud_cdc_read(&ch, 1);

        if (ch == '\r' || ch == '\n') {
            cmd_line[cmd_pos] = '\0';
            cmd_ready = true;
        } else if (cmd_pos < MAX_CMD_LEN - 1) {
            cmd_line[cmd_pos++] = (char)ch;
        } else {
            cmd_pos = 0;
        }
    }
}

void tud_cdc_tx_complete_cb(uint8_t itf) {
    (void)itf;
}

/*
int main() {
    stdio_init_all();

    gpio_init(LED_PIN);
    gpio_set_dir(LED_PIN, GPIO_OUT);

    tusb_init();

    printf("\r\n=== RP2040 Boot (UART Debug) ===\r\n");

    cdc_send_str("\r\n========== RP2040 CLI (USB CDC) ==========\r\n");
    cdc_send_str("Type help for commands\r\n> ");

    uint64_t last_toggle = 0;
    bool led_state = false;

    while (1) {
        tud_task();

        if (cmd_ready) {
            cli_process(cmd_line);
            cmd_ready = false;
            cmd_pos = 0;
            cdc_send_str("> ");
        }

        uint64_t now = time_us_64();
        if (now - last_toggle > 1000000) {
            led_state = !led_state;
            gpio_put(LED_PIN, led_state);
            last_toggle = now;
            printf("LED toggle: %s\r\n", led_state ? "ON" : "OFF");
        }

        sleep_us(100);
    }
}
*/
