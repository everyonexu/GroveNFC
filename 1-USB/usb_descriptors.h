#ifndef _USB_DESCRIPTORS_H_
#define _USB_DESCRIPTORS_H_

#ifdef __cplusplus
extern "C" {
#endif

/* USB 工作模式：上电时由 GPIO 决定，tusb_init() 之后不可更改 */
typedef enum {
    USB_MODE_MSC_CDC = 0,   /* MSC + CDC（默认） */
    USB_MODE_MSC_ONLY,      /* 仅 MSC（U 盘） */
    USB_MODE_CDC_ONLY,      /* 仅 CDC（一个串口） */
} usb_mode_t;

/* 在 tusb_init() 之前调用：用芯片唯一 ID 填充序列号字符串描述符 */
void usb_descriptors_init(void);

/* 设置 / 查询 USB 工作模式。usb_set_mode() 必须在 tusb_init() 之前调用 */
void usb_set_mode(usb_mode_t mode);
usb_mode_t usb_get_mode(void);

#ifdef __cplusplus
}
#endif

#endif // _USB_DESCRIPTORS_H_
