#ifndef TINC_TRANSPORT_PROXY_H
#define TINC_TRANSPORT_PROXY_H

/* 出站正向代理传输层（HTTP CONNECT / SOCKS4 / SOCKS5）。
   链位置：ws -> tls -> proxy -> raw。协商完成前不接收上层 I/O；
   就绪后 read 先交付协商期多读的隧道尾字节，再转发下层。 */

#include "net.h"
#include "transport.h"

/* 构造代理层。lower 所有权随成功构造转入链；失败返回 NULL 且 lower 仍属调用方。
   user/pass 为凭据快照（可复制 NULL）；target 为最终目标数值地址（非代理地址）。
   SOCKS4 仅支持 IPv4 目标，其余族构造失败。凭据在层内复制，调用方保留自己副本的所有权。 */
transport_t *transport_proxy_new(transport_t *lower, proxytype_t type,
                                 const char *user, const char *pass,
                                 const sockaddr_t *target);

#endif
