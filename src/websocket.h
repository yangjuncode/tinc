#ifndef TINC_WEBSOCKET_H
#define TINC_WEBSOCKET_H

/* RFC 6455 WebSocket 传输层（设计 v4.7 §5.3）。
   作为 transport 链一层组合在 raw/tls 之上：
   - 客户端：发送 HTTP Upgrade 并校验 101 + Sec-WebSocket-Accept；帧必 mask。
   - 服务端：校验 GET 路径与 Upgrade 头，回 101；路径不匹配回 404 伪装页。
   - 数据流：binary 帧（opcode 0x2）、分片重组、ping/pong、close 语义。 */

#include "list.h"
#include "transport.h"

typedef enum ws_side_t {
	WS_SIDE_CLIENT = 0,
	WS_SIDE_SERVER,
} ws_side_t;

/* 客户端层。host/port 用于 Host 头（host_header 非空时优先，对应 WebSocketHost），
   path 为请求路径，extra_headers 为自定义头列表（char *，可为 NULL，拷贝）。 */
transport_t *transport_ws_client_new(transport_t *lower, const char *host, const char *port,
                                     const char *path, const char *host_header, list_t *extra_headers);

/* 服务端层。expected_path 为 WebSocketPath；不匹配时回 404 伪装并失败。 */
void transport_ws_prefeed(transport_t *t, const void *data, size_t len);
transport_t *transport_ws_server_new(transport_t *lower, const char *expected_path);

/* 握手失败后服务端已生成 404 响应时返回 true（用于日志区分伪装关闭）。 */
bool transport_ws_rejected(const transport_t *t);

/* 设置 ping 间隔（秒，0=禁用）；在层创建后调用，依赖事件循环。 */
void transport_ws_set_ping_interval(transport_t *t, int seconds);

/* 服务端：升级请求中的 X-Forwarded-For 头值（无则 NULL）。 */
const char *transport_ws_xff(const transport_t *t);

#endif
