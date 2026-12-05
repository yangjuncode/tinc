#ifndef TINC_TLS_H
#define TINC_TLS_H

/* TLS 传输层（设计 v4.7 §5.3 TLS 小节）。
   组合在链中：ws -> tls -> proxy -> raw。
   - 客户端（wss://）：默认启用证书链校验与主机名验证；CA 来自系统根证书
     或 WebSocketCAFile；WebSocketInsecure=yes 仅调试并显著警告。
   - 服务端：TLSCertFile/TLSKeyFile 配置后支持 TLS 嗅探接入。 */

#include "transport.h"

/* 库可用性（构建选项 -Dtls）。 */
bool tls_available(void);

/* 客户端层。hostname 用于 SNI 与证书主机名验证（原始 endpoint host）。
   ca_file 非空时替代系统根证书；insecure 关闭全部验证（仅调试）。 */
transport_t *transport_tls_client_new(transport_t *lower, const char *hostname,
                                      const char *ca_file, bool insecure);

/* 服务端层。需先 tls_server_configure() 成功；否则返回 NULL。 */
transport_t *transport_tls_server_new(transport_t *lower);

/* 配置服务端证书（TLSCertFile/TLSKeyFile）。成功返回 true。 */
bool tls_server_configure(const char *cert_file, const char *key_file);

/* 服务端是否已配置可用。 */
bool tls_server_ready(void);

#endif
