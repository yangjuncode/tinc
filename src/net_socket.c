/*
    net_socket.c -- Handle various kinds of sockets.
    Copyright (C) 1998-2005 Ivo Timmermans,
                  2000-2018 Guus Sliepen <guus@tinc-vpn.org>
                  2006      Scott Lamb <slamb@slamb.org>
                  2009      Florian Forster <octo@verplant.org>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "system.h"

#include "address_cache.h"
#include "endpoint.h"
#include "websocket.h"
#include "conf.h"
#include "connection.h"
#include "datachannel.h"
#include "tcppunch.h"
#include "crypto.h"
#include "list.h"
#include "logger.h"
#include "names.h"
#include "net.h"
#include "tls.h"
#include "transport.h"
#include "transport_proxy.h"
#include "netutl.h"
#include "protocol.h"
#include "utils.h"
#include "xalloc.h"

int addressfamily = AF_UNSPEC;
int maxtimeout = 900;
int seconds_till_retry = 5;
int udp_rcvbuf = 1024 * 1024;
int udp_sndbuf = 1024 * 1024;
bool udp_rcvbuf_warnings;
bool udp_sndbuf_warnings;
int max_connection_burst = 10;
int fwmark;

listen_socket_t listen_socket[MAXSOCKETS];
int listen_sockets;
#ifndef HAVE_WINDOWS
io_t unix_socket;
#endif

static void free_outgoing(outgoing_t *outgoing) {
	timeout_del(&outgoing->ev);

	if(outgoing->endpoints) {
		list_free(outgoing->endpoints);
	}

	free(outgoing);
}

list_t outgoing_list = {
	.head = NULL,
	.tail = NULL,
	.count = 0,
	.delete = (list_action_t)free_outgoing,
};

/* Setup sockets */

static void configure_tcp(connection_t *c) {
	int option;

#ifdef O_NONBLOCK
	int flags = fcntl(c->socket, F_GETFL);

	if(fcntl(c->socket, F_SETFL, flags | O_NONBLOCK) < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "fcntl for %s fd %d: %s", c->hostname, c->socket, strerror(errno));
	}

#elif defined(WIN32)
	unsigned long arg = 1;

	if(ioctlsocket(c->socket, FIONBIO, &arg) != 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "ioctlsocket for %s fd %d: %s", c->hostname, c->socket, sockstrerror(sockerrno));
	}

#endif

#if defined(TCP_NODELAY)
	option = 1;
	setsockopt(c->socket, IPPROTO_TCP, TCP_NODELAY, (void *)&option, sizeof(option));
#endif

#if defined(IP_TOS) && defined(IPTOS_LOWDELAY)
	option = IPTOS_LOWDELAY;
	setsockopt(c->socket, IPPROTO_IP, IP_TOS, (void *)&option, sizeof(option));
#endif

#if defined(IPV6_TCLASS) && defined(IPTOS_LOWDELAY)
	option = IPTOS_LOWDELAY;
	setsockopt(c->socket, IPPROTO_IPV6, IPV6_TCLASS, (void *)&option, sizeof(option));
#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(c->socket, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif
}

static bool bind_to_interface(int sd) {
	char *iface;

#if defined(SOL_SOCKET) && defined(SO_BINDTODEVICE)
	struct ifreq ifr;
	int status;
#endif /* defined(SOL_SOCKET) && defined(SO_BINDTODEVICE) */

	if(!get_config_string(lookup_config(&config_tree, "BindToInterface"), &iface)) {
		return true;
	}

#if defined(SOL_SOCKET) && defined(SO_BINDTODEVICE)
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ);
	ifr.ifr_name[IFNAMSIZ - 1] = 0;

	status = setsockopt(sd, SOL_SOCKET, SO_BINDTODEVICE, (void *)&ifr, sizeof(ifr));

	if(status) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Can't bind to interface %s: %s", iface,
		       sockstrerror(sockerrno));
		return false;
	}

#else /* if !defined(SOL_SOCKET) || !defined(SO_BINDTODEVICE) */
	(void)sd;
	logger(DEBUG_ALWAYS, LOG_WARNING, "%s not supported on this platform", "BindToInterface");
#endif

	return true;
}

static void sockaddr_set_port(sockaddr_t *sa, uint16_t port) {
	if(sa->sa.sa_family == AF_INET) {
		sa->in.sin_port = htons(port);
	} else if(sa->sa.sa_family == AF_INET6) {
		sa->in6.sin6_port = htons(port);
	}
}

static uint16_t sockaddr_get_port(const sockaddr_t *sa) {
	if(sa->sa.sa_family == AF_INET) {
		return ntohs(sa->in.sin_port);
	}

	if(sa->sa.sa_family == AF_INET6) {
		return ntohs(sa->in6.sin6_port);
	}

	return 0;
}

static bool bind_outgoing_sa(connection_t *c, sockaddr_t *sa, uint16_t port) {
	sockaddr_set_port(sa, port);

	if(bind(c->socket, &sa->sa, SALEN(sa->sa))) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "Can't bind outgoing socket to port %u: %s", port, sockstrerror(sockerrno));
		return false;
	}

	return true;
}

static bool bind_to_address(connection_t *c, int dial_family) {
	int s = -1;
	unsigned int bindto_matches = 0;

	/* BindToAddress 仍保持原有语义：只有唯一匹配时才限定出站源地址。
	   匹配族必须按实际拨号 socket 的地址族——经代理拨号时它与最终目标
	   （c->address）可能不同族，错配会导致绑定错误族地址静默失败。 */
	for(int i = 0; i < listen_sockets; i++) {
		if(!listen_socket[i].bindto || listen_socket[i].sa.sa.sa_family != dial_family) {
			continue;
		}

		bindto_matches++;
		s = i;
	}

	if(bindto_matches > 1) {
		return false;
	}

	if(!bindto_matches) {
		if(!tcppunch_enabled()) {
			return false;
		}

		for(int i = 0; i < listen_sockets; i++) {
			if(listen_socket[i].sa.sa.sa_family == dial_family) {
				s = i;
				break;
			}
		}
	}

	if(s < 0) {
		return false;
	}

	sockaddr_t sa = listen_socket[s].sa;
	sockaddr_t actual;
	socklen_t actual_len = sizeof(actual);
	uint16_t shared_port = 0;

	if(!getsockname(listen_socket[s].tcp.fd, &actual.sa, &actual_len)) {
		shared_port = sockaddr_get_port(&actual);
	}

	if(!shared_port) {
		shared_port = sockaddr_get_port(&sa);
	}

	if(tcppunch_enabled()) {
		int option = 1;
		setsockopt(c->socket, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
#ifdef SO_REUSEPORT
		setsockopt(c->socket, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
#endif

		if(bind_outgoing_sa(c, &sa, shared_port)) {
			return true;
		}

		logger(DEBUG_CONNECTIONS, LOG_WARNING, "Falling back to ephemeral TCP source port for %s (%s)", c->name, c->hostname);
	}

	/* 固定端口绑定失败只允许降级为临时端口，不能影响正常 meta 连接。 */
	return bind_outgoing_sa(c, &sa, 0);
}

static bool try_bind(int nfd, const sockaddr_t *sa, const char *type) {
	if(!bind(nfd, &sa->sa, SALEN(sa->sa))) {
		return true;
	}

	closesocket(nfd);
	char *addrstr = sockaddr2hostname(sa);
	logger(DEBUG_ALWAYS, LOG_ERR, "Can't bind to %s/%s: %s", addrstr, type, sockstrerror(sockerrno));
	free(addrstr);
	return false;
}

int setup_listen_socket(const sockaddr_t *sa) {
	int nfd;
	int option;
	char *iface;

	nfd = socket(sa->sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

	if(nfd < 0) {
		logger(DEBUG_STATUS, LOG_ERR, "Creating metasocket failed: %s", sockstrerror(sockerrno));
		return -1;
	}

#ifdef FD_CLOEXEC
	fcntl(nfd, F_SETFD, FD_CLOEXEC);
#endif

	/* Optimize TCP settings */

	option = 1;
	setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
#ifdef SO_REUSEPORT
	setsockopt(nfd, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
#endif

#if defined(IPV6_V6ONLY)

	if(sa->sa.sa_family == AF_INET6) {
		setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#else
#warning IPV6_V6ONLY not defined
#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(nfd, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif

	if(get_config_string
	                (lookup_config(&config_tree, "BindToInterface"), &iface)) {
#if defined(SOL_SOCKET) && defined(SO_BINDTODEVICE)
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, iface, IFNAMSIZ);
		ifr.ifr_name[IFNAMSIZ - 1] = 0;

		if(setsockopt(nfd, SOL_SOCKET, SO_BINDTODEVICE, (void *)&ifr, sizeof(ifr))) {
			closesocket(nfd);
			logger(DEBUG_ALWAYS, LOG_ERR, "Can't bind to interface %s: %s", iface,
			       sockstrerror(sockerrno));
			return -1;
		}

#else
		logger(DEBUG_ALWAYS, LOG_WARNING, "%s not supported on this platform", "BindToInterface");
#endif
	}

	if(!try_bind(nfd, sa, "tcp")) {
		return -1;
	}

	if(listen(nfd, 3)) {
		closesocket(nfd);
		logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "listen", sockstrerror(sockerrno));
		return -1;
	}

	return nfd;
}

static void set_udp_buffer(int nfd, int type, const char *name, int size, bool warnings) {
	if(!size) {
		return;
	}

	if(setsockopt(nfd, SOL_SOCKET, type, (void *)&size, sizeof(size))) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't set UDP %s to %i: %s", name, size, sockstrerror(sockerrno));
		return;
	}

	if(!warnings) {
		return;
	}

	// The system may cap the requested buffer size.
	// Read back the value and check if it is now as requested.
	int actual = -1;
	socklen_t optlen = sizeof(actual);

	if(getsockopt(nfd, SOL_SOCKET, type, (void *)&actual, &optlen)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't read back UDP %s: %s", name, sockstrerror(sockerrno));
	} else if(optlen != sizeof(actual)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't read back UDP %s: unexpected returned optlen %d", name, (int)optlen);
	} else if(actual < size) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Can't set UDP %s to %i, the system set it to %i instead", name, size, actual);
	}
}

int setup_vpn_in_socket(const sockaddr_t *sa) {
	int nfd;
	int option;

	nfd = socket(sa->sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

	if(nfd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Creating UDP socket failed: %s", sockstrerror(sockerrno));
		return -1;
	}

#ifdef FD_CLOEXEC
	fcntl(nfd, F_SETFD, FD_CLOEXEC);
#endif

#ifdef O_NONBLOCK
	{
		int flags = fcntl(nfd, F_GETFL);

		if(fcntl(nfd, F_SETFL, flags | O_NONBLOCK) < 0) {
			closesocket(nfd);
			logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "fcntl",
			       strerror(errno));
			return -1;
		}
	}
#elif defined(WIN32)
	{
		unsigned long arg = 1;

		if(ioctlsocket(nfd, FIONBIO, &arg) != 0) {
			closesocket(nfd);
			logger(DEBUG_ALWAYS, LOG_ERR, "Call to `%s' failed: %s", "ioctlsocket", sockstrerror(sockerrno));
			return -1;
		}
	}
#endif

	option = 1;
	setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
	setsockopt(nfd, SOL_SOCKET, SO_BROADCAST, (void *)&option, sizeof(option));

	set_udp_buffer(nfd, SO_RCVBUF, "SO_RCVBUF", udp_rcvbuf, udp_rcvbuf_warnings);
	set_udp_buffer(nfd, SO_SNDBUF, "SO_SNDBUF", udp_sndbuf, udp_sndbuf_warnings);

#if defined(IPV6_V6ONLY)

	if(sa->sa.sa_family == AF_INET6) {
		setsockopt(nfd, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
	}

#endif

#if defined(IP_DONTFRAG) && !defined(IP_DONTFRAGMENT)
#define IP_DONTFRAGMENT IP_DONTFRAG
#endif

#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = IP_PMTUDISC_DO;
		setsockopt(nfd, IPPROTO_IP, IP_MTU_DISCOVER, (void *)&option, sizeof(option));
	}

#elif defined(IP_DONTFRAGMENT)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = 1;
		setsockopt(nfd, IPPROTO_IP, IP_DONTFRAGMENT, (void *)&option, sizeof(option));
	}

#endif

#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = IPV6_PMTUDISC_DO;
		setsockopt(nfd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (void *)&option, sizeof(option));
	}

#elif defined(IPV6_DONTFRAG)

	if(myself->options & OPTION_PMTU_DISCOVERY) {
		option = 1;
		setsockopt(nfd, IPPROTO_IPV6, IPV6_DONTFRAG, (void *)&option, sizeof(option));
	}

#endif

#if defined(SO_MARK)

	if(fwmark) {
		setsockopt(nfd, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
	}

#endif

	if(!bind_to_interface(nfd)) {
		closesocket(nfd);
		return -1;
	}

	if(!try_bind(nfd, sa, "udp")) {
		return -1;
	}

	return nfd;
} /* int setup_vpn_in_socket */

static void retry_outgoing_handler(void *data) {
	setup_outgoing_connection(data, true);
}

void retry_outgoing(outgoing_t *outgoing) {
	outgoing->timeout += 5;

	if(outgoing->timeout > maxtimeout) {
		outgoing->timeout = maxtimeout;
	}

	timeout_add(&outgoing->ev, retry_outgoing_handler, outgoing, &(struct timeval) {
		outgoing->timeout, jitter()
	});

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Trying to re-establish outgoing connection in %d seconds", outgoing->timeout);
}

void finish_connecting(connection_t *c) {
	logger(DEBUG_CONNECTIONS, LOG_INFO, "Connected to %s (%s)", c->name, c->hostname);

	c->last_ping_time = now.tv_sec;
	c->status.connecting = false;

	if(c->outgoing && c->outgoing->ep_attempt) {
		/* 设计 §5.2：任一候选成功后才更新最近成功标记。 */
		endpoint_mark_success(c->outgoing->ep_attempt, &c->address);
	}

	send_id(c);
}

static void do_outgoing_pipe(connection_t *c, const char *command) {
#ifndef HAVE_WINDOWS
	int fd[2];

	if(socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create socketpair: %s", sockstrerror(sockerrno));
		return;
	}

	if(fork()) {
		c->socket = fd[0];
		close(fd[1]);
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Using proxy %s", command);
		return;
	}

	close(0);
	close(1);
	close(fd[0]);
	dup2(fd[1], 0);
	dup2(fd[1], 1);
	close(fd[1]);

	// Other filedescriptors should be closed automatically by CLOEXEC

	char *host = NULL;
	char *port = NULL;

	sockaddr2str(&c->address, &host, &port);
	setenv("REMOTEADDRESS", host, true);
	setenv("REMOTEPORT", port, true);
	setenv("NAME", myself->name, true);

	if(c->name) {
		setenv("NODE", c->name, true);
	}

	if(netname) {
		setenv("NETNAME", netname, true);
	}

	int result = system(command);

	if(result < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not execute %s: %s", command, strerror(errno));
	} else if(result) {
		logger(DEBUG_ALWAYS, LOG_ERR, "%s exited with non-zero status %d", command, result);
	}

	exit(result);
#else
	(void)c;
	(void)command;
	logger(DEBUG_ALWAYS, LOG_ERR, "Proxy type exec not supported on this platform!");
	return;
#endif
}

static void handle_meta_write(connection_t *c) {
	transport_t *t = connection_transport(c);

	/* 先冲刷传输层内部待写队列（ws 帧可能滞留）。 */
	if(t) {
		transport_flush(t);
	}

	if(c->outbuf.len > c->outbuf.offset) {
		size_t nwritten = 0;
		tr_result_t tr = transport_write(t, c->outbuf.data + c->outbuf.offset, c->outbuf.len - c->outbuf.offset, &nwritten);
		ssize_t outlen = tr == TR_OK ? (ssize_t)nwritten : 0;

		if(tr != TR_OK || outlen <= 0) {
			/* TR_WANT_READ 同样是暂时性背压（TLS 需先读才能完成写，
			   如 TLS1.3 KeyUpdate/重协商）——数据保留在 outbuf，
			   传输层事件兴趣在末尾合并，可读后自然重试。 */
			if(tr == TR_WANT_WRITE || tr == TR_WANT_READ || (tr == TR_OK && outlen <= 0)) {
				logger(DEBUG_META, LOG_DEBUG, "Sending %d bytes to %s (%s) would block", c->outbuf.len - c->outbuf.offset, c->name, c->hostname);
			} else {
				if(tr == TR_EOF) {
					logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection closed by %s (%s)", c->name, c->hostname);
				} else {
					logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not send %d bytes of data to %s (%s)", c->outbuf.len - c->outbuf.offset, c->name, c->hostname);
				}

				terminate_connection(c, c->edge);
				return;
			}
		} else {
			buffer_read(&c->outbuf, outlen);
		}
	}

	/* 事件兴趣合并：meta outbuf 或传输层内部队列任一待写都需要 IO_WRITE。 */
	bool want_write = c->outbuf.len > c->outbuf.offset;

	if(t && (transport_want_events(t) & IO_WRITE)) {
		want_write = true;
	}

	io_set(&c->io, IO_READ | (want_write ? IO_WRITE : 0));
}

static void handle_meta_io(void *data, int flags) {
	connection_t *c = data;

	if(c->status.connecting) {
		/*
		   The event loop does not protect against spurious events. Verify that we are actually connected
		   by issuing an empty send() call.

		   Note that the behavior of send() on potentially unconnected sockets differ between platforms:
		   +------------+-----------+-------------+-----------+
		   |   Event    |   POSIX   |    Linux    |  Windows  |
		   +------------+-----------+-------------+-----------+
		   | Spurious   | ENOTCONN  | EWOULDBLOCK | ENOTCONN  |
		   | Failed     | ENOTCONN  | (cause)     | ENOTCONN  |
		   | Successful | (success) | (success)   | (success) |
		   +------------+-----------+-------------+-----------+
		*/
		if(send(c->socket, NULL, 0, 0) != 0) {
			if(sockwouldblock(sockerrno)) {
				return;
			}

			int socket_error;

			if(!socknotconn(sockerrno)) {
				socket_error = sockerrno;
			} else {
				socklen_t len = sizeof(socket_error);
				getsockopt(c->socket, SOL_SOCKET, SO_ERROR, (void *)&socket_error, &len);
			}

			if(socket_error) {
				logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Error while connecting to %s (%s): %s", c->name, c->hostname, sockstrerror(socket_error));
				terminate_connection(c, false);
			}

			return;
		}

		c->status.connecting = false;
	}

	/* 传输层握手阶段（proxy/tls/ws）：自底向上推进，下层 DONE 立即在同一回调
	   试下一层，直到整链 ready 或某层阻塞；挂当前未完成层的实际事件兴趣。
	   这是多层链（ws -> tls -> proxy -> raw）不在层间死锁的关键。 */
	if(!c->transport_ready) {
		transport_t *t = connection_transport(c);

		for(int guard = 0; guard < 8; guard++) {
			transport_t *layer = t ? transport_chain_incomplete_layer(t) : NULL;

			if(!layer) {
				break;
			}

			tr_result_t tr = transport_handshake_step(layer);

			if(tr == TR_ERR || tr == TR_EOF) {
				logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Transport handshake with %s (%s) failed", c->name, c->hostname);
				terminate_connection(c, false);
				return;
			}

			if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
				io_set(&c->io, transport_want_events(layer));
				return;
			}

			/* TR_OK：该层可能完成或阶段推进；循环重评链，防止层间死锁。
			   层内阻塞时其 step 必返回 WANT_*，故循环不会空转。 */
			if(!transport_chain_incomplete_layer(t)) {
				break;
			}
		}

		if(t && transport_chain_incomplete_layer(t)) {
			/* guard 耗尽仍未完成：按当前未完成层兴趣挂事件，避免死循环。 */
			transport_t *layer = transport_chain_incomplete_layer(t);
			io_set(&c->io, transport_want_events(layer));
			return;
		}

		c->transport_ready = true;

		/* 反代 XFF 采信（设计 §5.3）：ws 入站、源地址命中 WebSocketTrustProxy、
		   升级请求携带 X-Forwarded-For 时，以最左条目替换对端观测地址（端口未知置 0）。
		   仅影响日志/观测；TCP_ADDR_INFO 对 ws 连接本就保守禁用，不受影响。 */
		if(!c->outgoing && c->ws_upgraded) {
			const char *xff = transport_ws_xff(connection_transport(c));

			if(xff && ws_trust_proxy_match(&c->address)) {
				char tok[128];
				size_t tl = 0;

				while(xff[tl] && xff[tl] != ',' && tl < sizeof(tok) - 1) {
					tok[tl] = xff[tl];
					tl++;
				}

				tok[tl] = 0;

				while(tl && (tok[tl - 1] == ' ' || tok[tl - 1] == '\t')) {
					tok[--tl] = 0;
				}

				char *ts = tok;

				while(*ts == ' ' || *ts == '\t') {
					ts++;
				}

				sockaddr_t xa = str2sockaddr(ts, "0");

				if(xa.sa.sa_family == AF_INET || xa.sa.sa_family == AF_INET6) {
					/* 仅日志观测：XFF 是客户端可控文本（即使源可信），覆写 c->address
					   会经 graph.c 进入 recent 地址缓存，后续拨号将转向伪造/不可达地址。
					   承载地址必须保持为传输层真实对端（代理）。 */
					logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Using X-Forwarded-For address %s for proxied connection from %s", ts, c->hostname);
				}
			}
		}

		if(c->outgoing) {
			finish_connecting(c);
		}
	}

	if(flags & IO_WRITE) {
		handle_meta_write(c);
	} else {
		handle_meta_connection_data(c);
	}
}

/* 从 host 配置解析 ws:// / wss:// Address 语句为 endpoint 列表（构建一次）。 */
static void build_outgoing_endpoints(outgoing_t *outgoing) {
	outgoing->ep_built = true;

	splay_tree_t *host_cfg = create_configuration();

	if(!read_host_config(host_cfg, outgoing->node->name, false)) {
		exit_configuration(host_cfg);
		return;
	}

	for(config_t *cfg = lookup_config(host_cfg, "Address"); cfg; cfg = lookup_config_next(host_cfg, cfg)) {
		char *address = NULL;

		if(!get_config_string(cfg, &address)) {
			continue;
		}

		endpoint_t *ep = endpoint_parse(address);
		free(address);

		if(!ep || ep->scheme == EP_RAW) {
			/* 裸地址仍走 address_cache 既有路径，保持向下兼容。 */
			outgoing->ep_has_bare = true;

			if(ep) {
				endpoint_free(ep);
			}

			continue;
		}

		outgoing->ep_has_url = true;

		/* 叠加 WebSocketHost / WebSocketHeader / CA 设置：host 配置优先，
		   全局 server 配置兜底（设计 §5.2，两者均为 VAR_SERVER|VAR_HOST）。 */
		config_t *hcfg;

		if(!get_config_string(lookup_config(host_cfg, "WebSocketHost"), &ep->host_override)) {
			get_config_string(lookup_config(&config_tree, "WebSocketHost"), &ep->host_override);
		}

		if(!get_config_string(lookup_config(host_cfg, "WebSocketCAFile"), &ep->ca_file)) {
			get_config_string(lookup_config(&config_tree, "WebSocketCAFile"), &ep->ca_file);
		}

		if(!get_config_bool(lookup_config(host_cfg, "WebSocketInsecure"), &ep->insecure)) {
			get_config_bool(lookup_config(&config_tree, "WebSocketInsecure"), &ep->insecure);
		}

		splay_tree_t *hdr_tree = lookup_config(host_cfg, "WebSocketHeader") ? host_cfg : &config_tree;

		for(hcfg = lookup_config(hdr_tree, "WebSocketHeader"); hcfg; hcfg = lookup_config_next(hdr_tree, hcfg)) {
			char *hdr = NULL;

			if(!get_config_string(hcfg, &hdr)) {
				continue;
			}

			if(!ep->headers) {
				ep->headers = list_alloc((list_action_t)free);
			}

			list_insert_tail(ep->headers, hdr);
		}

		if(!outgoing->endpoints) {
			outgoing->endpoints = list_alloc((list_action_t)endpoint_free);
		}

		list_insert_tail(outgoing->endpoints, ep);
	}

	exit_configuration(host_cfg);

	if(outgoing->endpoints) {
		outgoing->ep_node = outgoing->endpoints->head;
	}
}

/* 取下一个 ws/wss 候选地址；DNS 解析在首次使用时进行，保留全部 A/AAAA 候选。 */
static const sockaddr_t *next_endpoint_candidate(outgoing_t *outgoing) {
	if(!outgoing->ep_built) {
		build_outgoing_endpoints(outgoing);
	}

	while(outgoing->ep_node) {
		endpoint_t *ep = outgoing->ep_node->data;

		if(!ep->ncandidates && !ep->order) {
			if(!endpoint_resolve(ep)) {
				logger(DEBUG_CONNECTIONS, LOG_WARNING, "Could not resolve WebSocket host `%s' for %s", ep->host, outgoing->node->name);
				outgoing->ep_node = outgoing->ep_node->next;
				continue;
			}
		}

		const sockaddr_t *sa = endpoint_next_candidate(ep);

		if(sa) {
			outgoing->ep_attempt = ep;
			return sa;
		}

		outgoing->ep_node = outgoing->ep_node->next;
	}

	return NULL;
}

/* 端点候选耗尽后重置，下一轮重试从头扫描（DNS 结果与网络状况可能已变化）。 */
static void reset_endpoint_iteration(outgoing_t *outgoing) {
	if(!outgoing->endpoints) {
		return;
	}

	outgoing->ep_node = outgoing->endpoints->head;

	for list_each(endpoint_t, ep, outgoing->endpoints) {
		endpoint_reset_iteration(ep);
	}
}

bool do_outgoing_connection(outgoing_t *outgoing) {
	const sockaddr_t *sa;
	struct addrinfo *proxyai = NULL;
	int result;
	int dial_family = AF_UNSPEC;   /* 实际拨号 socket 地址族：代理时可能与目标不同 */

begin:
	outgoing->ep_attempt = NULL;

	/* 显式 ws/wss 端点优先：URL 声明意味着管理员要求 WebSocket/TLS 语义，
	   裸地址缓存（含图边推导的可见地址）不得静默绕过——否则 wss 会在
	   重连后降级为无 TLS 的裸 meta（证书验证丢失）。仅当同时配置了裸
	   Address 时，端点耗尽才允许缓存兜底。 */
	if(!outgoing->ep_built) {
		build_outgoing_endpoints(outgoing);
	}

	if(outgoing->ep_has_url) {
		sa = next_endpoint_candidate(outgoing);

		if(!sa && outgoing->ep_has_bare) {
			sa = get_recent_address(outgoing->node->address_cache);
		}
	} else {
		sa = get_recent_address(outgoing->node->address_cache);

		if(!sa) {
			sa = next_endpoint_candidate(outgoing);
		}
	}

	if(!sa) {
		reset_endpoint_iteration(outgoing);
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not set up a meta connection to %s", outgoing->node->name);
		retry_outgoing(outgoing);
		return false;
	}

	connection_t *c = new_connection();
	c->outgoing = outgoing;
	memcpy(&c->address, sa, SALEN(sa->sa));
	c->hostname = sockaddr2hostname(&c->address);

	logger(DEBUG_CONNECTIONS, LOG_INFO, "Trying to connect to %s (%s)", outgoing->node->name, c->hostname);

	if(!proxytype) {
		dial_family = c->address.sa.sa_family;
		c->socket = socket(dial_family, SOCK_STREAM, IPPROTO_TCP);
		configure_tcp(c);
	} else if(proxytype == PROXY_EXEC) {
		do_outgoing_pipe(c, proxyhost);
	} else {
		proxyai = str2addrinfo(proxyhost, proxyport, SOCK_STREAM);

		if(!proxyai) {
			free_connection(c);
			goto begin;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Using proxy at %s port %s", proxyhost, proxyport);
		dial_family = proxyai->ai_family;
		c->socket = socket(dial_family, SOCK_STREAM, IPPROTO_TCP);
		configure_tcp(c);
	}

	if(c->socket == -1) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Creating socket for %s failed: %s", c->hostname, sockstrerror(sockerrno));
		free_connection(c);
		goto begin;
	}

#ifdef FD_CLOEXEC
	fcntl(c->socket, F_SETFD, FD_CLOEXEC);
#endif

	if(proxytype != PROXY_EXEC) {
#if defined(IPV6_V6ONLY)
		int option = 1;

		if(dial_family == AF_INET6) {
			setsockopt(c->socket, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&option, sizeof(option));
		}

#endif

		bind_to_interface(c->socket);
		bind_to_address(c, dial_family);
	}

	/* Connect */

	if(!proxytype) {
		result = connect(c->socket, &c->address.sa, SALEN(c->address.sa));
	} else if(proxytype == PROXY_EXEC) {
		result = 0;
	} else {
		if(!proxyai) {
			abort();
		}

		result = connect(c->socket, proxyai->ai_addr, proxyai->ai_addrlen);
		freeaddrinfo(proxyai);
	}

	if(result == -1 && !sockinprogress(sockerrno)) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not connect to %s (%s): %s", outgoing->node->name, c->hostname, sockstrerror(sockerrno));
		free_connection(c);

		goto begin;
	}

	/* Now that there is a working socket, fill in the rest and register this connection. */

	c->last_ping_time = time(NULL);
	c->status.connecting = true;
	c->name = xstrdup(outgoing->node->name);

	if(outgoing->ep_attempt) {
		c->ep_scheme = outgoing->ep_attempt->scheme;
		c->ep_host = xstrdup(outgoing->ep_attempt->host);
		c->ep_path = xstrdup(outgoing->ep_attempt->path);
	} else {
		c->ep_scheme = EP_RAW;
	}

	/* exec 代理不支持 URL 端点（设计：明确拒绝，不隐式降级裸连）。 */
	if(proxytype == PROXY_EXEC && c->ep_scheme != EP_RAW) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Proxy type exec does not support ws/wss endpoints; skipping candidate for %s", c->ep_host ? c->ep_host : c->name);
		free_connection(c);
		goto begin;
	}

	/* socks4a 未实现：明确拒绝而非冒充 socks4。 */
	if(proxytype == PROXY_SOCKS4A) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Proxy type socks4a is not supported");
		free_connection(c);
		goto begin;
	}

	/* 统一出站链组装：raw -> proxy（可选） -> tls（仅 wss） -> ws（仅 ws/wss）。
	   链未完成前 meta 不发出任何字节；代理协商由 transport_proxy 层独立完成。 */
	{
		bool need_proxy = proxytype == PROXY_HTTP || proxytype == PROXY_SOCKS4 || proxytype == PROXY_SOCKS5;
		bool need_ws = c->ep_scheme == EP_WS || c->ep_scheme == EP_WSS;
		bool wss = c->ep_scheme == EP_WSS;

		if(need_proxy || need_ws) {
			transport_t *raw = transport_raw_new(c->socket);
			transport_t *lower = raw;
			bool chain_ok = true;

			if(need_proxy) {
				transport_t *px = transport_proxy_new(lower, proxytype, proxyuser, proxypass, &c->address);

				if(!px) {
					logger(DEBUG_ALWAYS, LOG_ERR, "Could not create proxy transport for %s (type/target unsupported)", c->name);
					chain_ok = false;
				} else {
					lower = px;
				}
			}

			if(chain_ok && wss) {
				/* SNI/主机名验证用原始 endpoint host，不用代理地址替代。 */
				transport_t *tls = transport_tls_client_new(lower, c->ep_host,
				                                          outgoing->ep_attempt ? outgoing->ep_attempt->ca_file : NULL,
				                                          outgoing->ep_attempt ? outgoing->ep_attempt->insecure : false);

				if(!tls) {
					logger(DEBUG_ALWAYS, LOG_ERR, "Could not create TLS client transport for %s", c->ep_host);
					chain_ok = false;
				} else {
					lower = tls;
				}
			}

			if(chain_ok && need_ws) {
				char *port = NULL;
				sockaddr2str(&c->address, NULL, &port);
				c->transport = transport_ws_client_new(lower, c->ep_host,
				                                     port ? port : (wss ? "443" : "80"),
				                                     c->ep_path,
				                                     outgoing->ep_attempt ? outgoing->ep_attempt->host_override : NULL,
				                                     outgoing->ep_attempt ? outgoing->ep_attempt->headers : NULL);
				free(port);

				if(!c->transport) {
					chain_ok = false;
				} else if(websocket_ping_interval > 0) {
					transport_ws_set_ping_interval(c->transport, websocket_ping_interval);
				}
			} else if(chain_ok) {
				/* 裸 meta + 代理：顶层即代理层。 */
				c->transport = lower;
			}

			if(!chain_ok) {
				/* raw 拥有 fd；释放链即关闭，避免 free_connection 二次关闭。
				   消耗同一候选游标继续下一候选，不跳过重试。 */
				transport_free_chain(raw);
				c->socket = -1;
				free_connection(c);
				goto begin;
			}
		}
	}
	c->outmaclength = myself->connection->outmaclength;
	c->last_ping_time = now.tv_sec;

	connection_add(c);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ | IO_WRITE);

	return true;
}

void setup_outgoing_connection(outgoing_t *outgoing, bool verbose) {
	(void)verbose;
	timeout_del(&outgoing->ev);

	node_t *n = outgoing->node;

	if(!n->address_cache) {
		n->address_cache = open_address_cache(n);
	}

	if(n->connection) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Already connected to %s", n->name);
	} else {
		do_outgoing_connection(outgoing);
	}
}

static bool check_tarpit(const sockaddr_t *sa, int fd) {
	// Check if we get many connections from the same host

	static sockaddr_t prev_sa;

	if(!sockaddrcmp_noport(sa, &prev_sa)) {
		static time_t samehost_burst;
		static time_t samehost_burst_time;

		if(now.tv_sec - samehost_burst_time > samehost_burst) {
			samehost_burst = 0;
		} else {
			samehost_burst -= now.tv_sec - samehost_burst_time;
		}

		samehost_burst_time = now.tv_sec;
		samehost_burst++;

		if(samehost_burst > max_connection_burst) {
			tarpit(fd);
			return true;
		}
	}

	prev_sa = *sa;

	// Check if we get many connections from different hosts

	static time_t connection_burst;
	static time_t connection_burst_time;

	if(now.tv_sec - connection_burst_time > connection_burst) {
		connection_burst = 0;
	} else {
		connection_burst -= now.tv_sec - connection_burst_time;
	}

	connection_burst_time = now.tv_sec;
	connection_burst++;

	if(connection_burst >= max_connection_burst) {
		connection_burst = max_connection_burst;
		tarpit(fd);
		return true;
	}

	return false;
}

/*
  accept a new tcp connect and create a
  new connection
*/
void handle_new_meta_connection(void *data, int flags) {
	(void)flags;
	listen_socket_t *l = data;
	connection_t *c;
	sockaddr_t sa;
	int fd;
	socklen_t len = sizeof(sa);

	fd = accept(l->tcp.fd, &sa.sa, &len);

	if(fd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Accepting a new connection failed: %s", sockstrerror(sockerrno));
		return;
	}

	sockaddrunmap(&sa);

	if(!is_local_connection(&sa) && !tcppunch_tarpit_allow(&sa) && check_tarpit(&sa, fd)) {
		return;
	}

	// Accept the new connection

	c = new_connection();
	c->name = xstrdup("<unknown>");
	c->outmaclength = myself->connection->outmaclength;

	c->address = sa;
	c->hostname = sockaddr2hostname(&sa);
	c->socket = fd;
	c->last_ping_time = now.tv_sec;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection from %s", c->hostname);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ);

	configure_tcp(c);

	connection_add(c);

	c->allow_request = ID;
}

#ifndef HAVE_WINDOWS
/*
  accept a new UNIX socket connection
*/
void handle_new_unix_connection(void *data, int flags) {
	(void)flags;
	io_t *io = data;
	connection_t *c;
	sockaddr_t sa;
	int fd;
	socklen_t len = sizeof(sa);

	fd = accept(io->fd, &sa.sa, &len);

	if(fd < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Accepting a new connection failed: %s", sockstrerror(sockerrno));
		return;
	}

	sockaddrunmap(&sa);

	c = new_connection();
	c->name = xstrdup("<control>");
	c->address = sa;
	c->hostname = xstrdup("localhost port unix");
	c->socket = fd;
	c->last_ping_time = now.tv_sec;

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection from %s", c->hostname);

	io_add(&c->io, handle_meta_io, c, c->socket, IO_READ);

	connection_add(c);

	c->allow_request = ID;
}
#endif

void try_outgoing_connections(void) {
	/* If there is no outgoing list yet, create one. Otherwise, mark all outgoings as deleted. */

	for list_each(outgoing_t, outgoing, &outgoing_list) {
		outgoing->timeout = -1;
	}

	/* Make sure there is one outgoing_t in the list for each ConnectTo. */

	for(config_t *cfg = lookup_config(&config_tree, "ConnectTo"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		char *name;
		get_config_string(cfg, &name);

		if(!check_id(name)) {
			logger(DEBUG_ALWAYS, LOG_ERR,
			       "Invalid name for outgoing connection in %s line %d",
			       cfg->file, cfg->line);
			free(name);
			continue;
		}

		if(!strcmp(name, myself->name)) {
			free(name);
			continue;
		}

		bool found = false;

		for list_each(outgoing_t, outgoing, &outgoing_list) {
			if(!strcmp(outgoing->node->name, name)) {
				found = true;
				outgoing->timeout = 0;
				break;
			}
		}

		if(!found) {
			outgoing_t *outgoing = xzalloc(sizeof(*outgoing));
			node_t *n = lookup_node(name);

			if(!n) {
				n = new_node(name);
				node_add(n);
			}

			outgoing->node = n;
			list_insert_tail(&outgoing_list, outgoing);
			setup_outgoing_connection(outgoing, true);
		}

		free(name);
	}

	/* Terminate any connections whose outgoing_t is to be deleted. */

	for list_each(connection_t, c, &connection_list) {
		if(c->outgoing && c->outgoing->timeout == -1) {
			c->outgoing = NULL;
			logger(DEBUG_CONNECTIONS, LOG_INFO, "No more outgoing connection to %s", c->name);
			terminate_connection(c, c->edge);
		}
	}

	/* Delete outgoing_ts for which there is no ConnectTo. */

	for list_each(outgoing_t, outgoing, &outgoing_list)
		if(outgoing->timeout == -1) {
			list_delete_node(&outgoing_list, node);
		}
}
