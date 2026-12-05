/*
    net.c -- most of the network code
    Copyright (C) 1998-2005 Ivo Timmermans,
                  2000-2021 Guus Sliepen <guus@tinc-vpn.org>
                  2006      Scott Lamb <slamb@slamb.org>
                  2011      Loïc Grenié <loic.grenie@gmail.com>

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

#include "autoconnect.h"
#include "conf_net.h"
#include "conf.h"
#include "connection.h"
#include "datachannel.h"
#include "tls.h"
#include "transport.h"
#include "websocket.h"
#include "crypto.h"
#include "graph.h"
#include "logger.h"
#include "netutl.h"
#include "meta.h"
#include "names.h"
#include "multipath.h"
#include "net.h"
#include "protocol.h"
#include "subnet.h"
#include "utils.h"
#include "watchdog.h"

int contradicting_add_edge = 0;
int contradicting_del_edge = 0;
static int sleeptime = 10;
time_t last_config_check = 0;
static timeout_t pingtimer;
static timeout_t periodictimer;
static timeout_t mp_timer;

/* P3 测量驱动：50ms 粒度（探测 20/s 活跃、报告 2/s）。 */
static void mp_timer_handler(void *data) {
	multipath_periodic();
	timeout_set(data, &(struct timeval) {
		0, 50000
	});
}
static struct timeval last_periodic_run_time;

/* Purge edges and subnets of unreachable nodes. Use carefully. */

void purge(void) {
	logger(DEBUG_PROTOCOL, LOG_DEBUG, "Purging unreachable nodes");

	/* Remove all edges and subnets owned by unreachable nodes. */

	for splay_each(node_t, n, &node_tree) {
		if(!n->status.reachable) {
			logger(DEBUG_SCARY_THINGS, LOG_DEBUG, "Purging node %s (%s)", n->name, n->hostname);

			for splay_each(subnet_t, s, &n->subnet_tree) {
				send_del_subnet(everyone, s);

				if(!strictsubnets) {
					subnet_del(n, s);
				}
			}

			for splay_each(edge_t, e, &n->edge_tree) {
				if(!tunnelserver) {
					send_del_edge(everyone, e);
				}

				edge_del(e);
			}
		}
	}

	/* Check if anyone else claims to have an edge to an unreachable node. If not, delete node. */

	for splay_each(node_t, n, &node_tree) {
		if(!n->status.reachable) {
			for splay_each(edge_t, e, &edge_weight_tree)
				if(e->to == n) {
					return;
				}

			if(!autoconnect && (!strictsubnets || !n->subnet_tree.head))
				/* in strictsubnets mode do not delete nodes with subnets */
			{
				node_del(n);
			}
		}
	}
}

/* Put a misbehaving connection in the tarpit */
void tarpit(int fd) {
	static int pits[10] = {-1, -1, -1, -1, -1, -1, -1, -1, -1, -1};
	static unsigned int next_pit = 0;

	if(pits[next_pit] != -1) {
		closesocket(pits[next_pit]);
	}

	pits[next_pit++] = fd;

	if(next_pit >= sizeof pits / sizeof pits[0]) {
		next_pit = 0;
	}
}

/*
  Terminate a connection:
  - Mark it as inactive
  - Remove the edge representing this connection
  - Kill it with fire
  - Check if we need to retry making an outgoing connection
*/
void terminate_connection(connection_t *c, bool report) {
	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Closing connection with %s (%s)", c->name, c->hostname);

	if(c->node) {
		if(c->node->connection == c) {
			c->node->connection = NULL;
		}

		if(c->edge) {
			if(report && !tunnelserver) {
				send_del_edge(everyone, c->edge);
			}

			edge_del(c->edge);
			c->edge = NULL;

			/* Run MST and SSSP algorithms */

			graph();

			/* If the node is not reachable anymore but we remember it had an edge to us, clean it up */

			if(report && !c->node->status.reachable) {
				edge_t *e;
				e = lookup_edge(c->node, myself);

				if(e) {
					if(!tunnelserver) {
						send_del_edge(everyone, e);
					}

					edge_del(e);
				}
			}
		}
	}

	outgoing_t *outgoing = c->outgoing;

	if(c->node) {
		datachannel_peer_disconnected(c->node);
	}

	connection_del(c);

	/* Check if this was our outgoing connection */

	if(outgoing) {
		do_outgoing_connection(outgoing);
	}

#ifndef HAVE_WINDOWS
	/* Clean up dead proxy processes */

	while(waitpid(-1, NULL, WNOHANG) > 0);

#endif
}

/*
  Check if the other end is active.
  If we have sent packets, but didn't receive any,
  then possibly the other end is dead. We send a
  PING request over the meta connection. If the other
  end does not reply in time, we consider them dead
  and close the connection.
*/
static void timeout_handler(void *data) {

	bool close_all_connections = false;

	/*
	         timeout_handler will start after 30 seconds from start of tincd
	         hold information about the elapsed time since last time the handler
	         has been run
	*/
	long sleep_time = now.tv_sec - last_periodic_run_time.tv_sec;

	/*
	         It seems that finding sane default value is harder than expected
	         Since we send every second a UDP packet to make holepunching work
	         And default UDP state expire on firewalls is between 15-30 seconds
	         we drop all connections after 60 Seconds - UDPDiscoveryTimeout=30
	         by default
	*/
	if(sleep_time > 2 * udp_discovery_timeout) {
#ifdef HAVE_WATCHDOG
		watchdog_ping();
#endif
		logger(DEBUG_ALWAYS, LOG_ERR, "Awaking from dead after %ld seconds of sleep", sleep_time);
		/*
		        Do not send any packets to tinc after we wake up.
		        The other node probably closed our connection but we still
		        are holding context information to them. This may happen on
		        laptops or any other hardware which can be suspended for some time.
		        Sending any data to node that wasn't expecting it will produce
		        annoying and misleading errors on the other side about failed signature
		        verification and or about missing sptps context
		*/
		close_all_connections = true;
	}

	last_periodic_run_time = now;

	for list_each(connection_t, c, &connection_list) {
		// control connections (eg. tinc ctl) do not have any timeout
		if(c->status.control) {
			continue;
		}

		if(close_all_connections) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Forcing connection close after sleep time %s (%s)", c->name, c->hostname);
			terminate_connection(c, c->edge);
			continue;
		}

		// Bail out early if we haven't reached the ping timeout for this node yet
		if(c->last_ping_time + pingtimeout > now.tv_sec) {
			continue;
		}

		// timeout during connection establishing
		if(!c->edge) {
			if(c->status.connecting) {
				logger(DEBUG_CONNECTIONS, LOG_WARNING, "Timeout while connecting to %s (%s)", c->name, c->hostname);
			} else {
				logger(DEBUG_CONNECTIONS, LOG_WARNING, "Timeout from %s (%s) during authentication", c->name, c->hostname);
				c->status.tarpit = true;
			}

			terminate_connection(c, c->edge);
			continue;
		}

		// helps in UDP holepunching
		try_tx(c->node, false);

		// timeout during ping
		if(c->status.pinged) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "%s (%s) didn't respond to PING in %ld seconds", c->name, c->hostname, (long)(now.tv_sec - c->last_ping_time));
			terminate_connection(c, c->edge);
			continue;
		}

		// check whether we need to send a new ping
		if(c->last_ping_time + pinginterval <= now.tv_sec) {
			send_ping(c);
		}
	}

	timeout_set(data, &(struct timeval) {
		1, jitter()
	});
}

static void periodic_handler(void *data) {
	datachannel_periodic();
	/* Check if there are too many contradicting ADD_EDGE and DEL_EDGE messages.
	   This usually only happens when another node has the same Name as this node.
	   If so, sleep for a short while to prevent a storm of contradicting messages.
	*/

	if(contradicting_del_edge > 100 && contradicting_add_edge > 100) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Possible node with same Name as us! Sleeping %d seconds.", sleeptime);
		sleep_millis(sleeptime * 1000);
		sleeptime *= 2;

		if(sleeptime < 0) {
			sleeptime = 3600;
		}
	} else {
		sleeptime /= 2;

		if(sleeptime < 10) {
			sleeptime = 10;
		}
	}

	contradicting_add_edge = 0;
	contradicting_del_edge = 0;

	/* If AutoConnect is set, check if we need to make or break connections. */

	if(autoconnect && node_tree.count > 1) {
		do_autoconnect();
	}

	timeout_set(data, &(struct timeval) {
		5, jitter()
	});
}

/* TLS 内层递归嗅探（state 3）：TLS 握手完成后的解密字节流上递归判定
   GET（ws over TLS 再升级）/ TDC1 / meta。外层消费进 inbuf 的 GET 字节
   回填进 ws 握手缓冲，保证字节流不丢。 */
static datachannel_sniff_result_t connection_sniff_tls_inner(connection_t *c) {
	char tmp[256];
	size_t nread = 0;
	tr_result_t tr = transport_read(connection_transport(c), tmp, sizeof(tmp), &nread);

	if(nread) {
		buffer_add(&c->inbuf, tmp, nread);
	}

	size_t avail = c->inbuf.len - c->inbuf.offset;

	if(!avail) {
		if(tr == TR_EOF || tr == TR_ERR) {
			c->sniff_state = 2;
			return DC_SNIFF_META;
		}

		return DC_SNIFF_NOTREADY;
	}

	const char *head = c->inbuf.data + c->inbuf.offset;
	bool newline = memchr(head, '\n', avail) != NULL;

	if(avail < 6 && !newline) {
		if(tr == TR_EOF || tr == TR_ERR) {
			c->sniff_state = 2;
			return DC_SNIFF_META;
		}

		return DC_SNIFF_NOTREADY;
	}

	if(avail >= 4 && !memcmp(head, "GET ", 4) && websocket_server_enabled) {
		/* ws over TLS：ws 层套在 tls 层之上（ws -> tls -> raw）。 */
		transport_t *tls = connection_transport(c);
		c->transport = transport_ws_server_new(tls, websocket_path ? websocket_path : "/");

		if(!c->transport) {
			c->sniff_state = 2;
			return DC_SNIFF_META;
		}

		/* 已解密消费的 GET 字节回填进 ws 握手读缓冲。 */
		transport_ws_prefeed(c->transport, head, avail);
		c->inbuf.offset = c->inbuf.len = 0;

		if(websocket_ping_interval > 0) {
			transport_ws_set_ping_interval(c->transport, websocket_ping_interval);
		}

		c->transport_ready = false;
		c->sniff_state = 1;
		c->ws_upgraded = true;
		/* GET 字节已被 TLS 内层嗅探消费（TLS 不可 MSG_PEEK），socket 上可能已无
		   可读事件；强制 IO_WRITE 使事件循环立即重入并驱动 ws 握手。 */
		io_set(&c->io, IO_READ | IO_WRITE);
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "WebSocket upgrade over TLS from %s", c->hostname);
		return DC_SNIFF_CONVERTED;
	}

	if(avail >= 5 && !memcmp(head, "TDC1 ", 5)) {
		return datachannel_convert_ws(c);
	}

	c->sniff_state = 2;
	return DC_SNIFF_META;
}

/* ws 升级后的内部递归嗅探：ws 层解帧后为透明字节流，
   读入 inbuf 凑齐 6 字节或见到换行后判定 TDC1 / meta。 */
static datachannel_sniff_result_t connection_sniff_ws_inner(connection_t *c) {
	char tmp[256];
	size_t nread = 0;
	tr_result_t tr = transport_read(connection_transport(c), tmp, sizeof(tmp), &nread);

	if(nread) {
		buffer_add(&c->inbuf, tmp, nread);
	}

	size_t avail = c->inbuf.len - c->inbuf.offset;

	if(!avail) {
		if(tr == TR_EOF || tr == TR_ERR) {
			c->sniff_state = 2;
			return DC_SNIFF_META;
		}

		return DC_SNIFF_NOTREADY;
	}

	const char *head = c->inbuf.data + c->inbuf.offset;
	bool newline = memchr(head, '\n', avail) != NULL;

	if(avail < 6 && !newline) {
		if(tr == TR_EOF || tr == TR_ERR) {
			c->sniff_state = 2;
			return DC_SNIFF_META;
		}

		return DC_SNIFF_NOTREADY;
	}

	if(avail >= 5 && !memcmp(head, "TDC1 ", 5)) {
		return datachannel_convert_ws(c);
	}

	c->sniff_state = 2;
	return DC_SNIFF_META;
}

/* 同端口递归嗅探（设计 §5.3）：凑齐 >= 6 字节或见到换行再判定。
   `0 ` → meta；`TDC1 ` → 数据通道；`GET ` → WS 升级后递归分发；
   TLS 前缀 0x16 0x03 → P2d 实现。判定为终局：一旦字节足够即固定结果。 */
static datachannel_sniff_result_t connection_sniff(connection_t *c) {
	if(!c || c->outgoing || c->status.control || c->node || c->edge) {
		return DC_SNIFF_META;
	}

	if(c->sniff_state == 2) {
		return DC_SNIFF_META;
	}

	if(c->sniff_state == 1) {
		return connection_sniff_ws_inner(c);
	}

	if(c->sniff_state == 3) {
		return connection_sniff_tls_inner(c);
	}

	if(c->inbuf.len) {
		return DC_SNIFF_META;
	}

	uint8_t peekbuf[6];
	ssize_t len = recv(c->socket, peekbuf, sizeof(peekbuf), MSG_PEEK);

	if(len < 0) {
		return sockwouldblock(sockerrno) ? DC_SNIFF_NOTREADY : DC_SNIFF_META;
	}

	if(!len) {
		return DC_SNIFF_META;
	}

	bool newline = memchr(peekbuf, '\n', (size_t)len) != NULL;

	if(len < 6 && !newline) {
		return DC_SNIFF_NOTREADY;
	}

	/* TLS 客户端首飞 0x16 0x03（handshake, TLS 1.x record）：服务端已配置证书时接入。 */
	if(len >= 2 && peekbuf[0] == 0x16 && peekbuf[1] == 0x03 && tls_server_ready()) {
		transport_t *raw = connection_transport(c);
		transport_t *tls = transport_tls_server_new(raw);

		if(tls) {
			c->transport = tls;
			c->transport_ready = false;
			c->sniff_state = 3;
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TLS handshake attempt from %s", c->hostname);
			return DC_SNIFF_CONVERTED;
		}
	}

	/* WebSocket 升级：GET 开头且服务端启用 WebSocket。 */
	if(len >= 4 && !memcmp(peekbuf, "GET ", 4) && websocket_server_enabled) {
		transport_t *raw = connection_transport(c);
		c->transport = transport_ws_server_new(raw, websocket_path ? websocket_path : "/");

		if(websocket_ping_interval > 0) {
			transport_ws_set_ping_interval(c->transport, websocket_ping_interval);
		}

		c->transport_ready = false;
		c->sniff_state = 1;
		c->ws_upgraded = true;
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "WebSocket upgrade attempt from %s", c->hostname);
		return DC_SNIFF_CONVERTED;
	}

	if(len >= 5 && !memcmp(peekbuf, "TDC1 ", 5)) {
		return datachannel_sniff(c);
	}

	/* 非 TDC1/GET：确定为 meta（终局判定，避免认证期二进制误触发）。 */
	c->sniff_state = 2;
	return DC_SNIFF_META;
}

void handle_meta_connection_data(connection_t *c) {
	if(!c->transport_ready) {
		/* 传输握手未完成（ws 升级中）；由 handle_meta_io 驱动。 */
		return;
	}

	datachannel_sniff_result_t sniff = connection_sniff(c);

	if(sniff == DC_SNIFF_CONVERTED || sniff == DC_SNIFF_NOTREADY) {
		return;
	}

	if(!receive_meta(c)) {
		if(!c->status.control) {
			c->status.tarpit = true;
		}

		terminate_connection(c, c->edge);
		return;
	}
}

#ifndef HAVE_WINDOWS
static void sigterm_handler(void *data) {
	logger(DEBUG_ALWAYS, LOG_NOTICE, "Got %s signal", strsignal(((signal_t *)data)->signum));
	event_exit();
}

static void sighup_handler(void *data) {
	logger(DEBUG_ALWAYS, LOG_NOTICE, "Got %s signal", strsignal(((signal_t *)data)->signum));
	reopenlogger();

	if(reload_configuration()) {
		exit(1);
	}
}

static void sigalrm_handler(void *data) {
	logger(DEBUG_ALWAYS, LOG_NOTICE, "Got %s signal", strsignal(((signal_t *)data)->signum));
	retry();
}
#endif

int reload_configuration(void) {
	char fname[PATH_MAX];

	/* Reread our own configuration file */

	splay_empty_tree(&config_tree);

	if(!read_server_config(&config_tree)) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Unable to reread configuration file.");
		return EINVAL;
	}

	read_config_options(&config_tree, NULL);

	snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, myself->name);
	read_config_file(&config_tree, fname, true);

	/* Parse some options that are allowed to be changed while tinc is running */

	setup_myself_reloadable();

	/* If StrictSubnet is set, expire deleted Subnets and read new ones in */

	if(strictsubnets) {
		for splay_each(subnet_t, subnet, &subnet_tree)
			if(subnet->owner) {
				subnet->expires = 1;
			}
	}

	for splay_each(node_t, n, &node_tree) {
		n->status.has_address = false;
	}

	load_all_nodes();

	if(strictsubnets) {
		for splay_each(subnet_t, subnet, &subnet_tree) {
			if(!subnet->owner) {
				continue;
			}

			if(subnet->expires == 1) {
				send_del_subnet(everyone, subnet);

				if(subnet->owner->status.reachable) {
					subnet_update(subnet->owner, subnet, false);
				}

				subnet_del(subnet->owner, subnet);
			} else if(subnet->expires == -1) {
				subnet->expires = 0;
			} else {
				send_add_subnet(everyone, subnet);

				if(subnet->owner->status.reachable) {
					subnet_update(subnet->owner, subnet, true);
				}
			}
		}
	} else { /* Only read our own subnets back in */
		for splay_each(subnet_t, subnet, &myself->subnet_tree)
			if(!subnet->expires) {
				subnet->expires = 1;
			}

		config_t *cfg = lookup_config(&config_tree, "Subnet");

		while(cfg) {
			subnet_t *subnet;

			if(get_config_subnet(cfg, &subnet)) {
				subnet_t *s2 = lookup_subnet(myself, subnet);

				if(s2) {
					if(s2->expires == 1) {
						s2->expires = 0;
					}

					free_subnet(subnet);
				} else {
					subnet_add(myself, subnet);
					send_add_subnet(everyone, subnet);
					subnet_update(myself, subnet, true);
				}
			}

			cfg = lookup_config_next(&config_tree, cfg);
		}

		for splay_each(subnet_t, subnet, &myself->subnet_tree) {
			if(subnet->expires == 1) {
				send_del_subnet(everyone, subnet);
				subnet_update(myself, subnet, false);
				subnet_del(myself, subnet);
			}
		}
	}

	/* Try to make outgoing connections */

	try_outgoing_connections();

	/* Close connections to hosts that have a changed or deleted host config file */

	for list_each(connection_t, c, &connection_list) {
		if(c->status.control || (c->name && !strcmp(c->name, "<unknown>"))) {
			continue;
		}

		snprintf(fname, sizeof(fname), "%s" SLASH "hosts" SLASH "%s", confbase, c->name);
		struct stat s;

		if(stat(fname, &s) || s.st_mtime > last_config_check) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "Host config file of %s has been changed", c->name);
			terminate_connection(c, c->edge);
		}
	}

	last_config_check = now.tv_sec;

	return 0;
}

void retry(void) {
	/* Reset the reconnection timers for all outgoing connections */
	for list_each(outgoing_t, outgoing, &outgoing_list) {
		outgoing->timeout = 0;

		if(outgoing->ev.cb)
			timeout_set(&outgoing->ev, &(struct timeval) {
			0, 0
		});
	}

	/* Check for outgoing connections that are in progress, and reset their ping timers */
	for list_each(connection_t, c, &connection_list) {
		if(c->outgoing && !c->node) {
			c->last_ping_time = 0;
		}
	}

	/* Kick the ping timeout handler */
	timeout_set(&pingtimer, &(struct timeval) {
		0, 0
	});
}

/*
  this is where it all happens...
*/
int main_loop(void) {
	last_periodic_run_time = now;
	timeout_add(&pingtimer, timeout_handler, &pingtimer, &(struct timeval) {
		pingtimeout, jitter()
	});
	timeout_add(&periodictimer, periodic_handler, &periodictimer, &(struct timeval) {
		0, 0
	});
	timeout_add(&mp_timer, mp_timer_handler, &mp_timer, &(struct timeval) {
		0, 50000
	});

#ifndef HAVE_WINDOWS
	signal_t sighup = {0};
	signal_t sigterm = {0};
	signal_t sigquit = {0};
	signal_t sigint = {0};
	signal_t sigalrm = {0};

	signal_add(&sighup, sighup_handler, &sighup, SIGHUP);
	signal_add(&sigterm, sigterm_handler, &sigterm, SIGTERM);
	signal_add(&sigquit, sigterm_handler, &sigquit, SIGQUIT);
	signal_add(&sigint, sigterm_handler, &sigint, SIGINT);
	signal_add(&sigalrm, sigalrm_handler, &sigalrm, SIGALRM);
#endif

	if(!event_loop()) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Error while waiting for input: %s", sockstrerror(sockerrno));
		return 1;
	}

#ifndef HAVE_WINDOWS
	signal_del(&sighup);
	signal_del(&sigterm);
	signal_del(&sigquit);
	signal_del(&sigint);
	signal_del(&sigalrm);
#endif

	timeout_del(&periodictimer);
	timeout_del(&pingtimer);

	return 0;
}

/* WebSocketTrustProxy：可信反代地址前缀表（设计 §5.3）。
   仅当 ws 入站连接源地址匹配表项时才采信 X-Forwarded-For。 */
#define WS_TRUST_PROXY_MAX 16

static struct {
	sockaddr_t addr;
	int prefixlen;          /* 位数；v4 缺省 32，v6 缺省 128 */
} ws_trust_proxy[WS_TRUST_PROXY_MAX];
static int ws_trust_proxy_count = 0;

/* 解析 "addr[/prefix]" 追加表项；格式错误或表满返回 false。 */
bool ws_trust_proxy_add(const char *spec) {
	if(ws_trust_proxy_count >= WS_TRUST_PROXY_MAX) {
		return false;
	}

	char buf[128];
	snprintf(buf, sizeof(buf), "%s", spec);
	char *slash = strchr(buf, '/');
	int prefix = -1;

	if(slash) {
		*slash = 0;

		/* 严格十进制校验：atoi 对 "foo"/""/越界输入静默归 0，
		   会把错误配置放大为 /0 信任所有来源的 XFF——必须拒绝。 */
		const char *p = slash + 1;

		if(!*p) {
			return false;
		}

		long v = 0;

		for(; *p; p++) {
			if(*p < '0' || *p > '9') {
				return false;
			}

			v = v * 10 + (*p - '0');

			if(v > 128) {
				return false;
			}
		}

		prefix = (int)v;
	}

	sockaddr_t sa = str2sockaddr(buf, "0");

	if(sa.sa.sa_family != AF_INET && sa.sa.sa_family != AF_INET6) {
		return false;
	}

	int maxbits = sa.sa.sa_family == AF_INET ? 32 : 128;

	if(prefix < 0) {
		prefix = maxbits;
	}

	if(prefix > maxbits) {
		return false;
	}

	ws_trust_proxy[ws_trust_proxy_count].addr = sa;
	ws_trust_proxy[ws_trust_proxy_count].prefixlen = prefix;
	ws_trust_proxy_count++;
	return true;
}

void ws_trust_proxy_reset(void) {
	ws_trust_proxy_count = 0;
}

/* 按位前缀匹配（大小端无关：逐字节前导全等 + 残余位掩码）。 */
static bool prefix_match(const uint8_t *a, const uint8_t *b, int bits) {
	int full = bits / 8, rem = bits % 8;

	if(full && memcmp(a, b, full)) {
		return false;
	}

	if(rem) {
		uint8_t mask = (uint8_t)(0xff << (8 - rem));

		if((a[full] & mask) != (b[full] & mask)) {
			return false;
		}
	}

	return true;
}

bool ws_trust_proxy_match(const sockaddr_t *sa) {
	if(!sa || !ws_trust_proxy_count) {
		return false;
	}

	for(int i = 0; i < ws_trust_proxy_count; i++) {
		const sockaddr_t *t = &ws_trust_proxy[i].addr;

		if(t->sa.sa_family != sa->sa.sa_family) {
			continue;
		}

		if(sa->sa.sa_family == AF_INET) {
			/* 网络序字节天然高位在前，直接按字节做前缀比较。 */
			if(prefix_match((const uint8_t *)&sa->in.sin_addr, (const uint8_t *)&t->in.sin_addr, ws_trust_proxy[i].prefixlen)) {
				return true;
			}
		} else if(prefix_match((const uint8_t *)&sa->in6.sin6_addr, (const uint8_t *)&t->in6.sin6_addr, ws_trust_proxy[i].prefixlen)) {
			return true;
		}
	}

	return false;
}
