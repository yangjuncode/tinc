#ifndef TINC_TRANSPORT_H
#define TINC_TRANSPORT_H

/* 事件驱动传输层抽象（设计 §5.1）。
   每层通过 lower 组合成链：ws -> tls -> proxy -> raw。
   raw 层零额外拷贝，直接读写 fd。 */

#include <stdbool.h>
#include <stddef.h>

#include "buffer.h"

typedef enum {
	TR_OK = 0,
	TR_WANT_READ = -1,
	TR_WANT_WRITE = -2,
	TR_EOF = -3,
	TR_ERR = -4,
} tr_result_t;

typedef struct transport_t transport_t;

typedef struct transport_ops_t {
	const char *name;                       /* "raw" / "proxy" / "tls" / "ws" */
	int (*want_events)(transport_t *t);     /* 返回 IO_READ | IO_WRITE */
	tr_result_t (*handshake_step)(transport_t *t);
	tr_result_t (*read)(transport_t *t, void *buf, size_t len, size_t *nread);
	tr_result_t (*write)(transport_t *t, const void *buf, size_t len, size_t *nwritten);
	tr_result_t (*flush)(transport_t *t);
	bool (*handshake_done)(const transport_t *t);
	void (*close)(transport_t *t);
} transport_ops_t;

struct transport_t {
	const transport_ops_t *ops;
	transport_t *lower;             /* 组合链下一层 */
	int fd;
	buffer_t rbuf, wbuf;
	int want;
	bool ready;
	void *priv;
};

/* raw 层：fd 直通，无握手。fd 所有权随 close 沿链单向向下传递。 */
transport_t *transport_raw_new(int fd);

/* 判断该层是否为 raw（fd 直通）层。 */
bool transport_is_raw(const transport_t *t);

/* 释放整条链（不重复关闭已关闭的 fd）。 */
void transport_free_chain(transport_t *t);

/* 将指定 fd 从链上摘除（所有权外移，close 时不再关闭它）。 */
void transport_detach_fd(transport_t *t, int fd);

/* 便捷函数：顶层读写/事件/握手状态。 */
static inline int transport_want_events(transport_t *t) {
	return t->ops->want_events ? t->ops->want_events(t) : 0;
}

static inline bool transport_handshake_done(transport_t *t) {
	return !t->ops->handshake_done || t->ops->handshake_done(t);
}

static inline tr_result_t transport_handshake_step(transport_t *t) {
	return t->ops->handshake_step ? t->ops->handshake_step(t) : TR_OK;
}

static inline tr_result_t transport_read(transport_t *t, void *buf, size_t len, size_t *nread) {
	return t->ops->read(t, buf, len, nread);
}

static inline tr_result_t transport_write(transport_t *t, const void *buf, size_t len, size_t *nwritten) {
	return t->ops->write(t, buf, len, nwritten);
}

static inline tr_result_t transport_flush(transport_t *t) {
	return t->ops->flush ? t->ops->flush(t) : TR_OK;
}

/* 链式握手：自底向上逐层推进（tls 完成后 ws 才开始）。 */
transport_t *transport_chain_incomplete_layer(transport_t *t);
bool transport_chain_handshake_done(transport_t *t);

#endif
