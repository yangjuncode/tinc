#include "system.h"

#include <unistd.h>

#include "buffer.h"
#include "event.h"
#include "logger.h"
#include "netutl.h"
#include "transport.h"
#include "utils.h"
#include "xalloc.h"

/* ---- raw 层实现：fd 直通，零额外拷贝 ---- */

static int raw_want_events(transport_t *t) {
	(void)t;
	return IO_READ;
}

static tr_result_t raw_handshake_step(transport_t *t) {
	(void)t;
	return TR_OK;
}

static bool raw_handshake_done(const transport_t *t) {
	(void)t;
	return true;
}

static tr_result_t raw_read(transport_t *t, void *buf, size_t len, size_t *nread) {
	*nread = 0;
	ssize_t result = recv(t->fd, buf, len, 0);

	if(result > 0) {
		*nread = (size_t)result;
		return TR_OK;
	}

	if(result == 0) {
		return TR_EOF;
	}

	if(sockwouldblock(sockerrno)) {
		return TR_WANT_READ;
	}

	return TR_ERR;
}

static tr_result_t raw_write(transport_t *t, const void *buf, size_t len, size_t *nwritten) {
	*nwritten = 0;
	ssize_t result = send(t->fd, buf, len, 0);

	if(result > 0) {
		*nwritten = (size_t)result;
		return TR_OK;
	}

	if(result < 0 && sockwouldblock(sockerrno)) {
		return TR_WANT_WRITE;
	}

	return TR_ERR;
}

static tr_result_t raw_flush(transport_t *t) {
	(void)t;
	return TR_OK;
}

static void raw_close(transport_t *t) {
	if(t->fd >= 0) {
		closesocket(t->fd);
		t->fd = -1;
	}
}

static const transport_ops_t raw_ops = {
	.name = "raw",
	.want_events = raw_want_events,
	.handshake_step = raw_handshake_step,
	.read = raw_read,
	.write = raw_write,
	.flush = raw_flush,
	.handshake_done = raw_handshake_done,
	.close = raw_close,
};

bool transport_is_raw(const transport_t *t) {
	return t && t->ops == &raw_ops;
}

transport_t *transport_raw_new(int fd) {
	transport_t *t = xzalloc(sizeof(*t));
	t->ops = &raw_ops;
	t->fd = fd;
	t->ready = true;
	return t;
}

void transport_detach_fd(transport_t *t, int fd) {
	for(; t; t = t->lower) {
		if(t->fd == fd) {
			t->fd = -1;
		}
	}
}

void transport_free_chain(transport_t *t) {
	while(t) {
		transport_t *lower = t->lower;

		if(t->ops->close) {
			t->ops->close(t);
		}

		buffer_clear(&t->rbuf);
		buffer_clear(&t->wbuf);
		free(t);
		t = lower;
	}
}

/* 自底向上找第一个未完成握手的层；全部完成返回 NULL。 */
transport_t *transport_chain_incomplete_layer(transport_t *t) {
	if(!t) {
		return NULL;
	}

	if(t->lower) {
		transport_t *x = transport_chain_incomplete_layer(t->lower);

		if(x) {
			return x;
		}
	}

	return transport_handshake_done(t) ? NULL : t;
}

bool transport_chain_handshake_done(transport_t *t) {
	return transport_chain_incomplete_layer(t) == NULL;
}
