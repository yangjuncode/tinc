#ifndef TINC_DATACHANNEL_H
#define TINC_DATACHANNEL_H

/*
    datachannel.h -- TDC1 data channel interface
    Copyright (C) 2026 Guus Sliepen <guus@tinc-vpn.org>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.
*/

#include "net.h"
#include "sptps.h"

#define TDC1_PREAMBLE_MAX 256
#define TDC1_NAME_MAX 232
#define TDC1_MAX_PAYLOAD (sizeof(node_id_t) * 2 + MTU + SPTPS_DATAGRAM_OVERHEAD)
#define TDC1_FRAME_DATA 0
#define TDC1_FRAME_KEEPALIVE 1

typedef enum tdc1_mode_t {
	TDC1_MODE_DIRECT = 0,
	TDC1_MODE_TRUNK,
} tdc1_mode_t;

typedef enum datachannel_role_t {
	DC_ROLE_DIRECT = 0,
	DC_ROLE_TRUNK_SERVER,
	DC_ROLE_TRUNK_CLIENT,
} datachannel_role_t;

typedef enum datachannel_sniff_result_t {
	DC_SNIFF_META = 0,
	DC_SNIFF_NOTREADY,
	DC_SNIFF_CONVERTED,
} datachannel_sniff_result_t;

typedef struct tdc1_preamble_t {
	tdc1_mode_t mode;
	uint64_t session_id;
	char from_name[TDC1_NAME_MAX];
	char to_name[TDC1_NAME_MAX];
	unsigned int stream_idx;
} tdc1_preamble_t;

extern bool tdc1_parse_preamble(const char *line, size_t len, tdc1_preamble_t *out);
extern int tdc1_format_preamble(char *out, size_t outlen, const tdc1_preamble_t *preamble);
extern bool tdc1_valid_frame_header(uint16_t len, uint8_t kind);
extern int tdc1_parse_frame(const uint8_t *data, size_t avail, uint16_t *payload_len, uint8_t *kind);
extern bool tdc1_queue_data_frame(size_t queued, size_t payload_len, size_t limit);
extern bool tdc1_punch_sptps_initiator(const char *self_name, const char *peer_name);
extern bool tdc1_frame_direction_valid(datachannel_role_t role, const node_id_t *peer_id, const node_id_t *self_id, const node_id_t *to_id, const node_id_t *from_id, bool from_known, bool from_reachable, bool allow_transit);

extern void datachannel_init(void);
extern void datachannel_exit(void);
extern void datachannel_reload_config(void);
extern void datachannel_update_node_config(node_t *node, splay_tree_t *config);
extern bool datachannel_node_enabled(node_t *node);
extern datachannel_sniff_result_t datachannel_sniff(connection_t *c);
extern datachannel_sniff_result_t datachannel_convert_ws(connection_t *c);
extern void datachannel_periodic(void);
extern void datachannel_peer_connected(node_t *node);
extern void datachannel_peer_disconnected(node_t *node);
extern bool datachannel_has_active_path(node_t *to);
extern uint64_t datachannel_probe_floor_value(void);
extern size_t datachannel_stream_queued(struct node_t *peer, unsigned int stream_idx);
extern unsigned int datachannel_active_stream_mask(struct node_t *peer);
extern bool datachannel_node_has_trunk(struct node_t *peer);
extern bool datachannel_send_datagram_stream(struct node_t *to, struct node_t *from, const void *data, size_t len, unsigned int stream_idx);
extern bool datachannel_send_datagram(node_t *to, node_t *from, const void *data, size_t len);
extern bool datachannel_adopt_punched(node_t *peer, uint64_t session_id, unsigned int stream_idx, int fd);
extern void datachannel_abort_punch_incomplete(node_t *peer, uint64_t session_id, unsigned int stream_idx);
extern int datachannel_punch_status(node_t *peer, uint64_t session_id, unsigned int stream_idx);
extern bool datachannel_has_active_direct(node_t *peer);
extern size_t datachannel_queue_limit(void);
extern bool dump_datachannels(connection_t *c);

#endif
