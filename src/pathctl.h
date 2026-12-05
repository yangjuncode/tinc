#ifndef TINC_PATHCTL_H
#define TINC_PATHCTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 控制明文上限来自设计：SPTPS PKT_CTRL 明文不得超过 1200 字节。 */
#define PATHCTL_MAX_PLAINTEXT 1200
#define PATHCTL_MAX_CANDIDATES 8

typedef enum pathctl_subtype_t {
	PATHCTL_PUNCH_REQ = 1,
	PATHCTL_PUNCH_ACK = 2,
	PATHCTL_PUNCH_NAK = 3,
	PATHCTL_PUNCH_CANCEL = 4,
} pathctl_subtype_t;

typedef enum pathctl_tlv_type_t {
	PATHCTL_TLV_SESSION_ID = 1,
	PATHCTL_TLV_STREAM_IDX = 2,
	PATHCTL_TLV_NAT_TYPE = 3,
	PATHCTL_TLV_CANDIDATE_ADDR = 4,
	PATHCTL_TLV_NAK_REASON = 5,
} pathctl_tlv_type_t;

typedef enum pathctl_nat_type_t {
	PATHCTL_NAT_UNKNOWN = 0,
	PATHCTL_NAT_PUBLIC = 1,
	PATHCTL_NAT_EIM_LIKELY = 2,
	PATHCTL_NAT_SYMMETRIC_LIKELY = 3,
} pathctl_nat_type_t;

typedef enum pathctl_candidate_kind_t {
	PATHCTL_ADDR_PUBLIC_MAPPED = 1,
	PATHCTL_ADDR_LOCAL_LAN = 2,
} pathctl_candidate_kind_t;

typedef enum pathctl_nak_reason_t {
	PATHCTL_NAK_DISABLED = 1,
	PATHCTL_NAK_ALREADY_CONNECTED = 2,
	PATHCTL_NAK_BOTH_SYMMETRIC = 3,
	PATHCTL_NAK_MAX_CONCURRENT = 4,
	PATHCTL_NAK_INVALID_PARAM = 5,
	PATHCTL_NAK_RATE_LIMITED = 6,
	PATHCTL_NAK_CONFLICT_LOST = 7,
} pathctl_nak_reason_t;

typedef struct pathctl_candidate_t {
	uint8_t family;
	uint8_t kind;
	uint8_t priority;
	uint16_t port;
	uint8_t ip[16];
} pathctl_candidate_t;

typedef struct pathctl_message_t {
	uint8_t subtype;
	bool has_session_id;
	uint64_t session_id;
	bool has_stream_idx;
	uint8_t stream_idx;
	bool has_nat_type;
	uint8_t nat_type;
	unsigned int candidate_count;
	pathctl_candidate_t candidates[PATHCTL_MAX_CANDIDATES];
	bool has_nak_reason;
	uint8_t nak_reason;
} pathctl_message_t;

struct node_t;

bool pathctl_parse_message(const uint8_t *data, size_t len, pathctl_message_t *message);
bool pathctl_receive(struct node_t *from, const void *data, size_t len);
int pathctl_format_message(const pathctl_message_t *message, uint8_t *out, size_t outlen);

#endif
