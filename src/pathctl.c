#include "system.h"
#include "pathctl.h"
#include "logger.h"
#include "node.h"
#include "tcppunch.h"

static uint64_t read_be64(const uint8_t *p) {
	uint64_t value = 0;

	for(unsigned int i = 0; i < 8; i++) {
		value = (value << 8) | p[i];
	}

	return value;
}

static uint16_t read_be16(const uint8_t *p) {
	return (uint16_t)((p[0] << 8) | p[1]);
}

static void write_be16(uint8_t *p, uint16_t value) {
	p[0] = (uint8_t)(value >> 8);
	p[1] = (uint8_t)value;
}

static void write_be64(uint8_t *p, uint64_t value) {
	for(unsigned int i = 0; i < 8; i++) {
		p[7 - i] = (uint8_t)(value >> (i * 8));
	}
}

static bool valid_stream_idx(uint8_t stream_idx) {
	return stream_idx <= 7;
}

static bool valid_nat_type(uint8_t nat_type) {
	return nat_type <= PATHCTL_NAT_SYMMETRIC_LIKELY;
}

static bool valid_nak_reason(uint8_t nak_reason) {
	return nak_reason >= PATHCTL_NAK_DISABLED && nak_reason <= PATHCTL_NAK_CONFLICT_LOST;
}

static bool valid_candidate(const pathctl_candidate_t *candidate) {
	if(candidate->family != 4 && candidate->family != 6) {
		return false;
	}

	if(candidate->kind != PATHCTL_ADDR_PUBLIC_MAPPED && candidate->kind != PATHCTL_ADDR_LOCAL_LAN) {
		return false;
	}

	if(candidate->port == 0) {
		return false;
	}

	/* IPv6 link-local 地址不适合作为跨 NAT 打洞候选。 */
	if(candidate->family == 6 && candidate->ip[0] == 0xfe && (candidate->ip[1] & 0xc0) == 0x80) {
		return false;
	}

	return true;
}

static bool validate_required(const pathctl_message_t *message) {
	switch(message->subtype) {
	case PATHCTL_PUNCH_REQ:
	case PATHCTL_PUNCH_ACK:
		return message->has_session_id && message->session_id != 0
		       && message->has_stream_idx && valid_stream_idx(message->stream_idx)
		       && message->has_nat_type && valid_nat_type(message->nat_type)
		       && message->candidate_count >= 1 && message->candidate_count <= PATHCTL_MAX_CANDIDATES
		       && !message->has_nak_reason;

	case PATHCTL_PUNCH_NAK:
		return message->has_session_id && message->session_id != 0
		       && message->has_stream_idx && valid_stream_idx(message->stream_idx)
		       && message->has_nak_reason && valid_nak_reason(message->nak_reason)
		       && message->candidate_count == 0 && !message->has_nat_type;

	case PATHCTL_PUNCH_CANCEL:
		return message->has_session_id && message->session_id != 0
		       && message->has_stream_idx && valid_stream_idx(message->stream_idx)
		       && message->candidate_count == 0 && !message->has_nat_type && !message->has_nak_reason;

	default:
		return false;
	}
}

static bool parse_candidate(const uint8_t *p, size_t len, pathctl_candidate_t *candidate) {
	if(len != 10 && len != 22) {
		return false;
	}

	uint8_t family = p[0];

	if((family == 4 && len != 10) || (family == 6 && len != 22)) {
		return false;
	}

	candidate->family = family;
	candidate->kind = p[1];
	candidate->priority = p[2];

	if(p[3] != 0) {
		return false;
	}

	candidate->port = read_be16(p + 4);
	memset(candidate->ip, 0, sizeof(candidate->ip));
	memcpy(candidate->ip, p + 6, len - 6);
	return valid_candidate(candidate);
}

bool pathctl_parse_message(const uint8_t *data, size_t len, pathctl_message_t *message) {
	if(!data || len < 4 || len > PATHCTL_MAX_PLAINTEXT) {
		return false;
	}

	pathctl_message_t parsed;
	memset(&parsed, 0, sizeof(parsed));
	parsed.subtype = data[0];

	/* flags 与 reserved 当前必须为零；未知语义不能安全忽略。 */
	if(data[1] != 0 || data[2] != 0 || data[3] != 0) {
		return false;
	}

	size_t offset = 4;

	while(offset < len) {
		if(len - offset < 3) {
			return false;
		}

		uint8_t type = data[offset];
		uint16_t tlvlen = read_be16(data + offset + 1);
		offset += 3;

		if((size_t)tlvlen > len - offset) {
			return false;
		}

		const uint8_t *value = data + offset;

		switch(type) {
		case PATHCTL_TLV_SESSION_ID:
			if(tlvlen != 8 || parsed.has_session_id) {
				return false;
			}

			parsed.has_session_id = true;
			parsed.session_id = read_be64(value);
			break;

		case PATHCTL_TLV_STREAM_IDX:
			if(tlvlen != 1 || parsed.has_stream_idx || !valid_stream_idx(value[0])) {
				return false;
			}

			parsed.has_stream_idx = true;
			parsed.stream_idx = value[0];
			break;

		case PATHCTL_TLV_NAT_TYPE:
			if(tlvlen != 1 || parsed.has_nat_type || !valid_nat_type(value[0])) {
				return false;
			}

			parsed.has_nat_type = true;
			parsed.nat_type = value[0];
			break;

		case PATHCTL_TLV_CANDIDATE_ADDR:
			if(parsed.candidate_count >= PATHCTL_MAX_CANDIDATES) {
				return false;
			}

			if(!parse_candidate(value, tlvlen, &parsed.candidates[parsed.candidate_count])) {
				return false;
			}

			parsed.candidate_count++;
			break;

		case PATHCTL_TLV_NAK_REASON:
			if(tlvlen != 1 || parsed.has_nak_reason || !valid_nak_reason(value[0])) {
				return false;
			}

			parsed.has_nak_reason = true;
			parsed.nak_reason = value[0];
			break;

		default:
			/* 未知 TLV 只允许按长度跳过；上面的截断检查已经保证长度可信。 */
			break;
		}

		offset += tlvlen;
	}

	if(!validate_required(&parsed)) {
		return false;
	}

	if(message) {
		*message = parsed;
	}

	return true;
}

static bool append_tlv_header(uint8_t *out, size_t outlen, size_t *offset, uint8_t type, uint16_t len) {
	if(outlen - *offset < (size_t)3 + len) {
		return false;
	}

	out[(*offset)++] = type;
	write_be16(out + *offset, len);
	*offset += 2;
	return true;
}

static bool append_tlv_u8(uint8_t *out, size_t outlen, size_t *offset, uint8_t type, uint8_t value) {
	if(!append_tlv_header(out, outlen, offset, type, 1)) {
		return false;
	}

	out[(*offset)++] = value;
	return true;
}

static bool append_tlv_session(uint8_t *out, size_t outlen, size_t *offset, uint64_t session_id) {
	if(!append_tlv_header(out, outlen, offset, PATHCTL_TLV_SESSION_ID, 8)) {
		return false;
	}

	write_be64(out + *offset, session_id);
	*offset += 8;
	return true;
}

static bool append_tlv_candidate(uint8_t *out, size_t outlen, size_t *offset, const pathctl_candidate_t *candidate) {
	uint8_t iplen = candidate->family == 4 ? 4 : 16;

	if(!append_tlv_header(out, outlen, offset, PATHCTL_TLV_CANDIDATE_ADDR, (uint16_t)(6 + iplen))) {
		return false;
	}

	out[(*offset)++] = candidate->family;
	out[(*offset)++] = candidate->kind;
	out[(*offset)++] = candidate->priority;
	out[(*offset)++] = 0;
	write_be16(out + *offset, candidate->port);
	*offset += 2;
	memcpy(out + *offset, candidate->ip, iplen);
	*offset += iplen;
	return true;
}

int pathctl_format_message(const pathctl_message_t *message, uint8_t *out, size_t outlen) {
	if(!message || !out || !validate_required(message)) {
		return -1;
	}

	if(outlen < 4) {
		return -1;
	}

	out[0] = message->subtype;
	out[1] = 0;
	out[2] = 0;
	out[3] = 0;
	size_t offset = 4;

	for(unsigned int i = 0; i < message->candidate_count; i++) {
		if(!valid_candidate(&message->candidates[i])) {
			return -1;
		}
	}

	if(message->has_session_id && !append_tlv_session(out, outlen, &offset, message->session_id)) {
		return -1;
	}

	if(message->has_stream_idx && !append_tlv_u8(out, outlen, &offset, PATHCTL_TLV_STREAM_IDX, message->stream_idx)) {
		return -1;
	}

	if(message->has_nat_type && !append_tlv_u8(out, outlen, &offset, PATHCTL_TLV_NAT_TYPE, message->nat_type)) {
		return -1;
	}

	for(unsigned int i = 0; i < message->candidate_count; i++) {
		if(!append_tlv_candidate(out, outlen, &offset, &message->candidates[i])) {
			return -1;
		}
	}

	if(message->has_nak_reason && !append_tlv_u8(out, outlen, &offset, PATHCTL_TLV_NAK_REASON, message->nak_reason)) {
		return -1;
	}

	if(offset > PATHCTL_MAX_PLAINTEXT) {
		return -1;
	}

	return (int)offset;
}

bool pathctl_receive(struct node_t *from, const void *data, size_t len) {
	pathctl_message_t message;

	if(!pathctl_parse_message(data, len, &message)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Rejected malformed control message from %s (%s)", from ? from->name : "unknown", from ? from->hostname : "");
		return false;
	}

	if(!tcppunch_handle_control(from, &message)) {
		logger(DEBUG_PROTOCOL, LOG_DEBUG, "Ignored unsupported control subtype %u from %s (%s)", message.subtype, from ? from->name : "unknown", from ? from->hostname : "");
		return false;
	}

	return true;
}
