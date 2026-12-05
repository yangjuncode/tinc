#include "system.h"
#include "pathctl.h"
#include "logger.h"
#include "node.h"
#include "multipath.h"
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

	case PATHCTL_PATH_PING:
		return message->has_path_ping && !message->has_path_pong && !message->has_path_report;

	case PATHCTL_PATH_PONG:
		return message->has_path_pong && !message->has_path_ping && !message->has_path_report;

	case PATHCTL_PATH_REPORT:
		return message->has_path_report && message->report_count >= 1
		       && message->report_count <= PATHCTL_MAX_REPORT_PATHS
		       && !message->has_path_ping && !message->has_path_pong
		       && (!message->has_path_reorder || message->reorder_report_seq == message->report_seq);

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

		case PATHCTL_TLV_PATH_PING:
			if(tlvlen != 12 || parsed.has_path_ping || value[1] != 0) {
				return false;
			}

			parsed.has_path_ping = true;
			parsed.ping_path_id = value[0];
			parsed.ping_seq = read_be16(value + 2);
			parsed.ping_tx_time_us = read_be64(value + 4);
			break;

		case PATHCTL_TLV_PATH_PONG:
			if(tlvlen != 16 || parsed.has_path_pong || value[1] != 0) {
				return false;
			}

			parsed.has_path_pong = true;
			parsed.pong_path_id = value[0];
			parsed.pong_seq = read_be16(value + 2);
			parsed.pong_echo_time_us = read_be64(value + 4);
			parsed.pong_hold_time_us = (uint32_t)((value[12] << 24) | (value[13] << 16) | (value[14] << 8) | value[15]);
			break;

		case PATHCTL_TLV_PATH_REPORT: {
			if(tlvlen < 5 || (tlvlen - 5) % 19 != 0 || parsed.has_path_report) {
				return false;
			}

			unsigned int count = value[4];

			if(count < 1 || count > PATHCTL_MAX_REPORT_PATHS || tlvlen != 5 + 19 * count) {
				return false;
			}

			parsed.has_path_report = true;
			parsed.report_seq = (uint32_t)((value[0] << 24) | (value[1] << 16) | (value[2] << 8) | value[3]);
			parsed.report_count = count;

			for(unsigned int i = 0; i < count; i++) {
				const uint8_t *e = value + 5 + 19 * i;
				pathctl_path_report_entry_t *ent = &parsed.report_entries[i];
				ent->path_id = e[0];
				ent->rx_epoch = read_be16(e + 1);
				ent->rx_probe = (uint32_t)((e[3] << 24) | (e[4] << 16) | (e[5] << 8) | e[6]);
				ent->rx_unique = (uint32_t)((e[7] << 24) | (e[8] << 16) | (e[9] << 8) | e[10]);
				ent->rx_bytes = (uint32_t)((e[11] << 24) | (e[12] << 16) | (e[13] << 8) | e[14]);
				ent->rx_dup = (uint32_t)((e[15] << 24) | (e[16] << 16) | (e[17] << 8) | e[18]);
			}

			break;
		}

		case PATHCTL_TLV_PATH_REORDER:
			if(tlvlen != 26 || parsed.has_path_reorder || value[5] != 0 || value[4] > PATHCTL_REORDER_REQUIRE_SINGLE) {
				return false;
			}

			parsed.has_path_reorder = true;
			parsed.reorder_report_seq = (uint32_t)((value[0] << 24) | (value[1] << 16) | (value[2] << 8) | value[3]);
			parsed.reorder_verdict = value[4];
			parsed.rx_window_packets = (uint32_t)((value[6] << 24) | (value[7] << 16) | (value[8] << 8) | value[9]);
			parsed.sample_count = (uint32_t)((value[10] << 24) | (value[11] << 16) | (value[12] << 8) | value[13]);
			parsed.max_seq_lag = (uint32_t)((value[14] << 24) | (value[15] << 16) | (value[16] << 8) | value[17]);
			parsed.max_arrival_gap_us = (uint32_t)((value[18] << 24) | (value[19] << 16) | (value[20] << 8) | value[21]);
			parsed.margin_packets = (uint32_t)((value[22] << 24) | (value[23] << 16) | (value[24] << 8) | value[25]);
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

	if(message->has_path_ping) {
		if(!append_tlv_header(out, outlen, &offset, PATHCTL_TLV_PATH_PING, 12)) {
			return -1;
		}

		out[offset++] = message->ping_path_id;
		out[offset++] = 0;
		write_be16(out + offset, message->ping_seq);
		offset += 2;
		write_be64(out + offset, message->ping_tx_time_us);
		offset += 8;
	}

	if(message->has_path_pong) {
		if(!append_tlv_header(out, outlen, &offset, PATHCTL_TLV_PATH_PONG, 16)) {
			return -1;
		}

		out[offset++] = message->pong_path_id;
		out[offset++] = 0;
		write_be16(out + offset, message->pong_seq);
		offset += 2;
		write_be64(out + offset, message->pong_echo_time_us);
		offset += 8;
		out[offset++] = (uint8_t)(message->pong_hold_time_us >> 24);
		out[offset++] = (uint8_t)(message->pong_hold_time_us >> 16);
		out[offset++] = (uint8_t)(message->pong_hold_time_us >> 8);
		out[offset++] = (uint8_t)message->pong_hold_time_us;
	}

	if(message->has_path_report) {
		if(!append_tlv_header(out, outlen, &offset, PATHCTL_TLV_PATH_REPORT, (uint16_t)(5 + 19 * message->report_count))) {
			return -1;
		}

		out[offset++] = (uint8_t)(message->report_seq >> 24);
		out[offset++] = (uint8_t)(message->report_seq >> 16);
		out[offset++] = (uint8_t)(message->report_seq >> 8);
		out[offset++] = (uint8_t)message->report_seq;
		out[offset++] = (uint8_t)message->report_count;

		for(unsigned int i = 0; i < message->report_count; i++) {
			const pathctl_path_report_entry_t *e = &message->report_entries[i];
			out[offset++] = e->path_id;
			write_be16(out + offset, e->rx_epoch);
			offset += 2;

			for(int shift = 24; shift >= 0; shift -= 8) {
				out[offset++] = (uint8_t)(e->rx_probe >> shift);
			}

			for(int shift = 24; shift >= 0; shift -= 8) {
				out[offset++] = (uint8_t)(e->rx_unique >> shift);
			}

			for(int shift = 24; shift >= 0; shift -= 8) {
				out[offset++] = (uint8_t)(e->rx_bytes >> shift);
			}

			for(int shift = 24; shift >= 0; shift -= 8) {
				out[offset++] = (uint8_t)(e->rx_dup >> shift);
			}
		}
	}

	if(message->has_path_reorder) {
		if(!append_tlv_header(out, outlen, &offset, PATHCTL_TLV_PATH_REORDER, 26)) {
			return -1;
		}

		out[offset++] = (uint8_t)(message->reorder_report_seq >> 24);
		out[offset++] = (uint8_t)(message->reorder_report_seq >> 16);
		out[offset++] = (uint8_t)(message->reorder_report_seq >> 8);
		out[offset++] = (uint8_t)message->reorder_report_seq;
		out[offset++] = message->reorder_verdict;
		out[offset++] = 0;

		uint32_t vals[5] = {
			message->rx_window_packets, message->sample_count, message->max_seq_lag,
			message->max_arrival_gap_us, message->margin_packets
		};

		for(int v = 0; v < 5; v++) {
			for(int shift = 24; shift >= 0; shift -= 8) {
				out[offset++] = (uint8_t)(vals[v] >> shift);
			}
		}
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

	switch(message.subtype) {
	case PATHCTL_PATH_PING:
		mp_handle_ping(from, message.ping_path_id, message.ping_seq, message.ping_tx_time_us);
		return true;

	case PATHCTL_PATH_PONG:
		mp_handle_pong(from, message.pong_path_id, message.pong_seq, message.pong_echo_time_us, message.pong_hold_time_us);
		return true;

	case PATHCTL_PATH_REPORT:
		mp_handle_report(from, &message);
		return true;

	default:
		break;
	}

	if(!tcppunch_handle_control(from, &message)) {
		logger(DEBUG_PROTOCOL, LOG_DEBUG, "Ignored unsupported control subtype %u from %s (%s)", message.subtype, from ? from->name : "unknown", from ? from->hostname : "");
		return false;
	}

	return true;
}
