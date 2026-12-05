#ifndef TINC_TCPPUNCH_H
#define TINC_TCPPUNCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct connection_t;
struct node_t;
union sockaddr_t;
struct pathctl_message_t;

#define TCPPUNCH_MAX_MAPPINGS 64

void tcppunch_mapping_reset(void);
bool tcppunch_mapping_update(int family, const uint8_t local_ip[16], const void *observer, const uint8_t observed_ip[16], uint16_t observed_port, time_t updated);
int tcppunch_mapping_nat_hint(int family, const uint8_t local_ip[16], uint16_t shared_listen_port);

void tcppunch_reload_config(void);
bool tcppunch_enabled(void);
bool tcppunch_always(void);
void tcppunch_init(void);
void tcppunch_exit(void);
void tcppunch_meta_connected(struct connection_t *c);
void tcppunch_periodic(void);
void tcppunch_try_peer(struct node_t *peer);
bool tcppunch_handle_control(struct node_t *peer, const struct pathctl_message_t *message);
bool tcppunch_validate_punch_session(struct node_t *peer, uint64_t session_id, unsigned int stream_idx);
bool tcppunch_session_initiator_is_myself(struct node_t *peer, uint64_t session_id, unsigned int stream_idx, bool *is_myself);
void tcppunch_channel_active(struct node_t *peer, uint64_t session_id, unsigned int stream_idx);
bool tcppunch_tarpit_allow(const union sockaddr_t *sa);
int tcppunch_session_order_wins(const char *init_a, uint64_t sid_a, const char *init_b, uint64_t sid_b);
bool tcppunch_session_wins_for_peer(struct node_t *peer, uint64_t sid_a, uint64_t sid_b);
bool dump_punch_status(struct connection_t *c);

#endif
