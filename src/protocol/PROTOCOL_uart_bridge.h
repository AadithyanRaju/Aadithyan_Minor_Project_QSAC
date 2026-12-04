/**
 * @file PROTOCOL_uart_bridge.h
 * @brief Live UART / USB-CDC binary framing bridge for host communication.
 */

#ifndef PROTOCOL_UART_BRIDGE_H
#define PROTOCOL_UART_BRIDGE_H

#include "crypto/crypto_api.h"
#include "protocol/PROTOCOL_handshake.h"
#include "protocol/PROTOCOL_state_machine.h"
#include "protocol/PROTOCOL_token_verify.h"
#include <stdint.h>
#include <stddef.h>

#define OP_PING              0x01
#define OP_PONG              0x81
#define OP_HANDSHAKE_INIT    0x02
#define OP_CLIENT_HELLO      0x82
#define OP_SERVER_HELLO      0x03
#define OP_CLIENT_FINISHED   0x83
#define OP_SUBMIT_TOKEN      0x04
#define OP_TOKEN_RESULT      0x84
#define OP_ENCRYPTED_MSG     0x05
#define OP_ENCRYPTED_RESP    0x85
#define OP_RUN_BENCHMARKS    0x09
#define OP_BENCHMARK_REPORT  0x89
#define OP_TVLA_REQUEST      0x0B
#define OP_TVLA_SAMPLE       0x8B
#define OP_FOOTPRINT         0x0D
#define OP_FOOTPRINT_RESP    0x8D
#define OP_RUN_DECOMPOSITION 0x0E
#define OP_DECOMPOSITION_RPT 0x8E
#define OP_ENTROPY_CAPTURE   0x0F
#define OP_ENTROPY_DATA      0x8F
#define OP_SET_RNG_STRATEGY  0x10
#define OP_SET_RNG_RESP      0x90
#define OP_GET_DEVICE_ID     0x11
#define OP_DEVICE_ID_RESP    0x91
#define OP_SYNC_TIME         0x12
#define OP_SYNC_TIME_RESP    0x92
#define OP_TVLA_BATCH        0x13
#define OP_TVLA_BATCH_RESP   0x93
#define OP_TVLA_INTERLEAVED  0x14
#define OP_TVLA_INTER_RESP   0x94
#define OP_ERROR             0xFF

/**
 * @brief Initialize UART protocol bridge and access control state machine.
 */
void qsac_uart_bridge_init(void);

/**
 * @brief Poll UART for incoming frames and process protocol events.
 */
void qsac_uart_bridge_poll(void);

#endif /* PROTOCOL_UART_BRIDGE_H */
