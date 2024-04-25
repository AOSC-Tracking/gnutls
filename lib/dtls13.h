#ifndef GNUTLS_LIB_DTLS13_H
#define GNUTLS_LIB_DLTS13_H

#include "gnutls_int.h"
#include "record.h"


enum {
	DTLS13_HEAD_EPOCH_MASK = 3,
	DTLS13_HEAD_LENGTH_FLAG = 1 << 2,
	DTLS13_HEAD_SN_LEN_FLAG = 1 << 3,
	DTLS13_HEAD_CID_FLAG = 1 << 4,
	DTLS13_HEAD_TAG_FLAG = 1 << 5,
	DTLS13_HEAD_TAG_MASK = 0xE0,
};

#define IS_DTLS13(header_tag) \
		((header_tag & DTLS13_HEAD_TAG_MASK) == DTLS13_HEAD_TAG_FLAG)

uint16_t _dtls13_resolve_epoch(gnutls_session_t session, uint8_t epoch_bits);
int _dtls13_resolve_seq_num(gnutls_session_t session, uint16_t epoch,
			    uint64_t *seq_num, uint8_t seq_bits_size,
			    const void *ciphertext, ssize_t ciphertext_size);
int _dtls13_encrypt_seq_num(uint16_t *sn_num, uint8_t sn_bits_size,
			    const void *ciphertext, ssize_t ciphertext_size,
			    record_parameters_st *params, uint8_t read);

inline unsigned _dtls13_calculate_header_length(uint8_t header_tag) {
	/* implement connection ID*/
	ssize_t size = 2; // header tag + min_sn_length
	if (header_tag & DTLS13_HEAD_SN_LEN_FLAG)
		size++;

	if (header_tag & DTLS13_HEAD_LENGTH_FLAG) // length is present
		size += 2;

	return size;
}

int gnutls_dtls13_recv_ack(gnutls_session_t session);
int gnutls_dtls13_send_ack(gnutls_session_t session);

#endif
