#include <string.h>
#include <stdio.h>
#include <gnutls/gnutls.h>
#include <stdlib.h>

unsigned char _hex_char_to_byte(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    // Invalid input, return 0.
    return 0;
}

void _hex_string_to_byte_array(const char *hex_string, unsigned char *byte_array) {
    size_t i;
    for(i = 0; i < strlen(hex_string); i += 2) {
        unsigned char high_nibble = _hex_char_to_byte(hex_string[i]);
        unsigned char low_nibble = _hex_char_to_byte(hex_string[i + 1]);
        byte_array[i / 2] = (high_nibble << 4) | low_nibble;
    }
}

void gen_data(const char *hex_string, gnutls_datum_t *out){

    size_t len = strlen(hex_string) / 2;

    unsigned char *byte_array = malloc(len);
    if(byte_array == NULL) {
        fprintf(stderr, "Failed to allocate memory\n");
        return;
    }
    _hex_string_to_byte_array(hex_string, byte_array);

    out->data = byte_array;
    out->size = strlen(byte_array);
}