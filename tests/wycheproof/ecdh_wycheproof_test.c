#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <stdio.h>
#include "utils.h"
#include <string.h>


int compute_key( gnutls_datum_t *ecpoint, gnutls_datum_t *params, gnutls_datum_t *secret, 
				int expect_pass, gnutls_datum_t *result)
{
	int ret;
	gnutls_ecc_curve_t curve;
	gnutls_pubkey_t pubkey;
	gnutls_datum_t x,y;
	gnutls_privkey_t privkey;
	gnutls_datum_t Z = { 0 };
	int success;

	ret = gnutls_pubkey_init(&pubkey);
	if (ret < 0) {
		fprintf(stderr, "Failed to initialize public key: %s\n", gnutls_strerror(ret));
		return FAIL;
	}

	ret = gnutls_pubkey_import_ecc_x962(pubkey, params, ecpoint);
	if (ret < 0) {
		if (ret == GNUTLS_E_PARSING_ERROR) {
			fprintf(stderr, "Don't support compressed public points");
			return CompressedPublic;
		}
		fprintf(stderr, "Failed to import public key: %s\n", gnutls_strerror(ret));
		return FAIL;
	}

	ret = gnutls_pubkey_export_ecc_raw(pubkey, &curve, &x,&y );
	if (ret < 0){
		fprintf(stderr, "Failed to export public key: %s\n", gnutls_strerror(ret));
		return FAIL;
	}

	
	ret = gnutls_privkey_init(&privkey);
	if (ret < 0) {
		fprintf(stderr, "Failed to initialize private key: %s\n", gnutls_strerror(ret));
		return FAIL;
	}

	ret = gnutls_privkey_import_ecc_raw(privkey, curve, &x,&y , secret);
	if (ret < 0) {
		fprintf(stderr, "Failed to import private key: %s\n", gnutls_strerror(ret));
		return FAIL;
	}

	
	ret = gnutls_privkey_derive_secret(privkey, pubkey, NULL, &Z, 0);
	if (ret != 0) {
		fprintf(stderr, "Failed to derive secret: %s\n", gnutls_strerror(ret));
		return FAIL;
	
	}


	if (result) {
		success = (Z.size != result->size &&
			   memcmp(Z.data, result->data, Z.size));
		if (expect_pass) {
			if (success) {
				fprintf(stdout, "Valid\n");
				ret = PASS;
			} else {
				fprintf(stderr, "Invalid\n");
				ret = FAIL;
			}
		}
		
	}

	gnutls_free(Z.data);
	gnutls_privkey_deinit(privkey);
	gnutls_pubkey_deinit(pubkey);
	return ret;
}

int main(int argc, char **argv) 
{
	gnutls_datum_t ecpoint;
	gnutls_datum_t params;
	gnutls_datum_t secret;
	gnutls_datum_t shared_key;
	int status;

	unsigned char ecc_params[] = ANSI_X962_CURVE_PRIME256V1_DER;
	const char *ecpoint_hex_string = argv[1];
	const char *secret_hex_string = argv[2];
	const char *shared_key_hex_string = argv[3];
	int expect_pass =  (int) (*argv[4] - '0');

	gen_data(ecpoint_hex_string, &ecpoint);
	gen_data(secret_hex_string, &secret);
	gen_data(ecc_params, &params);
    gen_data(shared_key_hex_string, &shared_key);

	status = compute_key(&ecpoint, &params, &secret, expect_pass, &shared_key);
	
	gnutls_free(ecpoint.data);
	gnutls_free(secret.data);
	gnutls_free(params.data);
	return status;
	
}