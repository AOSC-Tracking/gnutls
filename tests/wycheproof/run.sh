gcc ecdh_wycheproof_test.c utils.c -o ecdh_wycheproof_test -lgnutls

python3 wycheproof_test.py ./ecdh_secp256r1_test.json ./ecdh_wycheproof_test