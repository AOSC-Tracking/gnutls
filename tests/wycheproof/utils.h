#define ANSI_X962_CURVE_PRIME256V1_DER "06082a8648ce3d030107"


typedef enum {
    AdditionChain = 0,
    CVE_2017_8932 = 1,
    CompressedPoint = 2,
    CompressedPublic = 3,
    EdgeCaseDoubling = 4,
    EdgeCaseEphemeralKey = 5,
    EdgeCaseSharedSecret = 6,
    InvalidAsn = 7,
    InvalidCompressedPublic = 8,
    InvalidCurveAttack = 9,
    InvalidEncoding = 10,
    InvalidPublic = 11,
    LargeCofactor = 12,
    Modified_curve_parameter = 13,
    ModifiedCofactor = 14,
    ModifiedGenerator = 15,
    ModifiedGroup = 16,
    ModifiedPrime = 17,
    ModifiedPublicPoint = 18,
    NegativeCofactor = 19,
    Normal = 20,
    UnnamedCurve = 21,
    UnusedParam = 22,
    WeakPublicKey = 23,
    WrongCurve = 24,
    WrongOrder = 25
} ecdh_wycheproof_test;

typedef enum {
    DONE = 26,
    PASS = 27,
    FAIL = -1
} test_status;

void gen_data(const char *hex_string, gnutls_datum_t *out);
