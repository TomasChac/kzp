// Schnorr NIZK, RFC 8235 §3.3. Operaciones P-256 de OpenSSL 3 o posterior.
#include <stdint.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

enum { POINT = 65, SCALAR = 32 };
typedef struct {
    EC_GROUP *group;
    BIGNUM *secret;
    unsigned char generator[POINT], public_key[POINT];
} Identity;

static int random_scalar(BIGNUM *out, const BIGNUM *order, BN_CTX *ctx) {
    do {
        if (!BN_priv_rand_range_ex(out, order, 128, ctx)) return 0;
    } while (BN_is_zero(out));
    return 1;
}

static int encode(const EC_GROUP *group, const EC_POINT *point,
                  unsigned char out[POINT], BN_CTX *ctx) {
    return EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                              out, POINT, ctx) == POINT;
}

void identity_free(Identity *id) {
    if (!id) return;
    BN_clear_free(id->secret);
    EC_GROUP_free(id->group);
    OPENSSL_free(id);
}

Identity *identity_new(unsigned char public_key[POINT]) {
    Identity *id = OPENSSL_zalloc(sizeof(*id));
    BN_CTX *ctx = BN_CTX_secure_new();
    EC_POINT *point = NULL;
    if (!id || !ctx) goto error;
    id->group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    id->secret = BN_secure_new();
    if (!id->group || !id->secret) goto error;
    BN_set_flags(id->secret, BN_FLG_CONSTTIME);
    point = EC_POINT_new(id->group);
    if (!point || !random_scalar(id->secret, EC_GROUP_get0_order(id->group), ctx)
        || !EC_POINT_mul(id->group, point, id->secret, NULL, NULL, ctx)
        || !encode(id->group, point, id->public_key, ctx)
        || !encode(id->group, EC_GROUP_get0_generator(id->group), id->generator, ctx))
        goto error;
    memcpy(public_key, id->public_key, POINT);
    EC_POINT_free(point);
    BN_CTX_free(ctx);
    return id;
error:
    EC_POINT_free(point);
    BN_CTX_free(ctx);
    identity_free(id);
    return NULL;
}

static int hash_field(EVP_MD_CTX *hash, const unsigned char *data, uint32_t size) {
    const unsigned char prefix[4] = {size >> 24, size >> 16, size >> 8, size};
    return EVP_DigestUpdate(hash, prefix, sizeof(prefix))
        && EVP_DigestUpdate(hash, data, size);
}

static int challenge(const Identity *id, const unsigned char *v_point,
                     const unsigned char *public_key, const char *user, BIGNUM *out) {
    static const unsigned char context[] = "TEL252/Lab7/v1";
    unsigned char digest[SCALAR];
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    int ok = hash && EVP_DigestInit_ex2(hash, EVP_sha256(), NULL)
        && hash_field(hash, id->generator, POINT) && hash_field(hash, v_point, POINT)
        && hash_field(hash, public_key, POINT)
        && hash_field(hash, (const unsigned char *)user, (uint32_t)strlen(user))
        && hash_field(hash, context, sizeof(context) - 1)
        && EVP_DigestFinal_ex(hash, digest, NULL)
        && BN_bin2bn(digest, sizeof(digest), out);
    EVP_MD_CTX_free(hash);
    return ok;
}

int schnorr_prove(const Identity *id, const char *user, unsigned char v_point[POINT],
                  unsigned char response[SCALAR]) {
    const BIGNUM *order = EC_GROUP_get0_order(id->group);
    BN_CTX *ctx = BN_CTX_secure_new();
    EC_POINT *point = EC_POINT_new(id->group);
    BIGNUM *v = BN_secure_new(), *c = BN_new(), *r = BN_secure_new();
    int ok = 0;
    if (!ctx || !point || !v || !c || !r) goto done;
    BN_set_flags(v, BN_FLG_CONSTTIME);
    BN_set_flags(r, BN_FLG_CONSTTIME);
    // V = vG; r = (v - cx) mod n.
    ok = random_scalar(v, order, ctx)
        && EC_POINT_mul(id->group, point, v, NULL, NULL, ctx)
        && encode(id->group, point, v_point, ctx)
        && challenge(id, v_point, id->public_key, user, c)
        && BN_mod_mul(r, c, id->secret, order, ctx)
        && BN_mod_sub(r, v, r, order, ctx)
        && BN_bn2binpad(r, response, SCALAR) == SCALAR;
done:
    BN_clear_free(v);
    BN_clear_free(r);
    BN_free(c);
    EC_POINT_free(point);
    BN_CTX_free(ctx);
    return ok;
}

// P-256 tiene cofactor 1. La entrada tiene longitud fija y prefijo SEC1 04.
static int read_point(const EC_GROUP *group, EC_POINT *point,
                      const unsigned char *data, BN_CTX *ctx) {
    return data[0] == 4 && EC_POINT_oct2point(group, point, data, POINT, ctx)
        && EC_POINT_is_on_curve(group, point, ctx) == 1
        && EC_POINT_is_at_infinity(group, point) == 0;
}

// 1 válida, 0 ecuación falsa, -1 entrada inválida, -2 error del backend.
int schnorr_verify(const Identity *id, const char *user, const unsigned char public_key[POINT],
                   const unsigned char commitment[POINT], const unsigned char response[SCALAR]) {
    const EC_GROUP *group = id->group;
    BN_CTX *ctx = BN_CTX_new();
    EC_POINT *y = EC_POINT_new(group), *v = EC_POINT_new(group), *sum = EC_POINT_new(group);
    BIGNUM *r = BN_bin2bn(response, SCALAR, NULL), *c = BN_new();
    int result = -2;
    if (!ctx || !y || !v || !sum || !r || !c) goto done;
    if (BN_cmp(r, EC_GROUP_get0_order(group)) >= 0
        || !read_point(group, y, public_key, ctx) || !read_point(group, v, commitment, ctx)) {
        result = -1;
        goto done;
    }
    if (!challenge(id, commitment, public_key, user, c)
        || !EC_POINT_mul(group, sum, r, y, c, ctx)) goto done;
    int cmp = EC_POINT_cmp(group, sum, v, ctx);
    result = cmp == 0 ? 1 : cmp == 1 ? 0 : -2;
done:
    EC_POINT_free(y);
    EC_POINT_free(v);
    EC_POINT_free(sum);
    BN_free(r);
    BN_free(c);
    BN_CTX_free(ctx);
    ERR_clear_error();
    return result;
}

// Evidencia del proceso que usa libcrypto, incluido el proveedor del hash.
const char *crypto_version(void) { return OpenSSL_version(OPENSSL_VERSION); }
int fips_properties(void) { return EVP_default_properties_is_fips_enabled(NULL); }

int sha256_provider(char *out, size_t size) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA256", NULL);
    if (!md) return 0;
    const char *name = OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md));
    int ok = name && OPENSSL_strlcpy(out, name, size) < size;
    EVP_MD_free(md);
    return ok;
}
