/* B02 lab-only OpenSSL adapter, loaded into the three TLS service roles.
 * Scope: suppress TLS 1.3 tickets on the controlled profile, identify flows
 * in endpoint logs and record the negotiated parameters.
 * Preserve application info callbacks. Never enable early data or trust.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void random_id(const SSL *ssl, char out[65])
{
    unsigned char data[32];
    size_t n = SSL_get_client_random(ssl, data, sizeof(data));
    out[0] = 0;
    for (size_t i = 0; i < n && i < sizeof(data); ++i)
        snprintf(out + i * 2, 3, "%02x", data[i]);
}

static void endpoint(int fd, int peer, char out[96])
{
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    char host[64], port[16];
    int rc = peer ? getpeername(fd, (struct sockaddr *)&addr, &len)
                  : getsockname(fd, (struct sockaddr *)&addr, &len);
    if (rc || getnameinfo((struct sockaddr *)&addr, len, host, sizeof(host),
                          port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV))
        snprintf(out, 96, "?");
    else
        snprintf(out, 96, "[%s]:%s", host, port);
}

static void hex_hash(X509 *cert, char out[65])
{
    unsigned char bytes[EVP_MAX_MD_SIZE];
    unsigned int n;
    out[0] = 0;
    if (cert && X509_digest(cert, EVP_sha256(), bytes, &n))
        for (unsigned int i = 0; i < n; ++i)
            snprintf(out + i * 2, 3, "%02x", bytes[i]);
}

static void handshake(const SSL *ssl, int where, int ret)
{
    void (*app)(const SSL *, int, int) = SSL_CTX_get_info_callback(SSL_get_SSL_CTX(ssl));
    if (app && app != handshake)
        app(ssl, where, ret);
    if (!(where & SSL_CB_HANDSHAKE_DONE))
        return;
    char random[65], local[96], remote[96], leaf[65];
    const char *group = SSL_get0_group_name((SSL *)ssl);
    struct timespec utc;
    clock_gettime(CLOCK_REALTIME, &utc);
    random_id(ssl, random);
    endpoint(SSL_get_fd(ssl), 0, local);
    endpoint(SSL_get_fd(ssl), 1, remote);
    hex_hash(SSL_get0_peer_certificate(ssl), leaf);
    fprintf(stderr, "B02_TLS unix=%lld.%09ld pid=%ld fd=%d local=%s remote=%s "
            "random=%s server=%d version=%s suite=%s group=%s reused=%d early=%d "
            "verify_mode=%d verify_result=%ld peer_leaf=%s\n",
            (long long)utc.tv_sec, utc.tv_nsec, (long)getpid(), SSL_get_fd(ssl),
            local, remote, random, SSL_is_server(ssl), SSL_get_version(ssl),
            SSL_get_cipher_name(ssl), group ? group : "?", SSL_session_reused(ssl),
            SSL_get_early_data_status(ssl), SSL_get_verify_mode(ssl),
            SSL_get_verify_result(ssl), leaf);
    if (!SSL_is_server(ssl)) {
        STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
        for (int i = 0; i < sk_X509_num(chain); ++i) {
            char hash[65];
            hex_hash(sk_X509_value(chain, i), hash);
            fprintf(stderr, "B02_CHAIN random=%s index=%d sha256=%s\\n", random, i, hash);
        }
        STACK_OF(X509) *verified = SSL_get0_verified_chain(ssl);
        if (sk_X509_num(verified) > 0) {
            char hash[65];
            hex_hash(sk_X509_value(verified, sk_X509_num(verified)-1), hash);
            fprintf(stderr, "B02_ANCHOR random=%s sha256=%s\\n", random, hash);
        }
    }
}

static void message(int sent, int version, int type, const void *buf,
                    size_t n, SSL *ssl, void *arg)
{
    (void)version;
    (void)arg;
    const unsigned char *msg = buf;
    if (type != SSL3_RT_HANDSHAKE || n < 4)
        return;
    if ((msg[0] == SSL3_MT_CERTIFICATE_VERIFY && n >= 6) ||
        msg[0] == SSL3_MT_NEWSESSION_TICKET) {
        char id[65];
        random_id(ssl, id);
        int scheme = msg[0] == SSL3_MT_CERTIFICATE_VERIFY ? msg[4]*256 + msg[5] : -1;
        fprintf(stderr, "B02_HANDSHAKE pid=%ld random=%s sent=%d type=%d scheme=%d\n",
                (long)getpid(), id, sent, msg[0], scheme);
    }
}

SSL *SSL_new(SSL_CTX *ctx)
{
    SSL *(*create)(SSL_CTX *) = (SSL *(*)(SSL_CTX *))dlsym(RTLD_NEXT, "SSL_new");
    if (!create) {
        fputs("B02 cannot resolve SSL_new\n", stderr);
        abort();
    }
    SSL *ssl = create(ctx);
    if (!ssl)
        return NULL;
    if (!getenv("B02_POLICY") || strcmp(getenv("B02_POLICY"), "default")) {
        if (!SSL_set_num_tickets(ssl, 0) || !SSL_set_max_early_data(ssl, 0)) {
            SSL_free(ssl);
            return NULL;
        }
        SSL_set_options(ssl, SSL_OP_NO_TICKET);
    }
    SSL_set_info_callback(ssl, handshake);
    SSL_set_msg_callback(ssl, message);
    return ssl;
}
