/* san_tls.c — client TLS OpenSSL à BIO mémoire : voir san_tls.h. */
#ifdef _WIN32
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <wincrypt.h>
/* wincrypt.h définit des macros qui masquent des types OpenSSL. */
#  undef X509_NAME
#  undef X509_EXTENSIONS
#  undef PKCS7_SIGNER_INFO
#  undef OCSP_REQUEST
#  undef OCSP_RESPONSE
#else
#  include <netdb.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "san_tls.h"

struct san_tls {
    SSL*  ssl;
    BIO*  rbio;     /* réseau → OpenSSL */
    BIO*  wbio;     /* OpenSSL → réseau */
    char  host[256];
    char  err[256];
    char  info[400];
    int   done;
};

static SSL_CTX* g_ctx;
static int      g_verify = 1;
static int      g_ca_count;

int san_tls_ca_count(void) { return g_ca_count; }

#ifdef _WIN32
static int load_win_store(X509_STORE* st, const wchar_t* name) {
    HCERTSTORE h = CertOpenSystemStoreW(0, name);
    if (!h) return 0;
    int n = 0;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(h, c)) != NULL) {
        const unsigned char* p = c->pbCertEncoded;
        X509* x = d2i_X509(NULL, &p, (long) c->cbCertEncoded);
        if (!x) continue;
        if (X509_STORE_add_cert(st, x)) n++;
        X509_free(x);
    }
    CertCloseStore(h, 0);
    ERR_clear_error();   /* doublons entre magasins : sans importance */
    return n;
}
#endif

static void last_ssl_error(char* buf, int len, const char* what) {
    unsigned long e = ERR_get_error();
    char tmp[200] = "";
    if (e) ERR_error_string_n(e, tmp, sizeof tmp);
    snprintf(buf, (size_t) len, "%s%s%s", what, tmp[0] ? " : " : "", tmp);
    ERR_clear_error();
}

int san_tls_global_init(int verify, const char* ca_file, char* err, int errlen) {
    if (g_ctx) return 0;
    OPENSSL_init_ssl(0, NULL);
    g_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_ctx) { last_ssl_error(err, errlen, "SSL_CTX_new"); return -1; }
    SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(g_ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    g_verify = verify;
    X509_STORE* st = SSL_CTX_get_cert_store(g_ctx);
#ifdef _WIN32
    g_ca_count += load_win_store(st, L"ROOT");
    g_ca_count += load_win_store(st, L"CA");
#else
    if (SSL_CTX_set_default_verify_paths(g_ctx) == 1) g_ca_count = -1;   /* inconnu, mais chargé */
#endif
    if (ca_file && *ca_file) {
        if (SSL_CTX_load_verify_locations(g_ctx, ca_file, NULL) != 1) {
            last_ssl_error(err, errlen, "lecture du bundle CA impossible");
            return -1;
        }
        if (g_ca_count >= 0) g_ca_count++;
    }
    SSL_CTX_set_verify(g_ctx, verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    return 0;
}

san_tls* san_tls_new(const char* host, char* err, int errlen) {
    if (!g_ctx && san_tls_global_init(1, NULL, err, errlen) != 0) return NULL;
    san_tls* t = (san_tls*) calloc(1, sizeof *t);
    if (!t) return NULL;
    snprintf(t->host, sizeof t->host, "%s", host);
    t->ssl = SSL_new(g_ctx);
    t->rbio = BIO_new(BIO_s_mem());
    t->wbio = BIO_new(BIO_s_mem());
    if (!t->ssl || !t->rbio || !t->wbio) {
        last_ssl_error(err, errlen, "SSL_new");
        if (t->ssl) SSL_free(t->ssl);
        else { if (t->rbio) BIO_free(t->rbio); if (t->wbio) BIO_free(t->wbio); }
        free(t);
        return NULL;
    }
    BIO_set_mem_eof_return(t->rbio, -1);   /* vide = « réessayer », pas fin de flux */
    SSL_set_bio(t->ssl, t->rbio, t->wbio);
    SSL_set_connect_state(t->ssl);
    SSL_set_tlsext_host_name(t->ssl, host);
    static const unsigned char alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    SSL_set_alpn_protos(t->ssl, alpn, sizeof alpn);
    if (g_verify) {
        SSL_set_hostflags(t->ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        SSL_set1_host(t->ssl, host);
    }
    return t;
}

void san_tls_free(san_tls* t) {
    if (!t) return;
    if (t->ssl) SSL_free(t->ssl);   /* libère aussi les deux BIO */
    free(t);
}

const char* san_tls_error(san_tls* t) { return t ? t->err : ""; }
const char* san_tls_info(san_tls* t) { return t ? t->info : ""; }

int san_tls_handshake(san_tls* t) {
    if (t->done) return 1;
    int r = SSL_do_handshake(t->ssl);
    if (r == 1) {
        t->done = 1;
        char issuer[256] = "?";
        X509* cert = SSL_get1_peer_certificate(t->ssl);
        if (cert) {
            X509_NAME_oneline(X509_get_issuer_name(cert), issuer, sizeof issuer);
            X509_free(cert);
        }
        snprintf(t->info, sizeof t->info, "%s %s, émetteur %s", SSL_get_version(t->ssl), SSL_get_cipher_name(t->ssl), issuer);
        return 1;
    }
    int e = SSL_get_error(t->ssl, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
    long vr = SSL_get_verify_result(t->ssl);
    if (vr != X509_V_OK) {
        snprintf(t->err, sizeof t->err, "certificat de %.120s refusé : %.100s", t->host, X509_verify_cert_error_string(vr));
        ERR_clear_error();
    } else {
        last_ssl_error(t->err, sizeof t->err, "négociation TLS échouée");
    }
    return -1;
}

void san_tls_feed(san_tls* t, const uint8_t* data, int len) {
    if (len > 0) BIO_write(t->rbio, data, len);
}

int san_tls_pending_out(san_tls* t) {
    return (int) BIO_ctrl_pending(t->wbio);
}

int san_tls_take_out(san_tls* t, uint8_t* out, int max) {
    if (max <= 0 || BIO_ctrl_pending(t->wbio) == 0) return 0;
    int n = BIO_read(t->wbio, out, max);
    return n > 0 ? n : 0;
}

int san_tls_write(san_tls* t, const uint8_t* data, int len) {
    if (len <= 0) return 0;
    int r = SSL_write(t->ssl, data, len);
    if (r > 0) return r;
    int e = SSL_get_error(t->ssl, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
    last_ssl_error(t->err, sizeof t->err, "écriture TLS");
    return -1;
}

int san_tls_read(san_tls* t, uint8_t* out, int max) {
    int r = SSL_read(t->ssl, out, max);
    if (r > 0) return r;
    int e = SSL_get_error(t->ssl, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
    if (e == SSL_ERROR_ZERO_RETURN) return -1;
    last_ssl_error(t->err, sizeof t->err, "lecture TLS");
    return -1;
}

/* ── Diagnostic par les sockets de l'hôte ────────────── */

#ifdef _WIN32
typedef SOCKET probe_sock;
#  define PROBE_BAD INVALID_SOCKET
#  define probe_close closesocket
#else
typedef int probe_sock;
#  define PROBE_BAD (-1)
#  define probe_close close
#endif

static char* probe_result(const char* fmt, const char* a, const char* b) {
    char* r = (char*) malloc(1024);
    if (r) snprintf(r, 1024, fmt, a ? a : "", b ? b : "");
    return r;
}

static int probe_pump_out(san_tls* t, probe_sock s) {
    uint8_t buf[16384];
    int n;
    while ((n = san_tls_take_out(t, buf, sizeof buf)) > 0) {
        int off = 0;
        while (off < n) {
            int k = (int) send(s, (const char*) buf + off, n - off, 0);
            if (k <= 0) return -1;
            off += k;
        }
    }
    return 0;
}

static int probe_pump_in(san_tls* t, probe_sock s) {
    uint8_t buf[16384];
    int k = (int) recv(s, (char*) buf, sizeof buf, 0);
    if (k <= 0) return -1;
    san_tls_feed(t, buf, k);
    return 0;
}

char* san_tls_probe(const char* host, int port, const char* path) {
#ifdef _WIN32
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
#endif
    char err[256] = "";
    if (san_tls_global_init(1, NULL, err, sizeof err) != 0) return probe_result("ÉCHEC init TLS : %s%s", err, "");
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &ai) != 0 || !ai) return probe_result("ÉCHEC résolution DNS de %s%s", host, "");
    probe_sock s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == PROBE_BAD || connect(s, ai->ai_addr, (int) ai->ai_addrlen) != 0) {
        freeaddrinfo(ai);
        if (s != PROBE_BAD) probe_close(s);
        return probe_result("ÉCHEC connexion TCP à %s:%s", host, portstr);
    }
    freeaddrinfo(ai);
#ifdef _WIN32
    DWORD tmo = 10000;
#else
    struct timeval tmo = { 10, 0 };
#endif
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*) &tmo, sizeof tmo);
    san_tls* t = san_tls_new(host, err, sizeof err);
    if (!t) { probe_close(s); return probe_result("ÉCHEC %s%s", err, ""); }
    int hs;
    while ((hs = san_tls_handshake(t)) == 0) {
        if (probe_pump_out(t, s) < 0 || probe_pump_in(t, s) < 0) { hs = -1; snprintf(t->err, sizeof t->err, "connexion fermée pendant la négociation"); break; }
    }
    if (hs < 0) {
        char* r = probe_result("ÉCHEC TLS : %s%s", san_tls_error(t), "");
        san_tls_free(t);
        probe_close(s);
        return r;
    }
    char req[1024];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: UnderTheBridge-probe\r\nConnection: close\r\n\r\n", path, host);
    san_tls_write(t, (const uint8_t*) req, (int) strlen(req));
    probe_pump_out(t, s);
    char line[256] = "";
    size_t ln = 0;
    uint8_t buf[4096];
    for (int guard = 0; guard < 200 && ln < sizeof line - 1; guard++) {
        int n = san_tls_read(t, buf, sizeof buf);
        if (n > 0) {
            for (int i = 0; i < n && ln < sizeof line - 1; i++) {
                if (buf[i] == '\r' || buf[i] == '\n') { guard = 1000; break; }
                line[ln++] = (char) buf[i];
            }
            continue;
        }
        if (n < 0 || probe_pump_in(t, s) < 0) break;
        probe_pump_out(t, s);
    }
    line[ln] = 0;
    char info[512];
    snprintf(info, sizeof info, "%s, %d certificats racine chargés", san_tls_info(t), g_ca_count);
    char* r = probe_result("OK TLS (%s) — réponse : %s", info, line[0] ? line : "(vide)");
    san_tls_free(t);
    probe_close(s);
    return r;
}
