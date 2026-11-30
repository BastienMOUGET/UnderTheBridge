/* san_tls.h — client TLS OpenSSL « en mémoire ».
 *
 * OpenSSL ne touche jamais une socket : le chiffré entre par
 * san_tls_feed() et sort par san_tls_take_out(). Le transport peut donc
 * être une connexion TCP lwIP (interface désignée) aussi bien qu'une
 * socket de l'hôte (diagnostic --tls-probe).
 */
#ifndef SAN_TLS_H
#define SAN_TLS_H

#include <stdint.h>

typedef struct san_tls san_tls;

/* verify = 0 désactive la vérification du certificat (tests seulement).
 * ca_file : bundle PEM supplémentaire (optionnel). Sous Windows, les
 * magasins « ROOT » et « CA » du système sont chargés. */
int  san_tls_global_init(int verify, const char* ca_file, char* err, int errlen);
int  san_tls_ca_count(void);

san_tls*    san_tls_new(const char* host, char* err, int errlen);
void        san_tls_free(san_tls* t);
/* 1 terminée, 0 en cours, -1 échec (san_tls_error). */
int         san_tls_handshake(san_tls* t);
const char* san_tls_error(san_tls* t);
const char* san_tls_info(san_tls* t);      /* « TLSv1.3 TLS_AES_256_GCM_SHA384 » */

void san_tls_feed(san_tls* t, const uint8_t* data, int len);  /* chiffré reçu */
int  san_tls_pending_out(san_tls* t);                         /* chiffré à envoyer */
int  san_tls_take_out(san_tls* t, uint8_t* out, int max);
int  san_tls_write(san_tls* t, const uint8_t* data, int len); /* clair ; -1 erreur */
/* > 0 octets clairs, 0 rien pour l'instant, -1 fin (close_notify) ou erreur. */
int  san_tls_read(san_tls* t, uint8_t* out, int max);

/* Diagnostic : connexion HTTPS par les sockets de l'hôte (pas par lwIP),
 * GET path, renvoie un compte rendu (à libérer avec free). */
char* san_tls_probe(const char* host, int port, const char* path);

#endif
