/* san_proxy.h — point d'accès IA local avec pseudonymisation.
 *
 *   client (Claude Code…) ──HTTP──► 127.0.0.1:8088 ──► pseudonymisation
 *       ──► TLS (OpenSSL, BIO mémoire) ──► TCP lwIP ──► interface désignée ──► fournisseur
 *   réponse (JSON ou SSE) ──► restauration des valeurs réelles ──► client
 *
 * Une requête par connexion côté client (Connection: close). Tout est
 * piloté par san_proxy_poll(), depuis la boucle principale du bridge.
 */
#ifndef SAN_PROXY_H
#define SAN_PROXY_H

#include <stdint.h>

typedef struct {
    const char* listen_host;
    int         listen_port;
    const char* upstream;      /* https://api.anthropic.com[/chemin] ou http://… */
    const char* rules;         /* fichier de règles, "" = aucun */
    int         detect;        /* SAN_DET_* */
    int         strict;        /* secret détecté → requête refusée */
    int         tls_verify;
    const char* ca_file;
    const char* audit_path;    /* "" = pas de journal d'audit */
    int         max_body_mb;
    int         openai;        /* 1 = fournisseur au format OpenAI (llama.cpp, Ollama, Mistral…) */
} san_config;

int  san_proxy_start(const san_config* c, char* err, int errlen);
void san_proxy_poll(int64_t now_ms);
int  san_proxy_busy(void);
int  san_proxy_fds(int64_t* out, int max);
int  san_proxy_wfds(int64_t* out, int max);  /* à surveiller en écriture */
int  san_proxy_sessions(void);
void san_proxy_stop(void);
/* Message de journal suivant : niveau 0..3 (debug..error), -1 si aucun. */
int  san_proxy_log_next(char* buf, int len);

/* Auto-test : faux fournisseur HTTP sur la pile lwIP (san_mock.c). */
int  san_mock_start(int port);

#endif
