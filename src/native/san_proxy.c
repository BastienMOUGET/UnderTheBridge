/* san_proxy.c — point d'accès IA local avec pseudonymisation : voir san_proxy.h. */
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
typedef SOCKET sp_sock;
#  define SP_BAD INVALID_SOCKET
#  define sp_close closesocket
#  define SP_WOULDBLOCK() (WSAGetLastError() == WSAEWOULDBLOCK)
static void sp_nonblock(sp_sock s) { u_long one = 1; ioctlsocket(s, FIONBIO, &one); }
#else
#  include <arpa/inet.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/socket.h>
#  include <unistd.h>
typedef int sp_sock;
#  define SP_BAD (-1)
#  define sp_close close
#  define SP_WOULDBLOCK() (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
static void sp_nonblock(sp_sock s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK); }
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bridge_lwip.h"
#include "san_core.h"
#include "san_proxy.h"
#include "san_tls.h"
#include "san_translate.h"

/* ── Journal (vidé par la façade Amalgame) ───────────── */

#define LOGQ 256
static char* g_logq[LOGQ];
static int   g_loglvl[LOGQ];
static int   g_log_head, g_log_count;

static void plog(int lvl, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (g_log_count == LOGQ) {   /* plein : on écrase le plus ancien */
        free(g_logq[g_log_head]);
        g_log_head = (g_log_head + 1) % LOGQ;
        g_log_count--;
    }
    int slot = (g_log_head + g_log_count) % LOGQ;
    g_logq[slot] = strdup(buf);
    g_loglvl[slot] = lvl;
    g_log_count++;
}

int san_proxy_log_next(char* buf, int len) {
    if (g_log_count == 0) return -1;
    int lvl = g_loglvl[g_log_head];
    snprintf(buf, (size_t) len, "%s", g_logq[g_log_head] ? g_logq[g_log_head] : "");
    free(g_logq[g_log_head]);
    g_logq[g_log_head] = NULL;
    g_log_head = (g_log_head + 1) % LOGQ;
    g_log_count--;
    return lvl;
}

/* ── File d'octets à tête glissante ──────────────────── */

typedef struct { sbuf b; size_t off; } qbuf;

static size_t q_len(qbuf* q) { return q->b.n - q->off; }
static const char* q_ptr(qbuf* q) { return q->b.p + q->off; }
static void q_put(qbuf* q, const void* p, size_t n) { sb_put(&q->b, (const char*) p, n); }
static void q_consume(qbuf* q, size_t n) {
    q->off += n;
    if (q->off >= q->b.n) { sb_reset(&q->b); q->off = 0; }
    else if (q->off > (1u << 20) && q->off * 2 > q->b.n) { sb_drop(&q->b, q->off); q->off = 0; }
}
static void q_free(qbuf* q) { sb_free(&q->b); q->off = 0; }

/* ── Configuration ───────────────────────────────────── */

static struct {
    int     started;
    sp_sock lfd;
    int     https;
    char    host[256];
    int     port;
    char    base[512];      /* préfixe de chemin, sans « / » final */
    char    hosthdr[300];
    int     strict;
    int     format;         /* 0 = Anthropic (passe-plat), 1 = OpenAI (traduction) */
    int     local;          /* fournisseur en loopback : joint par socket hôte, pas par lwIP */
    size_t  max_body;
    FILE*   audit;
    int     next_id;
} G;

static void audit_cb(int kind, const char* fake, const char* masked) {
    plog(0, "[ia] nouvelle correspondance %s : %s ← %s", san_kind_name(kind), fake, masked);
    if (!G.audit) return;
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);
    fprintf(G.audit, "%s\t%s\t%s\t%s\n", ts, san_kind_name(kind), fake, masked);
    fflush(G.audit);
}

static int parse_upstream(const char* url, char* err, int errlen) {
    const char* p = url;
    if (strncmp(p, "https://", 8) == 0) { G.https = 1; G.port = 443; p += 8; }
    else if (strncmp(p, "http://", 7) == 0) { G.https = 0; G.port = 80; p += 7; }
    else { snprintf(err, (size_t) errlen, "sanitizer_upstream doit commencer par https:// ou http:// : %s", url); return -1; }
    const char* slash = strchr(p, '/');
    size_t hl = slash ? (size_t) (slash - p) : strlen(p);
    if (hl == 0 || hl >= sizeof G.host) { snprintf(err, (size_t) errlen, "hôte invalide dans sanitizer_upstream : %s", url); return -1; }
    memcpy(G.host, p, hl);
    G.host[hl] = 0;
    char* colon = strrchr(G.host, ':');
    if (colon) {
        G.port = atoi(colon + 1);
        *colon = 0;
        if (G.port <= 0 || G.port > 65535) { snprintf(err, (size_t) errlen, "port invalide dans sanitizer_upstream : %s", url); return -1; }
    }
    snprintf(G.base, sizeof G.base, "%s", slash ? slash : "");
    size_t bl = strlen(G.base);
    while (bl > 0 && G.base[bl - 1] == '/') G.base[--bl] = 0;
    if ((G.https && G.port == 443) || (!G.https && G.port == 80)) snprintf(G.hosthdr, sizeof G.hosthdr, "%s", G.host);
    else snprintf(G.hosthdr, sizeof G.hosthdr, "%s:%d", G.host, G.port);
    /* Fournisseur local (llama.cpp / Ollama) : joignable seulement par la
     * boucle locale de l'hôte, pas par la pile lwIP sur l'interface réseau. */
    G.local = (strcmp(G.host, "localhost") == 0 || strncmp(G.host, "127.", 4) == 0 || strcmp(G.host, "::1") == 0);
    return 0;
}

/* ── Sessions ────────────────────────────────────────── */

enum { S_HEAD, S_BODY, S_DNS, S_CONNECT, S_TLS, S_EXCHANGE, S_FLUSH, S_DONE };

#define SP_MAX 64

typedef struct {
    int      used, id, state;
    sp_sock  fd;
    sbuf     in;              /* requête du client */
    qbuf     out;             /* vers le client */
    size_t   head_len, clen;
    char     method[16];
    char     target[2048];
    int      ctype_json;
    int      dns, tcp;
    sp_sock  ufd;             /* socket hôte vers un fournisseur local (loopback) */
    san_tls* tls;
    sbuf     upreq;           /* requête en clair pour le fournisseur */
    size_t   upreq_off;
    qbuf     net_out;         /* octets à pousser dans lwIP */
    sbuf     rx;              /* réponse en clair, pas encore analysée */
    int      head_done, head_sent, status, chunked, sse, json, nobody, encoded, body_done, up_closed;
    long long resp_clen, resp_got;
    int      ch_state;
    long long ch_rem;
    sbuf     body;            /* corps de réponse bufferisé (hors SSE) */
    sbuf     resp_head;       /* en-têtes de réponse filtrés */
    char     status_line[128];
    san_sse* ssep;
    int      openai;          /* traduction de format active pour cette session */
    int      up_tries;        /* tentatives de connexion au fournisseur (réseau d'entreprise instable) */
    san_otr* otr;             /* traducteur de flux OpenAI→Anthropic */
    int64_t  t0, tlast;
    san_stats st;
    size_t   sent_bytes;
} sess;

static sess g_s[SP_MAX];
static int64_t g_now;

static void up_release(sess* s) {
    if (s->tls) { san_tls_free(s->tls); s->tls = NULL; }
    if (s->tcp >= 0) { brl_tcp_release(s->tcp); s->tcp = -1; }
    if (s->dns >= 0) { brl_dns_free(s->dns); s->dns = -1; }
    if (s->ufd != SP_BAD) { sp_close(s->ufd); s->ufd = SP_BAD; }
}

static void sess_free(sess* s) {
    up_release(s);
    if (s->fd != SP_BAD) sp_close(s->fd);
    sb_free(&s->in); q_free(&s->out); sb_free(&s->upreq); q_free(&s->net_out);
    sb_free(&s->rx); sb_free(&s->body); sb_free(&s->resp_head);
    if (s->ssep) san_sse_free(s->ssep);
    if (s->otr) san_otr_free(s->otr);
    memset(s, 0, sizeof *s);
    s->fd = SP_BAD;
    s->tcp = s->dns = -1;
    s->ufd = SP_BAD;
}

/* ── Moniteur (tableau de bord local) ────────────────── */

typedef struct {
    char    hms[16];
    char    method[16];
    char    target[256];
    int     ip, email, secret, term, status;
} mon_event;

#define MON_MAX 60
static mon_event g_mon[MON_MAX];
static int g_mon_head, g_mon_count;
static struct { long long requests, ip, email, secret, term; } g_tot;

static void mon_record(sess* s, int status) {
    g_tot.requests++;
    g_tot.ip += s->st.ips; g_tot.email += s->st.emails; g_tot.secret += s->st.secrets; g_tot.term += s->st.terms;
    int slot = (g_mon_head + g_mon_count) % MON_MAX;
    if (g_mon_count == MON_MAX) g_mon_head = (g_mon_head + 1) % MON_MAX; else g_mon_count++;
    mon_event* e = &g_mon[slot];
    time_t now = time(NULL);
    struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    strftime(e->hms, sizeof e->hms, "%H:%M:%S", &tmv);
    snprintf(e->method, sizeof e->method, "%.15s", s->method);
    snprintf(e->target, sizeof e->target, "%.255s", s->target);   /* tronqué pour l'affichage */
    e->ip = s->st.ips; e->email = s->st.emails; e->secret = s->st.secrets; e->term = s->st.terms;
    e->status = status;
}

static void pjstr(sbuf* o, const char* s) { sb_putc(o, '"'); json_escape_into(o, s, strlen(s)); sb_putc(o, '"'); }

static void mon_feed(sbuf* out) {
    sb_printf(out, "{\"upstream\":\"%s://%s%s\",\"format\":\"%s\",\"local\":%s,\"strict\":%s,\"terms\":%d,",
              G.https ? "https" : "http", G.hosthdr, G.base, G.format ? "openai" : "anthropic",
              G.local ? "true" : "false", G.strict ? "true" : "false", san_core_term_count());
    sb_printf(out, "\"totals\":{\"requests\":%lld,\"ip\":%lld,\"email\":%lld,\"secret\":%lld,\"term\":%lld},",
              g_tot.requests, g_tot.ip, g_tot.email, g_tot.secret, g_tot.term);
    sb_puts(out, "\"events\":[");
    for (int k = 0; k < g_mon_count; k++) {
        int idx = (g_mon_head + g_mon_count - 1 - k) % MON_MAX;   /* plus récent d'abord */
        mon_event* e = &g_mon[idx];
        if (k) sb_putc(out, ',');
        sb_puts(out, "{\"hms\":"); pjstr(out, e->hms);
        sb_puts(out, ",\"method\":"); pjstr(out, e->method);
        sb_puts(out, ",\"target\":"); pjstr(out, e->target);
        sb_printf(out, ",\"ip\":%d,\"email\":%d,\"secret\":%d,\"term\":%d,\"status\":%d}",
                  e->ip, e->email, e->secret, e->term, e->status);
    }
    sb_puts(out, "],\"mappings\":");
    san_core_dump_mappings(out);
    sb_putc(out, '}');
}

static const char* MONITOR_HTML =
"<!doctype html><html lang=fr><head><meta charset=utf-8>"
"<title>UnderTheBridge - sanitizer</title><meta name=viewport content=\"width=device-width,initial-scale=1\"><style>"
"body{font:14px system-ui,Segoe UI,sans-serif;background:#0f1115;color:#d7dae0;margin:0;padding:20px}"
"h1{font-size:18px;margin:0 0 2px}h3{margin:22px 0 8px;font-size:14px}.sub{color:#8a93a3;font-size:12px}"
".cards{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}"
".card{background:#1a1e26;border:1px solid #2a2f3a;border-radius:10px;padding:10px 16px;min-width:84px}"
".card .n{font-size:22px;font-weight:600}.card .l{color:#8a93a3;font-size:12px}"
"table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #222733;font-size:13px;vertical-align:top}"
"th{color:#8a93a3;font-weight:500}.pill{display:inline-block;padding:1px 7px;border-radius:999px;font-size:12px;background:#222a36;margin-right:4px}"
".ip{color:#7fd1ff}.email{color:#ffd479}.secret{color:#ff8a8a}.term{color:#b0a0ff}"
"code{background:#222733;padding:1px 5px;border-radius:4px;font-size:12px}"
"</style></head><body><h1>UnderTheBridge - moniteur du sanitizer</h1>"
"<div class=sub id=up>...</div><div class=cards id=cards></div>"
"<h3>Requetes recentes</h3><table><thead><tr><th>heure</th><th>requete</th><th>remplaces</th><th>statut</th></tr></thead><tbody id=ev></tbody></table>"
"<h3>Table de correspondance <span class=sub>(ce que le fournisseur a vu, puis la vraie valeur ; secrets masques ; local uniquement)</span></h3>"
"<table><thead><tr><th>type</th><th>substitut</th><th>valeur reelle</th></tr></thead><tbody id=map></tbody></table>"
"<script>"
"function e(s){return (s+'').replace(/[&<>]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[c]})}"
"function pills(x){var r='';if(x.ip)r+='<span class=\"pill ip\">'+x.ip+' IP</span>';if(x.email)r+='<span class=\"pill email\">'+x.email+' mail</span>';"
"if(x.secret)r+='<span class=\"pill secret\">'+x.secret+' secret</span>';if(x.term)r+='<span class=\"pill term\">'+x.term+' terme</span>';return r||'-'}"
"async function tick(){var r;try{r=await (await fetch('/__sanitizer/feed',{cache:'no-store'})).json()}catch(x){return}"
"document.getElementById('up').innerHTML='Fournisseur: <code>'+e(r.upstream)+'</code> - format '+e(r.format)+(r.local?' (local)':'')+(r.strict?' - <b>strict</b>':'')+' - '+r.terms+' terme(s) au dico';"
"var t=r.totals,C=[['requetes',t.requests,''],['IP',t.ip,'ip'],['e-mails',t.email,'email'],['secrets',t.secret,'secret'],['termes',t.term,'term']];"
"document.getElementById('cards').innerHTML=C.map(function(c){return '<div class=card><div class=\"n '+c[2]+'\">'+c[1]+'</div><div class=l>'+c[0]+'</div></div>'}).join('');"
"document.getElementById('ev').innerHTML=(r.events||[]).map(function(x){return '<tr><td>'+e(x.hms)+'</td><td>'+e(x.method)+' <code>'+e(x.target)+'</code></td><td>'+pills(x)+'</td><td>'+x.status+'</td></tr>'}).join('')||'<tr><td colspan=4 class=sub>aucune requete</td></tr>';"
"document.getElementById('map').innerHTML=(r.mappings||[]).map(function(m){return '<tr><td class='+m.kind+'>'+m.kind+'</td><td><code>'+e(m.fake)+'</code></td><td>'+e(m.real)+'</td></tr>'}).join('')||'<tr><td colspan=3 class=sub>aucune correspondance</td></tr>';}"
"tick();setInterval(tick,1500);"
"</script></body></html>";

static void serve_monitor(sess* s) {
    sbuf body; sb_init(&body);
    const char* ctype;
    if (strncmp(s->target, "/__sanitizer/feed", 17) == 0) { mon_feed(&body); ctype = "application/json"; }
    else { sb_puts(&body, MONITOR_HTML); ctype = "text/html; charset=utf-8"; }
    sbuf h; sb_init(&h);
    sb_printf(&h, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nCache-Control: no-store\r\n"
                  "X-UnderTheBridge: monitor\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", ctype, (unsigned) body.n);
    q_put(&s->out, h.p, h.n);
    q_put(&s->out, body.p, body.n);
    sb_free(&h);
    sb_free(&body);
    s->state = S_FLUSH;
}

static const char* err_type(int status) {
    switch (status) {
        case 400: case 411: case 413: case 431: return "invalid_request_error";
        case 403: return "permission_error";
        case 404: return "not_found_error";
        default:  return "api_error";
    }
}

static const char* reason(int status) {
    switch (status) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 411: return "Length Required";
        case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "Error";
    }
}

/* Réponse d'erreur au format de l'API Messages, puis fermeture. */
static void fail(sess* s, int status, const char* fmt, ...) {
    char msg[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    plog(status >= 500 ? 2 : 1, "[ia#%d] %s %s → %d : %s", s->id, s->method, s->target, status, msg);
    mon_record(s, status);
    up_release(s);
    if (s->head_sent) { s->state = S_FLUSH; return; }   /* flux déjà commencé : on coupe */
    sbuf body; sb_init(&body);
    sb_printf(&body, "{\"type\":\"error\",\"error\":{\"type\":\"%s\",\"message\":\"UnderTheBridge : ", err_type(status));
    json_escape_into(&body, msg, strlen(msg));
    sb_puts(&body, "\"}}");
    sbuf h; sb_init(&h);
    sb_printf(&h, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %u\r\n"
                  "X-UnderTheBridge: sanitizer\r\nConnection: close\r\n\r\n", status, reason(status), (unsigned) body.n);
    q_put(&s->out, h.p, h.n);
    q_put(&s->out, body.p, body.n);
    sb_free(&h);
    sb_free(&body);
    s->state = S_FLUSH;
}

static int hdr_is(const char* line, size_t nl, const char* name) {
    size_t k = strlen(name);
    if (nl < k + 1 || line[k] != ':') return 0;
    for (size_t i = 0; i < k; i++) {
        char a = line[i], b = name[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (a != b) return 0;
    }
    return 1;
}

static const char* hdr_val(const char* line, size_t nl, size_t* vl) {
    const char* c = memchr(line, ':', nl);
    if (!c) { *vl = 0; return line + nl; }
    c++;
    while (c < line + nl && (*c == ' ' || *c == '\t')) c++;
    size_t n = (size_t) (line + nl - c);
    while (n > 0 && (c[n - 1] == ' ' || c[n - 1] == '\t')) n--;
    *vl = n;
    return c;
}

static int ci_contains(const char* h, size_t hn, const char* needle) {
    size_t nn = strlen(needle);
    for (size_t i = 0; i + nn <= hn; i++) {
        size_t k = 0;
        while (k < nn) {
            char a = h[i + k];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != needle[k]) break;
            k++;
        }
        if (k == nn) return 1;
    }
    return 0;
}

static const char* REQ_DROP[] = { "host", "content-length", "transfer-encoding", "connection", "keep-alive",
                                  "proxy-connection", "proxy-authorization", "accept-encoding", "te", "upgrade",
                                  "expect", "trailer", NULL };
static const char* RESP_DROP[] = { "transfer-encoding", "content-length", "connection", "keep-alive", NULL };

static int in_drop(const char* line, size_t nl, const char** list) {
    for (int i = 0; list[i]; i++) if (hdr_is(line, nl, list[i])) return 1;
    return 0;
}

/* En-têtes complets de la requête : préparer l'appel au fournisseur. */
static void on_request_head(sess* s) {
    const char* p = s->in.p;
    size_t hl = s->head_len - 4;
    const char* eol = memchr(p, '\r', hl);
    size_t l0 = eol ? (size_t) (eol - p) : hl;
    /* Ligne de requête : MÉTHODE cible HTTP/1.x */
    const char* sp1 = memchr(p, ' ', l0);
    const char* sp2 = sp1 ? memchr(sp1 + 1, ' ', l0 - (size_t) (sp1 + 1 - p)) : NULL;
    if (!sp1 || !sp2 || (size_t) (sp1 - p) >= sizeof s->method || l0 - (size_t) (sp2 + 1 - p) < 8 ||
        memcmp(sp2 + 1, "HTTP/1.", 7) != 0) {
        snprintf(s->method, sizeof s->method, "?");
        fail(s, 400, "ligne de requête HTTP invalide");
        return;
    }
    memcpy(s->method, p, (size_t) (sp1 - p));
    s->method[sp1 - p] = 0;
    const char* t = sp1 + 1;
    size_t tl = (size_t) (sp2 - t);
    /* Forme absolue (http://hôte/chemin) : on garde le chemin. */
    if (tl > 7 && (memcmp(t, "http://", 7) == 0 || memcmp(t, "https://", 8) == 0)) {
        const char* q = memchr(t + 8, '/', tl - 8);
        if (q) { tl -= (size_t) (q - t); t = q; } else { t = "/"; tl = 1; }
    }
    if (tl >= sizeof s->target) tl = sizeof s->target - 1;
    memcpy(s->target, t, tl);
    s->target[tl] = 0;

    /* Tableau de bord local : servi ici, jamais relayé au fournisseur. */
    if (strcmp(s->method, "GET") == 0 && strncmp(s->target, "/__sanitizer", 12) == 0) { serve_monitor(s); return; }

    int chunked = 0, has_len = 0, expect100 = 0;
    long long clen = 0;
    sbuf fwd; sb_init(&fwd);
    size_t a = l0 + 2;
    while (a < hl) {
        const char* le = memchr(p + a, '\r', hl - a);
        size_t ll = le ? (size_t) (le - (p + a)) : hl - a;
        const char* line = p + a;
        size_t vl;
        const char* v = hdr_val(line, ll, &vl);
        if (hdr_is(line, ll, "content-length")) { has_len = 1; clen = atoll(v); }
        else if (hdr_is(line, ll, "transfer-encoding") && ci_contains(v, vl, "chunked")) chunked = 1;
        else if (hdr_is(line, ll, "expect") && ci_contains(v, vl, "100-continue")) expect100 = 1;
        else if (hdr_is(line, ll, "content-type") && ci_contains(v, vl, "json")) s->ctype_json = 1;
        if (ll > 0 && !in_drop(line, ll, REQ_DROP)) { sb_put(&fwd, line, ll); sb_puts(&fwd, "\r\n"); }
        a += ll + 2;
    }
    if (chunked) { sb_free(&fwd); fail(s, 411, "corps de requête « chunked » non pris en charge : Content-Length requis"); return; }
    if (clen < 0 || (size_t) clen > G.max_body) {
        sb_free(&fwd);
        fail(s, 413, "corps de requête trop gros (%lld octets, limite %u Mo)", clen, (unsigned) (G.max_body >> 20));
        return;
    }
    (void) has_len;
    s->clen = (size_t) clen;
    if (expect100) q_put(&s->out, "HTTP/1.1 100 Continue\r\n\r\n", 25);
    /* Début de la requête amont ; le corps est ajouté une fois pseudonymisé.
     * En mode OpenAI, le chemin client (/v1/messages) est remplacé par
     * /v1/chat/completions, quel que soit ce que Claude Code a envoyé. */
    s->openai = G.format;
    const char* path = s->openai ? "/v1/chat/completions" : s->target;
    sb_reset(&s->upreq);
    sb_printf(&s->upreq, "%s %s%s HTTP/1.1\r\nHost: %s\r\n", s->method, G.base, path, G.hosthdr);
    sb_put(&s->upreq, fwd.p ? fwd.p : "", fwd.n);
    sb_free(&fwd);
    s->state = S_BODY;
}

static void start_upstream(sess* s);

/* Corps complet : pseudonymiser, puis partir vers le fournisseur. */
static void on_request_body(sess* s) {
    const char* body = s->in.p + s->head_len;
    size_t n = s->clen;
    sbuf clean; sb_init(&clean);
    memset(&s->st, 0, sizeof s->st);
    if (n > 0) {
        size_t i = 0;
        while (i < n && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n')) i++;
        int looks_json = i < n && (body[i] == '{' || body[i] == '[');
        if (s->ctype_json || looks_json) {
            if (san_pseudo_json(body, n, &clean, &s->st) != 0) {
                sb_free(&clean);
                fail(s, 400, "corps JSON illisible : requête bloquée, rien n'a été envoyé au fournisseur");
                return;
            }
        } else {
            san_pseudo_text(body, n, &clean, &s->st);
        }
    }
    if (G.strict && s->st.secrets > 0) {
        sb_free(&clean);
        fail(s, 403, "%d secret(s) détecté(s) (mot de passe, clé, jeton…) : requête bloquée en mode strict, rien "
                     "n'a été envoyé. Retirez le secret du contexte ou désactivez sanitizer_strict.", s->st.secrets);
        return;
    }
    /* Mode OpenAI : traduire le corps pseudonymisé (Anthropic) en Chat Completions. */
    sbuf xlated; sb_init(&xlated);
    const char* bodyp = clean.p ? clean.p : "";
    size_t bodyn = clean.n;
    if (s->openai && clean.n > 0) {
        if (san_tr_request(clean.p, clean.n, &xlated) != 0) {
            sb_free(&clean); sb_free(&xlated);
            fail(s, 400, "traduction Anthropic→OpenAI impossible (corps inattendu) : requête bloquée");
            return;
        }
        bodyp = xlated.p ? xlated.p : "";
        bodyn = xlated.n;
    }
    if (n > 0 || strcmp(s->method, "POST") == 0 || strcmp(s->method, "PUT") == 0 || strcmp(s->method, "PATCH") == 0)
        sb_printf(&s->upreq, "Content-Length: %u\r\n", (unsigned) bodyn);
    sb_puts(&s->upreq, "Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    sb_put(&s->upreq, bodyp, bodyn);
    s->sent_bytes = bodyn;
    sb_free(&clean);
    sb_free(&xlated);
    sb_free(&s->in);
    plog(0, "[ia#%d] %s %s : %u octets, remplacés : %d terme(s), %d IP, %d e-mail(s), %d secret(s)", s->id, s->method,
         s->target, (unsigned) s->sent_bytes, s->st.terms, s->st.ips, s->st.emails, s->st.secrets);
    start_upstream(s);
}

static void start_upstream(sess* s) {
    /* Fournisseur local : connexion directe par la boucle locale de l'hôte. */
    if (G.local) {
        sp_sock u = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (u == SP_BAD) { fail(s, 502, "socket() vers le fournisseur local impossible"); return; }
        sp_nonblock(u);
        int one = 1;
        setsockopt(u, IPPROTO_TCP, TCP_NODELAY, (const char*) &one, sizeof one);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((unsigned short) G.port);
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        s->ufd = u;
        s->tlast = g_now;
        connect(u, (struct sockaddr*) &sa, sizeof sa);   /* non bloquant : complété plus tard */
        s->state = S_CONNECT;
        return;
    }
    if (brl_ip() == 0) { fail(s, 503, "pas encore d'adresse IP sur l'interface du bridge (DHCP en cours ?)"); return; }
    struct in_addr lit;
    if (inet_pton(AF_INET, G.host, &lit) == 1) {
        s->tcp = brl_tcp_connect(ntohl(lit.s_addr), G.port);
        if (s->tcp < 0) { fail(s, 502, "connexion vers %s impossible (pile saturée ?)", G.hosthdr); return; }
        s->tlast = g_now;
        s->state = S_CONNECT;
        return;
    }
    s->dns = brl_dns_query(G.host);
    s->tlast = g_now;
    s->state = S_DNS;
}

/* Réessaie la connexion au fournisseur (réseau d'entreprise instable). 1 si un
 * nouvel essai est lancé, 0 si le quota est épuisé (l'appelant doit échouer). */
static int upstream_retry(sess* s) {
    if (s->up_tries >= 5) return 0;
    s->up_tries++;
    plog(1, "[ia#%d] connexion à %s : nouvel essai %d/5", s->id, G.hosthdr, s->up_tries);
    if (s->tcp >= 0) { brl_tcp_release(s->tcp); s->tcp = -1; }
    if (s->ufd != SP_BAD) { sp_close(s->ufd); s->ufd = SP_BAD; }
    if (s->dns >= 0) { brl_dns_free(s->dns); s->dns = -1; }
    s->tlast = g_now;
    start_upstream(s);
    return 1;
}

/* ── Réponse du fournisseur ──────────────────────────── */

static void emit_head(sess* s, int with_len, size_t len) {
    sbuf h; sb_init(&h);
    sb_printf(&h, "HTTP/1.1 %s\r\n", s->status_line);
    sb_put(&h, s->resp_head.p ? s->resp_head.p : "", s->resp_head.n);
    if (with_len) sb_printf(&h, "Content-Length: %u\r\n", (unsigned) len);
    sb_puts(&h, "X-UnderTheBridge: sanitizer\r\nConnection: close\r\n\r\n");
    q_put(&s->out, h.p, h.n);
    sb_free(&h);
    s->head_sent = 1;
}

static void finish_response(sess* s) {
    if (s->sse) {
        sbuf t; sb_init(&t);
        if (s->otr) {                       /* vider le traducteur de flux puis le restaurateur */
            sbuf anth; sb_init(&anth);
            san_otr_finish(s->otr, &anth);
            san_sse_feed(s->ssep, anth.p ? anth.p : "", anth.n, &t);
            sb_free(&anth);
        }
        san_sse_finish(s->ssep, &t);
        q_put(&s->out, t.p ? t.p : "", t.n);
        sb_free(&t);
    } else {
        sbuf t; sb_init(&t);
        sbuf trad; sb_init(&trad);
        if (s->encoded) {
            sb_put(&t, s->body.p ? s->body.p : "", s->body.n);
        } else {
            const char* aj = s->body.p ? s->body.p : "";
            size_t ajn = s->body.n;
            /* Mode OpenAI : réponse Chat Completions → objet message Anthropic. */
            if (s->openai && san_tr_response(aj, ajn, &trad) == 0) { aj = trad.p; ajn = trad.n; }
            if (!s->json || san_restore_json(aj, ajn, &t) != 0)
                san_restore_text(aj, ajn, &t, 0);
        }
        emit_head(s, 1, t.n);
        q_put(&s->out, t.p ? t.p : "", t.n);
        sb_free(&trad);
        sb_free(&t);
    }
    int64_t ms = g_now - s->t0;
    plog(1, "[ia#%d] %s %s → %d%s en %lld,%01lld s (%u octets envoyés ; remplacés : %d terme(s), %d IP, %d e-mail(s), %d secret(s))",
         s->id, s->method, s->target, s->status, s->sse ? " (flux)" : "", (long long) (ms / 1000), (long long) ((ms % 1000) / 100),
         (unsigned) s->sent_bytes, s->st.terms, s->st.ips, s->st.emails, s->st.secrets);
    mon_record(s, s->status);
    up_release(s);
    s->state = S_FLUSH;
}

static void body_piece(sess* s, const char* p, size_t n) {
    if (n == 0) return;
    if (s->sse) {
        /* Mode OpenAI : d'abord flux OpenAI → flux Anthropic, puis restauration. */
        sbuf anth; sb_init(&anth);
        if (s->otr) san_otr_feed(s->otr, p, n, &anth); else sb_put(&anth, p, n);
        sbuf t; sb_init(&t);
        san_sse_feed(s->ssep, anth.p ? anth.p : "", anth.n, &t);
        q_put(&s->out, t.p ? t.p : "", t.n);
        sb_free(&t);
        sb_free(&anth);
    } else {
        sb_put(&s->body, p, n);
    }
}

/* Analyse ce qui est arrivé du fournisseur (en clair). */
static void resp_process(sess* s) {
    while (!s->head_done) {
        char* e = NULL;
        for (size_t i = 0; i + 3 < s->rx.n; i++)
            if (s->rx.p[i] == '\r' && memcmp(s->rx.p + i, "\r\n\r\n", 4) == 0) { e = s->rx.p + i; break; }
        if (!e) {
            if (s->rx.n > 65536) fail(s, 502, "en-têtes de réponse du fournisseur trop longs");
            return;
        }
        size_t hl = (size_t) (e - s->rx.p);
        const char* p = s->rx.p;
        const char* eol = memchr(p, '\r', hl);
        size_t l0 = eol ? (size_t) (eol - p) : hl;
        if (l0 < 12 || memcmp(p, "HTTP/1.", 7) != 0) { fail(s, 502, "réponse non HTTP du fournisseur"); return; }
        s->status = atoi(p + 9);
        size_t sl = l0 - 9;
        if (sl >= sizeof s->status_line) sl = sizeof s->status_line - 1;
        memcpy(s->status_line, p + 9, sl);
        s->status_line[sl] = 0;
        if (s->status >= 100 && s->status < 200) { sb_drop(&s->rx, hl + 4); continue; }
        sb_reset(&s->resp_head);
        s->resp_clen = -1;
        size_t a = l0 + 2;
        while (a < hl) {
            const char* le = memchr(p + a, '\r', hl - a);
            size_t ll = le ? (size_t) (le - (p + a)) : hl - a;
            const char* line = p + a;
            size_t vl;
            const char* v = hdr_val(line, ll, &vl);
            if (hdr_is(line, ll, "transfer-encoding") && ci_contains(v, vl, "chunked")) s->chunked = 1;
            else if (hdr_is(line, ll, "content-length")) s->resp_clen = atoll(v);
            else if (hdr_is(line, ll, "content-type")) {
                if (ci_contains(v, vl, "text/event-stream")) s->sse = 1;
                if (ci_contains(v, vl, "json")) s->json = 1;
            } else if (hdr_is(line, ll, "content-encoding") && !ci_contains(v, vl, "identity")) s->encoded = 1;
            if (ll > 0 && !in_drop(line, ll, RESP_DROP)) { sb_put(&s->resp_head, line, ll); sb_puts(&s->resp_head, "\r\n"); }
            a += ll + 2;
        }
        sb_drop(&s->rx, hl + 4);
        s->head_done = 1;
        if (s->encoded) {
            plog(2, "[ia#%d] réponse compressée malgré Accept-Encoding: identity : transmise sans restauration", s->id);
            s->sse = 0;
        }
        s->nobody = strcmp(s->method, "HEAD") == 0 || s->status == 204 || s->status == 304;
        if (s->sse) {
            s->ssep = san_sse_new();
            if (s->openai) s->otr = san_otr_new(NULL);   /* flux OpenAI → flux Anthropic */
            emit_head(s, 0, 0);
        }
        if (s->nobody || (!s->chunked && s->resp_clen == 0)) { s->body_done = 1; finish_response(s); return; }
    }
    /* Corps */
    size_t off = 0;
    if (s->chunked) {
        while (off < s->rx.n && !s->body_done) {
            const char* p = s->rx.p + off;
            size_t av = s->rx.n - off;
            if (s->ch_state == 0 || s->ch_state == 3) {
                const char* le = NULL;
                for (size_t i = 0; i + 1 < av; i++) if (p[i] == '\r' && p[i + 1] == '\n') { le = p + i; break; }
                if (!le) { if (av > 4096) { fail(s, 502, "encodage chunked invalide"); return; } break; }
                size_t ll = (size_t) (le - p);
                off += ll + 2;
                if (s->ch_state == 3) { if (ll == 0) s->body_done = 1; continue; }
                long long sz = 0;
                size_t i = 0;
                for (; i < ll; i++) {
                    char c = p[i];
                    int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
                    if (v < 0) break;
                    sz = sz * 16 + v;
                }
                if (i == 0) { fail(s, 502, "taille de bloc chunked invalide"); return; }
                if (sz == 0) s->ch_state = 3;
                else { s->ch_rem = sz; s->ch_state = 1; }
            } else if (s->ch_state == 1) {
                size_t take = av < (size_t) s->ch_rem ? av : (size_t) s->ch_rem;
                body_piece(s, p, take);
                off += take;
                s->ch_rem -= (long long) take;
                if (s->ch_rem == 0) s->ch_state = 2;
            } else {
                if (av < 2) break;
                off += 2;
                s->ch_state = 0;
            }
        }
    } else {
        size_t take = s->rx.n;
        if (s->resp_clen >= 0 && (long long) take > s->resp_clen - s->resp_got) take = (size_t) (s->resp_clen - s->resp_got);
        body_piece(s, s->rx.p, take);
        s->resp_got += (long long) take;
        off = s->rx.n;
        if (s->resp_clen >= 0 && s->resp_got >= s->resp_clen) s->body_done = 1;
    }
    sb_drop(&s->rx, off);
    if (s->body_done) finish_response(s);
}

/* Le fournisseur a fermé (ou la connexion a sauté). */
static void on_upstream_closed(sess* s, const char* why) {
    if (s->state != S_EXCHANGE) return;
    if (!s->head_done) { fail(s, 502, "le fournisseur a fermé la connexion sans répondre (%s)", why); return; }
    if (!s->body_done) {
        int delimited_by_close = !s->chunked && s->resp_clen < 0;
        if (!delimited_by_close && !s->sse) { fail(s, 502, "réponse du fournisseur tronquée (%s)", why); return; }
        if (!delimited_by_close) plog(2, "[ia#%d] flux interrompu par le fournisseur (%s)", s->id, why);
        s->body_done = 1;
    }
    finish_response(s);
}

/* ── Côté réseau (lwIP + TLS) ────────────────────────── */

static void net_push(sess* s) {
    if (s->tls) {
        uint8_t buf[16384];
        int n;
        while ((n = san_tls_take_out(s->tls, buf, sizeof buf)) > 0) q_put(&s->net_out, buf, (size_t) n);
    }
    while (q_len(&s->net_out) > 0) {
        int room = brl_tcp_write_room(s->tcp);
        if (room <= 0) break;
        size_t n = q_len(&s->net_out);
        if (n > (size_t) room) n = (size_t) room;
        int w = brl_tcp_write(s->tcp, (const uint8_t*) q_ptr(&s->net_out), (int) n);
        if (w <= 0) break;
        q_consume(&s->net_out, (size_t) w);
        s->tlast = g_now;
    }
}

static void tls_send_request(sess* s) {
    while (s->upreq_off < s->upreq.n) {
        size_t n = s->upreq.n - s->upreq_off;
        if (n > 65536) n = 65536;
        int w = san_tls_write(s->tls, (const uint8_t*) s->upreq.p + s->upreq_off, (int) n);
        if (w < 0) { fail(s, 502, "%s", san_tls_error(s->tls)); return; }
        if (w == 0) break;
        s->upreq_off += (size_t) w;
    }
}

/* Connexion non bloquante terminée ? 1 ok, 0 en cours, -1 échec. */
static int host_connect_status(sp_sock fd) {
    fd_set wf, ef;
    FD_ZERO(&wf); FD_ZERO(&ef);
    FD_SET(fd, &wf); FD_SET(fd, &ef);
    struct timeval tv = { 0, 0 };
    if (select((int) fd + 1, NULL, &wf, &ef, &tv) <= 0) return 0;
    int err = 0;
    socklen_t l = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, (char*) &err, &l);
    if (FD_ISSET(fd, &ef) || err != 0) return -1;
    return FD_ISSET(fd, &wf) ? 1 : 0;
}

/* Transport vers un fournisseur local (HTTP en clair sur la boucle hôte). */
static void net_step_local(sess* s) {
    char buf[65536];
    while (q_len(&s->out) < (8u << 20)) {
        int n = (int) recv(s->ufd, buf, sizeof buf, 0);
        if (n > 0) { s->tlast = g_now; sb_put(&s->rx, buf, (size_t) n); continue; }
        if (n == 0) { s->up_closed = 1; break; }
        break;                                   /* EWOULDBLOCK ou erreur */
    }
    if (s->state == S_EXCHANGE && s->rx.n > 0) resp_process(s);
    if (s->state != S_EXCHANGE) return;
    while (q_len(&s->net_out) > 0) {
        size_t n = q_len(&s->net_out);
        if (n > 65536) n = 65536;
        int w = (int) send(s->ufd, q_ptr(&s->net_out), (int) n, 0);
        if (w <= 0) break;
        q_consume(&s->net_out, (size_t) w);
        s->tlast = g_now;
    }
    if (s->up_closed && (s->rx.n == 0 || !s->head_done) && q_len(&s->out) < (8u << 20))
        on_upstream_closed(s, "fin de connexion");
}

static void net_step(sess* s) {
    uint8_t buf[65536];
    /* Lecture lwIP, sauf si le client ne suit pas (contre-pression). */
    while (q_len(&s->out) < (8u << 20) && brl_tcp_readable(s->tcp) > 0) {
        int n = brl_tcp_read(s->tcp, buf, sizeof buf);
        if (n <= 0) break;
        s->tlast = g_now;
        if (s->tls) san_tls_feed(s->tls, buf, n);
        else { sb_put(&s->rx, (const char*) buf, (size_t) n); }
    }
    if (s->tls) {
        if (s->state == S_TLS) {
            int r = san_tls_handshake(s->tls);
            if (r < 0) { fail(s, 502, "%s", san_tls_error(s->tls)); return; }
            if (r == 1) {
                plog(0, "[ia#%d] TLS établi avec %s (%s)", s->id, G.hosthdr, san_tls_info(s->tls));
                s->state = S_EXCHANGE;
            }
        }
        if (s->state == S_EXCHANGE) {
            tls_send_request(s);
            if (s->state != S_EXCHANGE) return;
            int n = 0;
            while (q_len(&s->out) < (8u << 20) && (n = san_tls_read(s->tls, buf, sizeof buf)) > 0)
                sb_put(&s->rx, (const char*) buf, (size_t) n);
            if (n < 0) s->up_closed = 1;
        }
    }
    if (s->state == S_EXCHANGE && s->rx.n > 0) resp_process(s);
    if (s->state != S_EXCHANGE && s->state != S_TLS) return;
    net_push(s);
    /* Fin de connexion côté fournisseur */
    if (brl_tcp_eof(s->tcp) && brl_tcp_readable(s->tcp) == 0) s->up_closed = 1;
    if (s->up_closed && s->state == S_EXCHANGE && (s->rx.n == 0 || !s->head_done) && q_len(&s->out) < (8u << 20)) {
        int e = brl_tcp_error(s->tcp);
        on_upstream_closed(s, e == BRL_ERR_RESET ? "connexion réinitialisée" : e == BRL_ERR_TIMEOUT ? "délai dépassé" : "fin de connexion");
    } else if (s->state == S_TLS && brl_tcp_state(s->tcp) == BRL_TCP_CLOSED) {
        fail(s, 502, "connexion fermée pendant la négociation TLS avec %s", G.hosthdr);
    }
}

/* ── Côté client (sockets de l'hôte) ─────────────────── */

static int client_read(sess* s) {
    char buf[65536];
    for (int k = 0; k < 64; k++) {
        int n = (int) recv(s->fd, buf, sizeof buf, 0);
        if (n > 0) {
            s->tlast = g_now;
            if (s->state <= S_BODY) {
                sb_put(&s->in, buf, (size_t) n);
                if (s->state == S_BODY && s->in.n >= s->head_len + s->clen) return 0;
                if (s->in.n > G.max_body + 65536) return 0;
            }
            continue;
        }
        if (n == 0) return -1;
        return SP_WOULDBLOCK() ? 0 : -1;
    }
    return 0;
}

static int client_flush(sess* s) {
    for (int k = 0; k < 64 && q_len(&s->out) > 0; k++) {
        size_t n = q_len(&s->out);
        if (n > (1u << 20)) n = 1u << 20;
        int w = (int) send(s->fd, q_ptr(&s->out), (int) n, 0);
        if (w > 0) { q_consume(&s->out, (size_t) w); s->tlast = g_now; continue; }
        if (w < 0 && !SP_WOULDBLOCK()) return -1;
        break;
    }
    return 0;
}

static void sess_step(sess* s) {
    if (s->state < S_FLUSH && client_read(s) < 0) {
        if (s->state >= S_DNS) plog(1, "[ia#%d] requête %s %s abandonnée par le client", s->id, s->method, s->target);
        s->state = S_DONE;
        return;
    }
    if (s->state == S_HEAD) {
        for (size_t i = 0; i + 3 < s->in.n; i++) {
            if (s->in.p[i] == '\r' && memcmp(s->in.p + i, "\r\n\r\n", 4) == 0) { s->head_len = i + 4; break; }
        }
        if (s->head_len) on_request_head(s);
        else if (s->in.n > 65536) { snprintf(s->method, sizeof s->method, "?"); fail(s, 431, "en-têtes de requête trop longs"); }
        else if (g_now - s->t0 > 30000) { s->state = S_DONE; return; }
    }
    if (s->state == S_BODY && s->in.n >= s->head_len + s->clen) on_request_body(s);
    if (s->state == S_DNS) {
        uint32_t ip = 0;
        int r = brl_dns_result(s->dns, &ip);
        if (r == 1) {
            brl_dns_free(s->dns);
            s->dns = -1;
            s->tcp = brl_tcp_connect(ip, G.port);
            if (s->tcp < 0) fail(s, 502, "connexion vers %s impossible (pile saturée ?)", G.hosthdr);
            else { s->tlast = g_now; s->state = S_CONNECT; }
        } else if (r < 0 || g_now - s->tlast > 15000) {
            fail(s, 504, "résolution DNS de %s échouée sur l'interface du bridge", G.host);
        }
    }
    if (s->state == S_CONNECT && G.local) {
        int cs = host_connect_status(s->ufd);
        if (cs == 1) {
            s->tlast = g_now;
            plog(0, "[ia#%d] connecté au fournisseur local %s", s->id, G.hosthdr);
            q_put(&s->net_out, s->upreq.p, s->upreq.n);
            s->state = S_EXCHANGE;
        } else if (cs < 0) {
            fail(s, 502, "connexion au fournisseur local %s refusée (llama-server / Ollama démarré ?)", G.hosthdr);
        } else if (g_now - s->tlast > 10000) {
            fail(s, 504, "connexion au fournisseur local %s expirée", G.hosthdr);
        }
    } else if (s->state == S_CONNECT) {
        int st = brl_tcp_state(s->tcp);
        if (st == BRL_TCP_OPEN) {
            s->tlast = g_now;
            if (G.https) {
                char err[256] = "";
                s->tls = san_tls_new(G.host, err, sizeof err);
                if (!s->tls) fail(s, 502, "%s", err);
                else s->state = S_TLS;
            } else {
                q_put(&s->net_out, s->upreq.p, s->upreq.n);
                s->state = S_EXCHANGE;
            }
        } else if (st == BRL_TCP_CLOSED) {
            /* Réseau d'entreprise : la pile lwIP contourne l'agent de steering
             * (Netskope…), les connexions directes passent de façon intermittente.
             * On réessaie sur timeout, comme le ferait un vrai client. */
            int e = brl_tcp_error(s->tcp);
            if (e == BRL_ERR_TIMEOUT && upstream_retry(s)) return;
            fail(s, e == BRL_ERR_TIMEOUT ? 504 : 502, "connexion à %s %s (après %d tentative(s))", G.hosthdr,
                 e == BRL_ERR_REFUSED ? "refusée" : e == BRL_ERR_TIMEOUT ? "expirée" : "échouée", s->up_tries + 1);
        } else if (g_now - s->tlast > 5000) {
            /* SYN sans réponse depuis 5 s : on n'attend pas le long timeout lwIP. */
            if (upstream_retry(s)) return;
            fail(s, 504, "connexion à %s expirée (après %d tentatives)", G.hosthdr, s->up_tries + 1);
        }
    }
    if (s->state == S_TLS || s->state == S_EXCHANGE) {
        if (G.local) net_step_local(s); else net_step(s);
        if ((s->state == S_TLS || s->state == S_EXCHANGE) && g_now - s->tlast > 600000)
            fail(s, 504, "aucune donnée du fournisseur depuis 10 minutes");
    }
    if (client_flush(s) < 0) { s->state = S_DONE; return; }
    if (s->state == S_FLUSH && q_len(&s->out) == 0) {
#ifdef _WIN32
        shutdown(s->fd, SD_SEND);
#else
        shutdown(s->fd, SHUT_WR);
#endif
        s->state = S_DONE;
    }
    if (s->state == S_FLUSH && g_now - s->tlast > 60000) s->state = S_DONE;
}

/* ── API ─────────────────────────────────────────────── */

int san_proxy_start(const san_config* c, char* err, int errlen) {
    memset(&G, 0, sizeof G);
    memset(g_mon, 0, sizeof g_mon); g_mon_head = g_mon_count = 0; memset(&g_tot, 0, sizeof g_tot);
    G.lfd = SP_BAD;
    for (int i = 0; i < SP_MAX; i++) { memset(&g_s[i], 0, sizeof g_s[i]); g_s[i].fd = SP_BAD; g_s[i].tcp = g_s[i].dns = -1; }
    if (parse_upstream(c->upstream, err, errlen) != 0) return -1;
    G.strict = c->strict;
    G.format = c->openai;
    G.max_body = (size_t) (c->max_body_mb > 0 ? c->max_body_mb : 64) << 20;
    G.next_id = 1;
    san_core_init(c->detect);
    san_core_set_audit(audit_cb);
    if (c->rules && *c->rules) {
        int n = san_core_load_rules(c->rules, err, errlen);
        if (n < 0) return -1;
    }
    if (c->audit_path && *c->audit_path) {
        G.audit = fopen(c->audit_path, "a");
        if (!G.audit) { snprintf(err, (size_t) errlen, "journal d'audit impossible à ouvrir : %s", c->audit_path); return -1; }
    }
    if (G.https && san_tls_global_init(c->tls_verify, c->ca_file, err, errlen) != 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short) c->listen_port);
    if (inet_pton(AF_INET, c->listen_host, &sa.sin_addr) != 1) {
        snprintf(err, (size_t) errlen, "adresse d'écoute invalide : %s", c->listen_host);
        return -1;
    }
    sp_sock s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == SP_BAD) { snprintf(err, (size_t) errlen, "socket() impossible"); return -1; }
    int one = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*) &one, sizeof one);
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
    if (bind(s, (struct sockaddr*) &sa, sizeof sa) != 0 || listen(s, 64) != 0) {
        sp_close(s);
        snprintf(err, (size_t) errlen, "impossible d'écouter sur %s:%d (port déjà pris ?)", c->listen_host, c->listen_port);
        return -1;
    }
    sp_nonblock(s);
    G.lfd = s;
    G.started = 1;
    const char* det = c->detect == SAN_DET_ALL ? "ip, e-mail, secret" : "";
    char detbuf[64] = "";
    if (c->detect != SAN_DET_ALL) {
        if (c->detect & SAN_DET_IP) strcat(detbuf, "ip ");
        if (c->detect & SAN_DET_EMAIL) strcat(detbuf, "e-mail ");
        if (c->detect & SAN_DET_SECRET) strcat(detbuf, "secret");
        det = detbuf[0] ? detbuf : "aucun";
    }
    plog(1, "pseudonymisation IA en écoute sur %s:%d → %s://%s%s [%s] (%d terme(s) au dictionnaire ; détecteurs : %s%s)",
         c->listen_host, c->listen_port, G.https ? "https" : "http", G.hosthdr, G.base,
         G.format ? (G.local ? "format OpenAI local, traduction active" : "format OpenAI, traduction active")
                  : (G.local ? "format Anthropic, fournisseur local" : "format Anthropic"), san_core_term_count(), det,
         G.strict ? " ; mode strict" : "");
    if (G.https && !c->tls_verify) plog(2, "pseudonymisation IA : vérification des certificats TLS DÉSACTIVÉE");
    return 0;
}

void san_proxy_poll(int64_t now_ms) {
    if (!G.started) return;
    g_now = now_ms;
    for (int k = 0; k < 16; k++) {
        sp_sock c = accept(G.lfd, NULL, NULL);
        if (c == SP_BAD) break;
        int slot = -1;
        for (int i = 0; i < SP_MAX; i++) if (!g_s[i].used) { slot = i; break; }
        if (slot < 0) { sp_close(c); plog(2, "pseudonymisation IA : trop de requêtes simultanées, connexion refusée"); continue; }
        sp_nonblock(c);
        int one = 1;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*) &one, sizeof one);
        sess* s = &g_s[slot];
        memset(s, 0, sizeof *s);
        s->used = 1;
        s->id = G.next_id++;
        s->fd = c;
        s->tcp = s->dns = -1;
    s->ufd = SP_BAD;
        s->t0 = s->tlast = now_ms;
        snprintf(s->method, sizeof s->method, "?");
        s->state = S_HEAD;
    }
    for (int i = 0; i < SP_MAX; i++) {
        sess* s = &g_s[i];
        if (!s->used) continue;
        sess_step(s);
        if (s->state == S_DONE) sess_free(s);
    }
}

/* Vrai s'il reste du travail faisable tout de suite. Ce qui attend un
 * événement extérieur n'en fait pas partie : client qui ne lit pas
 * (san_proxy_wfds le fait surveiller par select), réponse DNS, SYN-ACK
 * ou message TLS du fournisseur (ils arrivent par la capture, relevée à
 * chaque tour). Sinon la boucle tourne à vide, un cœur à 100 %. */
int san_proxy_busy(void) {
    if (!G.started) return 0;
    for (int i = 0; i < SP_MAX; i++) {
        sess* s = &g_s[i];
        if (!s->used || s->tcp < 0) continue;
        if (s->state != S_TLS && s->state != S_EXCHANGE) continue;
        if (q_len(&s->net_out) > 0 && brl_tcp_write_room(s->tcp) > 0) return 1;
        if (s->tls && san_tls_pending_out(s->tls) > 0 && brl_tcp_write_room(s->tcp) > 0) return 1;
        if (q_len(&s->out) < (8u << 20) && brl_tcp_readable(s->tcp) > 0) return 1;
    }
    return 0;
}

int san_proxy_fds(int64_t* out, int max) {
    if (!G.started || max <= 0) return 0;
    int n = 0;
    out[n++] = (int64_t) G.lfd;
    /* Pas les sessions qui ne lisent plus le client (S_FLUSH) : une socket
     * en fin de flux resterait lisible et select() ne dormirait jamais. */
    for (int i = 0; i < SP_MAX && n < max; i++) {
        sess* s = &g_s[i];
        if (!s->used) continue;
        if (s->fd != SP_BAD && s->state < S_FLUSH) out[n++] = (int64_t) s->fd;
        /* Fournisseur local : réveiller la boucle quand il a des octets à lire. */
        if (n < max && s->ufd != SP_BAD && s->state == S_EXCHANGE) out[n++] = (int64_t) s->ufd;
    }
    return n;
}

/* Sockets à surveiller en écriture : réponse client en attente, ou connexion
 * locale en cours d'établissement / avec requête à pousser. */
int san_proxy_wfds(int64_t* out, int max) {
    if (!G.started) return 0;
    int n = 0;
    for (int i = 0; i < SP_MAX && n < max; i++) {
        sess* s = &g_s[i];
        if (!s->used) continue;
        if (s->fd != SP_BAD && q_len(&s->out) > 0) out[n++] = (int64_t) s->fd;
        if (n < max && s->ufd != SP_BAD && (s->state == S_CONNECT || q_len(&s->net_out) > 0)) out[n++] = (int64_t) s->ufd;
    }
    return n;
}

int san_proxy_sessions(void) {
    int n = 0;
    for (int i = 0; i < SP_MAX; i++) if (g_s[i].used) n++;
    return n;
}

void san_proxy_stop(void) {
    if (!G.started) return;
    for (int i = 0; i < SP_MAX; i++) if (g_s[i].used) sess_free(&g_s[i]);
    sp_close(G.lfd);
    G.lfd = SP_BAD;
    if (G.audit) fclose(G.audit);
    G.audit = NULL;
    G.started = 0;
}
