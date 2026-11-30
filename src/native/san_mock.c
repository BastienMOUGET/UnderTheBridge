/* san_mock.c — faux fournisseur d'IA pour l'auto-test (--selftest).
 *
 * Serveur HTTP minimal sur la pile lwIP (joignable par la boucle locale
 * de la pile, 10.255.0.1:8080). Il renvoie ce qu'il a reçu, ce qui permet
 * de vérifier des deux côtés :
 *
 *   /mock/echo-b64   corps reçu en base64 (texte/plain) : la restauration
 *                    ne s'applique pas, on voit ce que le fournisseur a vu ;
 *   /mock/headers    idem pour les en-têtes ;
 *   /mock/echo-json  corps reçu dans une réponse Messages (JSON) ;
 *   /mock/echo-sse   corps reçu en flux SSE découpé (text_delta de 3 octets,
 *                    puis input_json_delta de 5 octets), en chunked.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwip/tcp.h"
#include "san_core.h"
#include "san_proxy.h"

typedef struct {
    sbuf   req;
    sbuf   resp;
    size_t sent;
    int    responded;
} mock_conn;

static void b64(sbuf* out, const char* s, size_t n) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t) (unsigned char) s[i] << 16;
        if (i + 1 < n) v |= (uint32_t) (unsigned char) s[i + 1] << 8;
        if (i + 2 < n) v |= (uint32_t) (unsigned char) s[i + 2];
        sb_putc(out, T[(v >> 18) & 63]);
        sb_putc(out, T[(v >> 12) & 63]);
        sb_putc(out, i + 1 < n ? T[(v >> 6) & 63] : '=');
        sb_putc(out, i + 2 < n ? T[v & 63] : '=');
    }
}

static void sse_event(sbuf* sse, const char* name, const char* data) {
    sb_printf(sse, "event: %s\ndata: %s\n\n", name, data);
}

static void sse_delta(sbuf* sse, int index, const char* type, const char* field, const char* s, size_t n) {
    sb_printf(sse, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"%s\",\"%s\":\"",
              index, type, field);
    json_escape_into(sse, s, n);
    sb_puts(sse, "\"}}\n\n");
}

/* Longueur d'un fragment de `want` octets environ, sans couper un caractère
 * UTF-8 (l'API ne coupe jamais au milieu d'un caractère). */
static size_t utf8_piece(const char* s, size_t avail, size_t want) {
    size_t k = avail < want ? avail : want;
    while (k < avail && ((unsigned char) s[k] & 0xC0) == 0x80) k++;
    return k;
}

/* Dernière valeur de "content":"…" du corps (le message user, en OpenAI). */
static void last_content(const char* body, size_t bl, sbuf* out) {
    const char* key = "\"content\":\"";
    size_t kl = strlen(key);
    const char* best = NULL;
    for (size_t i = 0; i + kl <= bl; i++) if (memcmp(body + i, key, kl) == 0) best = body + i + kl;
    if (!best) return;
    const char* e = best;
    const char* end = body + bl;
    while (e < end && *e != '"') { if (*e == '\\' && e + 1 < end) e++; e++; }
    json_unescape_into(out, best, (size_t) (e - best));
}

static void build_response(mock_conn* m, const char* path, const char* head, size_t hl, const char* body, size_t bl) {
    sbuf b; sb_init(&b);
    /* Faux fournisseur OpenAI : /v1/chat/completions, renvoie le message user. */
    if (strncmp(path, "/v1/chat/completions", 20) == 0) {
        sbuf echo; sb_init(&echo);
        last_content(body, bl, &echo);
        int stream = 0;
        for (size_t i = 0; i + 13 <= bl; i++) if (memcmp(body + i, "\"stream\":true", 13) == 0) { stream = 1; break; }
        if (!stream) {
            sb_puts(&b, "{\"id\":\"chatcmpl-mock\",\"object\":\"chat.completion\",\"model\":\"mock-openai\",\"choices\":[{\"index\":0,"
                        "\"message\":{\"role\":\"assistant\",\"content\":\"");
            json_escape_into(&b, echo.p ? echo.p : "", echo.n);
            sb_puts(&b, "\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}");
            sb_printf(&m->resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %u\r\n\r\n", (unsigned) b.n);
            sb_put(&m->resp, b.p, b.n);
        } else {
            /* Flux OpenAI : rôle, puis le contenu en fragments de 4 octets, puis finish + [DONE]. */
            sb_puts(&b, "data: {\"id\":\"chatcmpl-mock\",\"model\":\"mock-openai\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n");
            const char* e = echo.p ? echo.p : "";
            size_t en = echo.n;
            for (size_t i = 0, k; i < en; i += k) {
                k = utf8_piece(e + i, en - i, 4);
                sb_puts(&b, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"");
                json_escape_into(&b, e + i, k);
                sb_puts(&b, "\"}}]}\n\n");
            }
            sb_puts(&b, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"completion_tokens\":7}}\n\n");
            sb_puts(&b, "data: [DONE]\n\n");
            sb_puts(&m->resp, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n");
            for (size_t i = 0; i < b.n; i += 91) {
                size_t k = b.n - i < 91 ? b.n - i : 91;
                sb_printf(&m->resp, "%x\r\n", (unsigned) k);
                sb_put(&m->resp, b.p + i, k);
                sb_puts(&m->resp, "\r\n");
            }
            sb_puts(&m->resp, "0\r\n\r\n");
        }
        sb_free(&echo);
        sb_free(&b);
        return;
    }
    if (strncmp(path, "/mock/echo-b64", 14) == 0 || strncmp(path, "/mock/headers", 13) == 0) {
        if (path[6] == 'h') b64(&b, head, hl); else b64(&b, body, bl);
        sb_printf(&m->resp, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %u\r\n\r\n", (unsigned) b.n);
        sb_put(&m->resp, b.p ? b.p : "", b.n);
    } else if (strncmp(path, "/mock/echo-json", 15) == 0) {
        sb_puts(&b, "{\"id\":\"msg_mock\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"");
        json_escape_into(&b, body, bl);
        sb_puts(&b, "\"}],\"stop_reason\":\"end_turn\"}");
        sb_printf(&m->resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %u\r\nrequest-id: req_mock\r\n\r\n", (unsigned) b.n);
        sb_put(&m->resp, b.p, b.n);
    } else if (strncmp(path, "/mock/echo-sse", 14) == 0) {
        sse_event(&b, "message_start", "{\"type\":\"message_start\",\"message\":{\"id\":\"msg_mock\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}");
        sse_event(&b, "content_block_start", "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}");
        for (size_t i = 0, k; i < bl; i += k) {
            k = utf8_piece(body + i, bl - i, 3);
            sse_delta(&b, 0, "text_delta", "text", body + i, k);
        }
        sse_event(&b, "content_block_stop", "{\"type\":\"content_block_stop\",\"index\":0}");
        sse_event(&b, "ping", "{\"type\":\"ping\"}");
        sse_event(&b, "content_block_start", "{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_mock\",\"name\":\"Write\",\"input\":{}}}");
        sbuf js; sb_init(&js);
        sb_puts(&js, "{\"echo\":\"");
        json_escape_into(&js, body, bl);
        sb_puts(&js, "\"}");
        for (size_t i = 0, k; i < js.n; i += k) {
            k = utf8_piece(js.p + i, js.n - i, 5);
            sse_delta(&b, 1, "input_json_delta", "partial_json", js.p + i, k);
        }
        sb_free(&js);
        sse_event(&b, "content_block_stop", "{\"type\":\"content_block_stop\",\"index\":1}");
        sse_event(&b, "message_delta", "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":1}}");
        sse_event(&b, "message_stop", "{\"type\":\"message_stop\"}");
        sb_puts(&m->resp, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n");
        /* Blocs de 97 octets, sans rapport avec les frontières d'événements. */
        for (size_t i = 0; i < b.n; i += 97) {
            size_t k = b.n - i < 97 ? b.n - i : 97;
            sb_printf(&m->resp, "%x\r\n", (unsigned) k);
            sb_put(&m->resp, b.p + i, k);
            sb_puts(&m->resp, "\r\n");
        }
        sb_puts(&m->resp, "0\r\n\r\n");
    } else {
        const char* e = "{\"type\":\"error\",\"error\":{\"type\":\"not_found_error\",\"message\":\"mock\"}}";
        sb_printf(&m->resp, "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: %u\r\n\r\n%s", (unsigned) strlen(e), e);
    }
    sb_free(&b);
}

static void mock_free(struct tcp_pcb* pcb, mock_conn* m) {
    if (pcb) {
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_err(pcb, NULL);
    }
    if (m) { sb_free(&m->req); sb_free(&m->resp); free(m); }
}

static void mock_send(struct tcp_pcb* pcb, mock_conn* m) {
    while (m->sent < m->resp.n) {
        u16_t room = tcp_sndbuf(pcb);
        if (room == 0 || tcp_sndqueuelen(pcb) >= TCP_SND_QUEUELEN - 4) break;
        size_t k = m->resp.n - m->sent;
        if (k > room) k = room;
        if (k > 0x4000) k = 0x4000;
        if (tcp_write(pcb, m->resp.p + m->sent, (u16_t) k, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        m->sent += k;
    }
    tcp_output(pcb);
    if (m->sent >= m->resp.n) {
        mock_free(pcb, m);
        if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
    }
}

static err_t mock_sent(void* arg, struct tcp_pcb* pcb, u16_t len) {
    (void) len;
    mock_conn* m = (mock_conn*) arg;
    if (m) mock_send(pcb, m);
    return ERR_OK;
}

static void mock_err(void* arg, err_t err) {
    (void) err;
    mock_free(NULL, (mock_conn*) arg);
}

static err_t mock_recv(void* arg, struct tcp_pcb* pcb, struct pbuf* p, err_t err) {
    (void) err;
    mock_conn* m = (mock_conn*) arg;
    if (!p) {
        mock_free(pcb, m);
        tcp_close(pcb);
        return ERR_OK;
    }
    for (struct pbuf* q = p; q; q = q->next) sb_put(&m->req, (const char*) q->payload, q->len);
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    if (m->responded) return ERR_OK;
    char* e = m->req.p ? strstr(m->req.p, "\r\n\r\n") : NULL;
    if (!e) return ERR_OK;
    size_t hl = (size_t) (e - m->req.p) + 4;
    size_t clen = 0;
    const char* cl = strstr(m->req.p, "\r\nContent-Length:");
    if (cl && cl < e) clen = (size_t) strtoul(cl + 17, NULL, 10);
    if (m->req.n < hl + clen) return ERR_OK;
    char path[256] = "";
    const char* sp1 = strchr(m->req.p, ' ');
    if (sp1) {
        const char* sp2 = strchr(sp1 + 1, ' ');
        size_t pl = sp2 ? (size_t) (sp2 - sp1 - 1) : 0;
        if (pl >= sizeof path) pl = sizeof path - 1;
        memcpy(path, sp1 + 1, pl);
        path[pl] = 0;
    }
    m->responded = 1;
    build_response(m, path, m->req.p, hl, m->req.p + hl, clen);
    mock_send(pcb, m);
    return ERR_OK;
}

static err_t mock_accept(void* arg, struct tcp_pcb* pcb, err_t err) {
    (void) arg;
    if (err != ERR_OK || !pcb) return ERR_VAL;
    mock_conn* m = (mock_conn*) calloc(1, sizeof *m);
    if (!m) return ERR_MEM;
    tcp_arg(pcb, m);
    tcp_recv(pcb, mock_recv);
    tcp_sent(pcb, mock_sent);
    tcp_err(pcb, mock_err);
    return ERR_OK;
}

int san_mock_start(int port) {
    struct tcp_pcb* pcb = tcp_new();
    if (!pcb) return -1;
    if (tcp_bind(pcb, IP_ANY_TYPE, (u16_t) port) != ERR_OK) { tcp_abort(pcb); return -1; }
    struct tcp_pcb* l = tcp_listen(pcb);
    if (!l) return -1;
    tcp_accept(l, mock_accept);
    return 0;
}
