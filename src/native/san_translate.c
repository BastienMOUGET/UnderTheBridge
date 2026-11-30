/* san_translate.c — traduction Anthropic Messages ↔ OpenAI Chat Completions.
 * Voir san_translate.h. Parseur JSON compact (DOM) + traductions.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "san_translate.h"

/* ── DOM JSON ─────────────────────────────────────────── */

typedef enum { JNULL, JBOOL, JNUM, JSTR, JARR, JOBJ } jtype;
typedef struct jval jval;
typedef struct { char* key; jval* val; } jmem;

struct jval {
    jtype t;
    union {
        int    b;
        double num;
        struct { char* s; size_t n; } str;        /* déséchappée */
        struct { jval** v; int n; } arr;
        struct { jmem* m; int n; } obj;
    } u;
};

typedef struct { const char* p; const char* e; int ok; } jparser;

static jval* jp_value(jparser* J);

static void jp_ws(jparser* J) {
    while (J->p < J->e && (*J->p == ' ' || *J->p == '\t' || *J->p == '\n' || *J->p == '\r')) J->p++;
}

static jval* jnew(jtype t) {
    jval* v = (jval*) calloc(1, sizeof *v);
    if (!v) abort();
    v->t = t;
    return v;
}

void jfree(jval* v);
static void jfree_s(jval* v) { jfree(v); }

void jfree(jval* v) {
    if (!v) return;
    if (v->t == JSTR) free(v->u.str.s);
    else if (v->t == JARR) { for (int i = 0; i < v->u.arr.n; i++) jfree_s(v->u.arr.v[i]); free(v->u.arr.v); }
    else if (v->t == JOBJ) { for (int i = 0; i < v->u.obj.n; i++) { free(v->u.obj.m[i].key); jfree_s(v->u.obj.m[i].val); } free(v->u.obj.m); }
    free(v);
}

/* chaîne JSON : J->p pointe sur le guillemet ouvrant */
static char* jp_str(jparser* J, size_t* outn) {
    const char* p = J->p + 1;
    const char* s = p;
    while (p < J->e && *p != '"') { if (*p == '\\' && p + 1 < J->e) p++; p++; }
    if (p >= J->e) { J->ok = 0; return NULL; }
    sbuf b; sb_init(&b);
    if (json_unescape_into(&b, s, (size_t) (p - s)) != 0) { sb_free(&b); J->ok = 0; return NULL; }
    J->p = p + 1;
    if (outn) *outn = b.n;
    if (!b.p) { b.p = (char*) malloc(1); b.p[0] = 0; }
    return b.p;      /* possession transférée */
}

static jval* jp_object(jparser* J) {
    jval* v = jnew(JOBJ);
    J->p++;                       /* { */
    jp_ws(J);
    if (J->p < J->e && *J->p == '}') { J->p++; return v; }
    for (;;) {
        jp_ws(J);
        if (J->p >= J->e || *J->p != '"') { J->ok = 0; return v; }
        size_t kn;
        char* key = jp_str(J, &kn);
        if (!J->ok) { free(key); return v; }
        jp_ws(J);
        if (J->p >= J->e || *J->p != ':') { J->ok = 0; free(key); return v; }
        J->p++;
        jval* val = jp_value(J);
        if (!J->ok) { free(key); jfree(val); return v; }
        v->u.obj.m = (jmem*) realloc(v->u.obj.m, sizeof(jmem) * (size_t) (v->u.obj.n + 1));
        if (!v->u.obj.m) abort();
        v->u.obj.m[v->u.obj.n].key = key;
        v->u.obj.m[v->u.obj.n].val = val;
        v->u.obj.n++;
        jp_ws(J);
        if (J->p < J->e && *J->p == ',') { J->p++; continue; }
        if (J->p < J->e && *J->p == '}') { J->p++; break; }
        J->ok = 0; return v;
    }
    return v;
}

static jval* jp_array(jparser* J) {
    jval* v = jnew(JARR);
    J->p++;                       /* [ */
    jp_ws(J);
    if (J->p < J->e && *J->p == ']') { J->p++; return v; }
    for (;;) {
        jval* el = jp_value(J);
        if (!J->ok) { jfree(el); return v; }
        v->u.arr.v = (jval**) realloc(v->u.arr.v, sizeof(jval*) * (size_t) (v->u.arr.n + 1));
        if (!v->u.arr.v) abort();
        v->u.arr.v[v->u.arr.n++] = el;
        jp_ws(J);
        if (J->p < J->e && *J->p == ',') { J->p++; continue; }
        if (J->p < J->e && *J->p == ']') { J->p++; break; }
        J->ok = 0; return v;
    }
    return v;
}

static jval* jp_value(jparser* J) {
    jp_ws(J);
    if (J->p >= J->e) { J->ok = 0; return NULL; }
    char c = *J->p;
    if (c == '{') return jp_object(J);
    if (c == '[') return jp_array(J);
    if (c == '"') { jval* v = jnew(JSTR); v->u.str.s = jp_str(J, &v->u.str.n); return v; }
    if (c == 't' && J->e - J->p >= 4 && memcmp(J->p, "true", 4) == 0)  { J->p += 4; jval* v = jnew(JBOOL); v->u.b = 1; return v; }
    if (c == 'f' && J->e - J->p >= 5 && memcmp(J->p, "false", 5) == 0) { J->p += 5; jval* v = jnew(JBOOL); v->u.b = 0; return v; }
    if (c == 'n' && J->e - J->p >= 4 && memcmp(J->p, "null", 4) == 0)  { J->p += 4; return jnew(JNULL); }
    if (c == '-' || (c >= '0' && c <= '9')) {
        const char* s = J->p;
        while (J->p < J->e && (strchr("+-.eE", *J->p) || (*J->p >= '0' && *J->p <= '9'))) J->p++;
        jval* v = jnew(JNUM);
        char tmp[64]; size_t ln = (size_t) (J->p - s);
        if (ln >= sizeof tmp) ln = sizeof tmp - 1;
        memcpy(tmp, s, ln); tmp[ln] = 0;
        v->u.num = atof(tmp);
        return v;
    }
    J->ok = 0;
    return NULL;
}

static jval* jparse(const char* in, size_t n) {
    jparser J = { in, in + n, 1 };
    jval* v = jp_value(&J);
    jp_ws(&J);
    if (!J.ok) { jfree(v); return NULL; }
    return v;
}

/* ── Accès ────────────────────────────────────────────── */

static jval* obj_get(const jval* o, const char* key) {
    if (!o || o->t != JOBJ) return NULL;
    for (int i = 0; i < o->u.obj.n; i++) if (strcmp(o->u.obj.m[i].key, key) == 0) return o->u.obj.m[i].val;
    return NULL;
}
static int   arr_n(const jval* a) { return (a && a->t == JARR) ? a->u.arr.n : 0; }
static jval* arr_at(const jval* a, int i) { return (a && a->t == JARR && i < a->u.arr.n) ? a->u.arr.v[i] : NULL; }
static const char* str_of(const jval* v, size_t* n) {
    if (!v || v->t != JSTR) { if (n) *n = 0; return NULL; }
    if (n) *n = v->u.str.n;
    return v->u.str.s;
}
static int streq_v(const jval* v, const char* s) {
    size_t n; const char* p = str_of(v, &n);
    return p && n == strlen(s) && memcmp(p, s, n) == 0;
}

/* Écrit une valeur DOM telle quelle (ré-sérialisation compacte). */
static void jemit(sbuf* o, const jval* v) {
    if (!v) { sb_puts(o, "null"); return; }
    switch (v->t) {
        case JNULL: sb_puts(o, "null"); break;
        case JBOOL: sb_puts(o, v->u.b ? "true" : "false"); break;
        case JNUM: {
            double d = v->u.num;
            if (d == (double) (long long) d) sb_printf(o, "%lld", (long long) d);
            else sb_printf(o, "%g", d);
            break;
        }
        case JSTR: sb_putc(o, '"'); json_escape_into(o, v->u.str.s ? v->u.str.s : "", v->u.str.n); sb_putc(o, '"'); break;
        case JARR:
            sb_putc(o, '[');
            for (int i = 0; i < v->u.arr.n; i++) { if (i) sb_putc(o, ','); jemit(o, v->u.arr.v[i]); }
            sb_putc(o, ']');
            break;
        case JOBJ:
            sb_putc(o, '{');
            for (int i = 0; i < v->u.obj.n; i++) {
                if (i) sb_putc(o, ',');
                sb_putc(o, '"'); json_escape_into(o, v->u.obj.m[i].key, strlen(v->u.obj.m[i].key)); sb_puts(o, "\":");
                jemit(o, v->u.obj.m[i].val);
            }
            sb_putc(o, '}');
            break;
    }
}

static void emit_jstr(sbuf* o, const char* s, size_t n) { sb_putc(o, '"'); json_escape_into(o, s, n); sb_putc(o, '"'); }

/* ── Requête : Anthropic → OpenAI ─────────────────────── */

/* Concatène le texte d'un « system » Anthropic (chaîne, ou tableau de blocs). */
static void collect_system(const jval* sys, sbuf* out) {
    if (!sys) return;
    if (sys->t == JSTR) { sb_put(out, sys->u.str.s, sys->u.str.n); return; }
    for (int i = 0; i < arr_n(sys); i++) {
        const jval* blk = arr_at(sys, i);
        const jval* txt = obj_get(blk, "text");
        size_t tn; const char* t = str_of(txt, &tn);
        if (t) { if (out->n) sb_putc(out, '\n'); sb_put(out, t, tn); }
    }
}

/* Un message OpenAI {role, content}. flush_text ferme un bloc texte en cours. */
typedef struct { sbuf* out; int started; } olist;
static void ol_begin(olist* L) { if (L->started) sb_putc(L->out, ','); L->started = 1; sb_putc(L->out, '{'); }
static void ol_end(olist* L) { sb_putc(L->out, '}'); }

/* Traduit le contenu d'un message (chaîne ou blocs) en 0..N messages OpenAI. */
static void translate_message(olist* L, const char* role, const jval* content) {
    /* content chaîne simple */
    if (content && content->t == JSTR) {
        ol_begin(L);
        sb_printf(L->out, "\"role\":\"%s\",\"content\":", role);
        emit_jstr(L->out, content->u.str.s, content->u.str.n);
        ol_end(L);
        return;
    }
    /* content = tableau de blocs : on regroupe le texte, on sort les tool_use
     * en tool_calls (assistant) et les tool_result en messages role=tool. */
    sbuf text; sb_init(&text);
    sbuf calls; sb_init(&calls);
    int ncalls = 0;
    sbuf tools_out; sb_init(&tools_out);   /* messages role=tool différés */
    int ntoolmsg = 0;
    for (int i = 0; i < arr_n(content); i++) {
        const jval* b = arr_at(content, i);
        const jval* ty = obj_get(b, "type");
        if (streq_v(ty, "text")) {
            const jval* t = obj_get(b, "text");
            size_t tn; const char* tp = str_of(t, &tn);
            if (tp) sb_put(&text, tp, tn);
        } else if (streq_v(ty, "tool_use")) {
            const jval* id = obj_get(b, "id");
            const jval* nm = obj_get(b, "name");
            const jval* in = obj_get(b, "input");
            if (ncalls) sb_putc(&calls, ',');
            sb_puts(&calls, "{\"id\":");
            emit_jstr(&calls, id ? id->u.str.s : "", id ? id->u.str.n : 0);
            sb_puts(&calls, ",\"type\":\"function\",\"function\":{\"name\":");
            emit_jstr(&calls, nm ? nm->u.str.s : "", nm ? nm->u.str.n : 0);
            sb_puts(&calls, ",\"arguments\":");
            /* arguments OpenAI = une CHAÎNE contenant du JSON */
            sbuf args; sb_init(&args);
            jemit(&args, in ? in : NULL);
            emit_jstr(&calls, args.p ? args.p : "{}", args.p ? args.n : 2);
            sb_free(&args);
            sb_puts(&calls, "}}");
            ncalls++;
        } else if (streq_v(ty, "tool_result")) {
            const jval* tid = obj_get(b, "tool_use_id");
            const jval* c = obj_get(b, "content");
            if (ntoolmsg || L->started) sb_putc(&tools_out, ',');
            ntoolmsg++;
            sb_puts(&tools_out, "{\"role\":\"tool\",\"tool_call_id\":");
            emit_jstr(&tools_out, tid ? tid->u.str.s : "", tid ? tid->u.str.n : 0);
            sb_puts(&tools_out, ",\"content\":");
            /* content Anthropic : chaîne, ou tableau de blocs text */
            if (c && c->t == JSTR) emit_jstr(&tools_out, c->u.str.s, c->u.str.n);
            else { sbuf tc; sb_init(&tc); collect_system(c, &tc); emit_jstr(&tools_out, tc.p ? tc.p : "", tc.p ? tc.n : 0); sb_free(&tc); }
            sb_puts(&tools_out, "}");
        }
        /* image : ignorée pour un moteur local texte (reste muet). */
    }
    /* Message principal (texte + éventuels tool_calls) si non vide. */
    if (text.n > 0 || ncalls > 0) {
        ol_begin(L);
        sb_printf(L->out, "\"role\":\"%s\"", role);
        sb_puts(L->out, ",\"content\":");
        emit_jstr(L->out, text.p ? text.p : "", text.n);
        if (ncalls > 0) { sb_puts(L->out, ",\"tool_calls\":["); sb_put(L->out, calls.p, calls.n); sb_putc(L->out, ']'); }
        ol_end(L);
    }
    /* Messages role=tool (un par tool_result). */
    if (ntoolmsg > 0) { if (L->started && tools_out.p && tools_out.p[0] != ',') sb_putc(L->out, ','); sb_put(L->out, tools_out.p, tools_out.n); L->started = 1; }
    sb_free(&text); sb_free(&calls); sb_free(&tools_out);
}

int san_tr_request(const char* in, size_t n, sbuf* out) {
    jval* root = jparse(in, n);
    if (!root || root->t != JOBJ) { jfree(root); return -1; }

    sb_putc(out, '{');
    /* model */
    const jval* model = obj_get(root, "model");
    sb_puts(out, "\"model\":");
    if (model && model->t == JSTR) emit_jstr(out, model->u.str.s, model->u.str.n);
    else sb_puts(out, "\"local\"");

    /* messages */
    sb_puts(out, ",\"messages\":[");
    olist L = { out, 0 };
    sbuf sys; sb_init(&sys);
    collect_system(obj_get(root, "system"), &sys);
    if (sys.n > 0) { ol_begin(&L); sb_puts(out, "\"role\":\"system\",\"content\":"); emit_jstr(out, sys.p, sys.n); ol_end(&L); }
    sb_free(&sys);
    const jval* msgs = obj_get(root, "messages");
    for (int i = 0; i < arr_n(msgs); i++) {
        const jval* m = arr_at(msgs, i);
        const jval* role = obj_get(m, "role");
        size_t rn; const char* rp = str_of(role, &rn);
        char rbuf[16] = "user";
        if (rp && rn < sizeof rbuf) { memcpy(rbuf, rp, rn); rbuf[rn] = 0; }
        translate_message(&L, rbuf, obj_get(m, "content"));
    }
    sb_putc(out, ']');

    /* tools : Anthropic {name,description,input_schema} → OpenAI {type:function,function:{...}} */
    const jval* tools = obj_get(root, "tools");
    if (arr_n(tools) > 0) {
        sb_puts(out, ",\"tools\":[");
        int emitted = 0;
        for (int i = 0; i < arr_n(tools); i++) {
            const jval* t = arr_at(tools, i);
            const jval* nm = obj_get(t, "name");
            if (!nm) continue;                      /* outils serveur Anthropic sans schéma : ignorés */
            const jval* desc = obj_get(t, "description");
            const jval* schema = obj_get(t, "input_schema");
            if (emitted++) sb_putc(out, ',');
            sb_puts(out, "{\"type\":\"function\",\"function\":{\"name\":");
            emit_jstr(out, nm->u.str.s, nm->u.str.n);
            if (desc && desc->t == JSTR) { sb_puts(out, ",\"description\":"); emit_jstr(out, desc->u.str.s, desc->u.str.n); }
            sb_puts(out, ",\"parameters\":");
            if (schema) jemit(out, schema); else sb_puts(out, "{\"type\":\"object\",\"properties\":{}}");
            sb_puts(out, "}}");
        }
        sb_putc(out, ']');
    }

    /* tool_choice */
    const jval* tc = obj_get(root, "tool_choice");
    if (tc && tc->t == JOBJ) {
        const jval* ty = obj_get(tc, "type");
        if (streq_v(ty, "auto")) sb_puts(out, ",\"tool_choice\":\"auto\"");
        else if (streq_v(ty, "any")) sb_puts(out, ",\"tool_choice\":\"required\"");
        else if (streq_v(ty, "tool")) {
            const jval* nm = obj_get(tc, "name");
            sb_puts(out, ",\"tool_choice\":{\"type\":\"function\",\"function\":{\"name\":");
            emit_jstr(out, nm ? nm->u.str.s : "", nm ? nm->u.str.n : 0);
            sb_puts(out, "}}");
        }
    }

    /* paramètres d'échantillonnage */
    const jval* mt = obj_get(root, "max_tokens");
    if (mt && mt->t == JNUM) sb_printf(out, ",\"max_tokens\":%lld", (long long) mt->u.num);
    const jval* temp = obj_get(root, "temperature");
    if (temp && temp->t == JNUM) sb_printf(out, ",\"temperature\":%g", temp->u.num);
    const jval* topp = obj_get(root, "top_p");
    if (topp && topp->t == JNUM) sb_printf(out, ",\"top_p\":%g", topp->u.num);
    const jval* stop = obj_get(root, "stop_sequences");
    if (arr_n(stop) > 0) { sb_puts(out, ",\"stop\":"); jemit(out, stop); }
    const jval* stream = obj_get(root, "stream");
    if (stream && stream->t == JBOOL && stream->u.b) sb_puts(out, ",\"stream\":true");

    sb_putc(out, '}');
    jfree(root);
    return 0;
}

/* ── Réponse non-streaming : OpenAI → Anthropic ───────── */

static const char* stop_map(const jval* finish) {
    if (streq_v(finish, "stop")) return "end_turn";
    if (streq_v(finish, "length")) return "max_tokens";
    if (streq_v(finish, "tool_calls")) return "tool_use";
    if (streq_v(finish, "content_filter")) return "end_turn";
    return "end_turn";
}

int san_tr_response(const char* in, size_t n, sbuf* out) {
    jval* root = jparse(in, n);
    if (!root || root->t != JOBJ) { jfree(root); return -1; }
    const jval* choices = obj_get(root, "choices");
    const jval* ch0 = arr_at(choices, 0);
    const jval* msg = obj_get(ch0, "message");
    if (!msg) { jfree(root); return -1; }
    const jval* id = obj_get(root, "id");
    const jval* model = obj_get(root, "model");
    const jval* finish = obj_get(ch0, "finish_reason");
    const jval* content = obj_get(msg, "content");
    const jval* tcalls = obj_get(msg, "tool_calls");

    sb_puts(out, "{\"id\":");
    if (id && id->t == JSTR) emit_jstr(out, id->u.str.s, id->u.str.n); else sb_puts(out, "\"msg_local\"");
    sb_puts(out, ",\"type\":\"message\",\"role\":\"assistant\",\"model\":");
    if (model && model->t == JSTR) emit_jstr(out, model->u.str.s, model->u.str.n); else sb_puts(out, "\"local\"");
    sb_puts(out, ",\"content\":[");
    int blocks = 0;
    size_t cn; const char* cp = str_of(content, &cn);
    if (cp && cn > 0) { sb_puts(out, "{\"type\":\"text\",\"text\":"); emit_jstr(out, cp, cn); sb_putc(out, '}'); blocks++; }
    for (int i = 0; i < arr_n(tcalls); i++) {
        const jval* tcx = arr_at(tcalls, i);
        const jval* fn = obj_get(tcx, "function");
        const jval* nm = obj_get(fn, "name");
        const jval* args = obj_get(fn, "arguments");    /* chaîne JSON */
        const jval* cid = obj_get(tcx, "id");
        if (blocks++) sb_putc(out, ',');
        sb_puts(out, "{\"type\":\"tool_use\",\"id\":");
        emit_jstr(out, cid ? cid->u.str.s : "", cid ? cid->u.str.n : 0);
        sb_puts(out, ",\"name\":");
        emit_jstr(out, nm ? nm->u.str.s : "", nm ? nm->u.str.n : 0);
        sb_puts(out, ",\"input\":");
        /* arguments est une chaîne contenant du JSON : on la ré-injecte comme objet */
        size_t an; const char* ap = str_of(args, &an);
        if (ap && an > 0) {
            jval* parsed = jparse(ap, an);
            if (parsed) { jemit(out, parsed); jfree(parsed); } else sb_puts(out, "{}");
        } else sb_puts(out, "{}");
        sb_putc(out, '}');
    }
    sb_puts(out, "],\"stop_reason\":\"");
    sb_puts(out, arr_n(tcalls) > 0 ? "tool_use" : stop_map(finish));
    sb_puts(out, "\",\"stop_sequence\":null");

    /* usage : OpenAI prompt_tokens/completion_tokens → Anthropic input/output */
    const jval* usage = obj_get(root, "usage");
    const jval* pin = obj_get(usage, "prompt_tokens");
    const jval* pout = obj_get(usage, "completion_tokens");
    sb_printf(out, ",\"usage\":{\"input_tokens\":%lld,\"output_tokens\":%lld}",
              (pin && pin->t == JNUM) ? (long long) pin->u.num : 0,
              (pout && pout->t == JNUM) ? (long long) pout->u.num : 0);
    sb_putc(out, '}');
    jfree(root);
    return 0;
}

/* ── Flux : SSE OpenAI → SSE Anthropic ────────────────── */

struct san_otr {
    char   model[160];
    char   id[96];
    sbuf   in;              /* octets reçus, pas encore découpés en lignes */
    int    started;        /* message_start émis */
    int    cur_index;      /* bloc Anthropic ouvert, -1 si aucun */
    int    cur_kind;       /* 1 texte, 2 outil */
    int    next_index;     /* prochain index de bloc à attribuer */
    int    tool_map[64];   /* index tool_call OpenAI → index de bloc Anthropic */
    int    tool_seen;      /* nb de tool_calls déjà rencontrés (index implicite) */
    int    finished;
    char   stop[24];
    long long out_tokens;
};

san_otr* san_otr_new(const char* model) {
    san_otr* s = (san_otr*) calloc(1, sizeof *s);
    if (!s) abort();
    if (model) snprintf(s->model, sizeof s->model, "%s", model);
    s->cur_index = -1;
    for (int i = 0; i < 64; i++) s->tool_map[i] = -1;
    return s;
}

void san_otr_free(san_otr* s) { if (s) { sb_free(&s->in); free(s); } }

static void otr_start(san_otr* s, sbuf* out) {
    if (s->started) return;
    s->started = 1;
    sb_puts(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":");
    emit_jstr(out, s->id[0] ? s->id : "msg_local", strlen(s->id[0] ? s->id : "msg_local"));
    sb_puts(out, ",\"type\":\"message\",\"role\":\"assistant\",\"model\":");
    emit_jstr(out, s->model[0] ? s->model : "local", strlen(s->model[0] ? s->model : "local"));
    sb_puts(out, ",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,"
                 "\"usage\":{\"input_tokens\":0,\"output_tokens\":0}}}\n\n");
}

static void otr_close_block(san_otr* s, sbuf* out) {
    if (s->cur_index < 0) return;
    sb_printf(out, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", s->cur_index);
    s->cur_index = -1;
    s->cur_kind = 0;
}

static void otr_open_text(san_otr* s, sbuf* out) {
    otr_close_block(s, out);
    s->cur_index = s->next_index++;
    s->cur_kind = 1;
    sb_printf(out, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,"
                   "\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n", s->cur_index);
}

static void otr_open_tool(san_otr* s, sbuf* out, const char* id, const char* name) {
    otr_close_block(s, out);
    s->cur_index = s->next_index++;
    s->cur_kind = 2;
    sb_printf(out, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,"
                   "\"content_block\":{\"type\":\"tool_use\",\"id\":", s->cur_index);
    emit_jstr(out, id && *id ? id : "call_local", strlen(id && *id ? id : "call_local"));
    sb_puts(out, ",\"name\":");
    emit_jstr(out, name ? name : "", name ? strlen(name) : 0);
    sb_puts(out, ",\"input\":{}}}\n\n");
}

static void otr_text_delta(san_otr* s, sbuf* out, const char* t, size_t n) {
    if (s->cur_kind != 1) otr_open_text(s, out);
    sb_printf(out, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,"
                   "\"delta\":{\"type\":\"text_delta\",\"text\":", s->cur_index);
    emit_jstr(out, t, n);
    sb_puts(out, "}}\n\n");
}

static void otr_json_delta(san_otr* s, sbuf* out, const char* t, size_t n) {
    sb_printf(out, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,"
                   "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":", s->cur_index);
    emit_jstr(out, t, n);
    sb_puts(out, "}}\n\n");
}

/* Traite un objet de chunk OpenAI déjà parsé. */
static void otr_chunk(san_otr* s, const jval* root, sbuf* out) {
    if (!s->id[0]) { const jval* id = obj_get(root, "id"); size_t n; const char* p = str_of(id, &n); if (p && n < sizeof s->id) { memcpy(s->id, p, n); s->id[n] = 0; } }
    if (!s->model[0]) { const jval* m = obj_get(root, "model"); size_t n; const char* p = str_of(m, &n); if (p && n < sizeof s->model) { memcpy(s->model, p, n); s->model[n] = 0; } }
    otr_start(s, out);

    const jval* usage = obj_get(root, "usage");
    const jval* ct = obj_get(usage, "completion_tokens");
    if (ct && ct->t == JNUM) s->out_tokens = (long long) ct->u.num;

    const jval* ch0 = arr_at(obj_get(root, "choices"), 0);
    if (!ch0) return;
    const jval* delta = obj_get(ch0, "delta");

    size_t cn; const char* cp = str_of(obj_get(delta, "content"), &cn);
    if (cp && cn > 0) otr_text_delta(s, out, cp, cn);

    const jval* tcs = obj_get(delta, "tool_calls");
    for (int i = 0; i < arr_n(tcs); i++) {
        const jval* tc = arr_at(tcs, i);
        const jval* idx = obj_get(tc, "index");
        int oai = (idx && idx->t == JNUM) ? (int) idx->u.num : s->tool_seen;
        if (oai < 0 || oai >= 64) oai = 0;
        const jval* fn = obj_get(tc, "function");
        if (s->tool_map[oai] < 0) {
            size_t idn; const char* idp = str_of(obj_get(tc, "id"), &idn);
            size_t nmn; const char* nmp = str_of(obj_get(fn, "name"), &nmn);
            char idb[96] = "", nmb[128] = "";
            if (idp && idn < sizeof idb) { memcpy(idb, idp, idn); idb[idn] = 0; }
            if (nmp && nmn < sizeof nmb) { memcpy(nmb, nmp, nmn); nmb[nmn] = 0; }
            otr_open_tool(s, out, idb, nmb);
            s->tool_map[oai] = s->cur_index;
            s->tool_seen++;
        }
        size_t an; const char* ap = str_of(obj_get(fn, "arguments"), &an);
        if (ap && an > 0) {
            if (s->cur_kind != 2 || s->cur_index != s->tool_map[oai]) { /* changement de bloc outil */ }
            otr_json_delta(s, out, ap, an);
        }
    }

    const jval* fr = obj_get(ch0, "finish_reason");
    if (fr && fr->t == JSTR) {
        if (streq_v(fr, "length")) snprintf(s->stop, sizeof s->stop, "max_tokens");
        else if (streq_v(fr, "tool_calls")) snprintf(s->stop, sizeof s->stop, "tool_use");
        else snprintf(s->stop, sizeof s->stop, "end_turn");
    }
}

static void otr_finish_internal(san_otr* s, sbuf* out) {
    if (s->finished) return;
    s->finished = 1;
    otr_start(s, out);
    otr_close_block(s, out);
    const char* stop = s->stop[0] ? s->stop : "end_turn";
    sb_printf(out, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"%s\","
                   "\"stop_sequence\":null},\"usage\":{\"output_tokens\":%lld}}\n\n", stop, s->out_tokens);
    sb_puts(out, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
}

static void otr_line(san_otr* s, const char* l, size_t n, sbuf* out) {
    if (n < 5 || memcmp(l, "data:", 5) != 0) return;     /* on ignore event:, commentaires */
    size_t a = 5;
    while (a < n && (l[a] == ' ' || l[a] == '\t')) a++;
    const char* d = l + a;
    size_t dn = n - a;
    if (dn >= 6 && memcmp(d, "[DONE]", 6) == 0) { otr_finish_internal(s, out); return; }
    jval* root = jparse(d, dn);
    if (root && root->t == JOBJ) otr_chunk(s, root, out);
    jfree(root);
}

void san_otr_feed(san_otr* s, const char* in, size_t n, sbuf* out) {
    sb_put(&s->in, in, n);
    size_t a = 0;
    for (size_t i = 0; i < s->in.n; i++) {
        if (s->in.p[i] != '\n') continue;
        size_t e = i;
        if (e > a && s->in.p[e - 1] == '\r') e--;
        otr_line(s, s->in.p + a, e - a, out);
        a = i + 1;
    }
    sb_drop(&s->in, a);
}

void san_otr_finish(san_otr* s, sbuf* out) {
    if (s->in.n) { otr_line(s, s->in.p, s->in.n, out); sb_reset(&s->in); }
    otr_finish_internal(s, out);
}
