/* san_core.c — moteur de pseudonymisation : voir san_core.h. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "san_core.h"

/* ── sbuf ────────────────────────────────────────────── */

static void sb_grow(sbuf* b, size_t need) {
    if (b->n + need + 1 <= b->cap) return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->n + need + 1) cap *= 2;
    char* p = (char*) realloc(b->p, cap);
    if (!p) abort();
    b->p = p;
    b->cap = cap;
}

void sb_init(sbuf* b) { b->p = NULL; b->n = 0; b->cap = 0; }
void sb_free(sbuf* b) { free(b->p); sb_init(b); }
void sb_reset(sbuf* b) { b->n = 0; if (b->p) b->p[0] = 0; }

void sb_put(sbuf* b, const char* s, size_t n) {
    sb_grow(b, n);
    if (n) memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}

void sb_puts(sbuf* b, const char* s) { sb_put(b, s, strlen(s)); }

void sb_putc(sbuf* b, char c) {
    sb_grow(b, 1);
    b->p[b->n++] = c;
    b->p[b->n] = 0;
}

void sb_printf(sbuf* b, const char* fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int k = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (k > 0) {
        sb_grow(b, (size_t) k);
        vsnprintf(b->p + b->n, (size_t) k + 1, fmt, ap2);
        b->n += (size_t) k;
    }
    va_end(ap2);
}

void sb_drop(sbuf* b, size_t n) {
    if (n >= b->n) { sb_reset(b); return; }
    memmove(b->p, b->p + n, b->n - n);
    b->n -= n;
    b->p[b->n] = 0;
}

/* ── Caractères ──────────────────────────────────────── */

static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static int uc(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }
static int is_d(int c) { return c >= '0' && c <= '9'; }
static int is_a(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static int is_an(int c) { return is_a(c) || is_d(c); }
static int is_sp(int c) { return c == ' ' || c == '\t'; }

static int ci_eq(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (lc((unsigned char) a[i]) != lc((unsigned char) b[i])) return 0;
    return 1;
}

static int ci_streq(const char* a, size_t an, const char* b) {
    size_t bn = strlen(b);
    return an == bn && ci_eq(a, b, an);
}

/* Casse d'un texte : 1 MAJUSCULES, 2 minuscules, 0 mixte / sans lettre. */
static int case_style(const char* s, size_t n) {
    int up = 0, lo = 0;
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char) s[i];
        if (c >= 'A' && c <= 'Z') up = 1;
        else if (c >= 'a' && c <= 'z') lo = 1;
    }
    if (up && !lo) return 1;
    if (lo && !up) return 2;
    return 0;
}

static void put_styled(sbuf* out, const char* s, size_t n, int style) {
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char) s[i];
        sb_putc(out, (char) (style == 1 ? uc(c) : style == 2 ? lc(c) : c));
    }
}

/* ── Table de correspondance ─────────────────────────── */

typedef struct {
    int    kind;
    char*  real;
    size_t rl;
    char*  fake;
    size_t fl;
    int    ci;          /* repérage insensible à la casse (termes du dictionnaire) */
    int    nvariants;   /* terme : variantes de casse déjà créées */
} entry;

typedef struct { int* v; int n, cap; } ilist;

static entry* g_ent;
static int    g_nent, g_capent;
static int    g_nterms;
static int    g_detect = SAN_DET_ALL;
static san_audit_fn g_audit;
static int    g_next_alias = 1, g_next_ip, g_next_email = 1, g_next_secret = 1;
static ilist  g_term_idx[256];    /* termes, par 1er octet (minuscule) du réel */
static ilist  g_fake_idx[256];    /* tous les substituts, par 1er octet (minuscule) */
static size_t g_max_fake;

typedef struct hnode { struct hnode* next; int idx; } hnode;
static hnode** g_hash;
static size_t  g_hcap;

static char* dup_n(const char* s, size_t n) {
    char* p = (char*) malloc(n + 1);
    if (!p) abort();
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

/* Insère idx en gardant la liste triée par longueur décroissante. */
static void ilist_insert(ilist* l, int idx, size_t len, int by_fake) {
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 8;
        l->v = (int*) realloc(l->v, sizeof(int) * (size_t) l->cap);
        if (!l->v) abort();
    }
    int pos = l->n;
    while (pos > 0) {
        entry* e = &g_ent[l->v[pos - 1]];
        size_t el = by_fake ? e->fl : e->rl;
        if (el >= len) break;
        l->v[pos] = l->v[pos - 1];
        pos--;
    }
    l->v[pos] = idx;
    l->n++;
}

static uint64_t hkey(int kind, const char* s, size_t n) {
    uint64_t h = 1469598103934665603ULL ^ (uint64_t) kind;
    for (size_t i = 0; i < n; i++) { h ^= (unsigned char) s[i]; h *= 1099511628211ULL; }
    return h;
}

static void hash_add(int idx) {
    if ((size_t) g_nent * 2 > g_hcap) {
        size_t ncap = g_hcap ? g_hcap * 4 : 1024;
        hnode** nh = (hnode**) calloc(ncap, sizeof(hnode*));
        if (!nh) abort();
        for (size_t b = 0; b < g_hcap; b++) {
            hnode* x = g_hash[b];
            while (x) {
                hnode* nx = x->next;
                entry* e = &g_ent[x->idx];
                size_t k = (size_t) (hkey(e->kind, e->real, e->rl) % ncap);
                x->next = nh[k];
                nh[k] = x;
                x = nx;
            }
        }
        free(g_hash);
        g_hash = nh;
        g_hcap = ncap;
    }
    entry* e = &g_ent[idx];
    size_t k = (size_t) (hkey(e->kind, e->real, e->rl) % g_hcap);
    hnode* x = (hnode*) malloc(sizeof *x);
    if (!x) abort();
    x->idx = idx;
    x->next = g_hash[k];
    g_hash[k] = x;
}

static int hash_find(int kind, const char* s, size_t n) {
    if (!g_hcap) return -1;
    size_t k = (size_t) (hkey(kind, s, n) % g_hcap);
    for (hnode* x = g_hash[k]; x; x = x->next) {
        entry* e = &g_ent[x->idx];
        if (e->kind == kind && e->rl == n && memcmp(e->real, s, n) == 0) return x->idx;
    }
    return -1;
}

static void audit_new(int idx) {
    if (!g_audit) return;
    entry* e = &g_ent[idx];
    char m[48];
    unsigned char c0 = (unsigned char) e->real[0], c1 = e->rl > 1 ? (unsigned char) e->real[1] : 0;
    if (e->rl > 4 && c0 >= 0x20 && c0 < 0x7f && c1 >= 0x20 && c1 < 0x7f)
        snprintf(m, sizeof m, "%c%c… (%u car.)", c0, c1, (unsigned) e->rl);
    else
        snprintf(m, sizeof m, "… (%u car.)", (unsigned) e->rl);
    g_audit(e->kind, e->fake, m);
}

static int entry_add(int kind, const char* real, size_t rl, const char* fake, size_t fl, int ci) {
    if (g_nent == g_capent) {
        g_capent = g_capent ? g_capent * 2 : 64;
        g_ent = (entry*) realloc(g_ent, sizeof(entry) * (size_t) g_capent);
        if (!g_ent) abort();
    }
    int idx = g_nent++;
    entry* e = &g_ent[idx];
    e->kind = kind;
    e->real = dup_n(real, rl);
    e->rl = rl;
    e->fake = dup_n(fake, fl);
    e->fl = fl;
    e->ci = ci;
    e->nvariants = 0;
    ilist_insert(&g_fake_idx[lc((unsigned char) fake[0])], idx, fl, 1);
    if (fl > g_max_fake) g_max_fake = fl;
    if (kind == SAN_K_TERM) {
        ilist_insert(&g_term_idx[lc((unsigned char) real[0])], idx, rl, 0);
        g_nterms++;
    } else {
        hash_add(idx);
    }
    return idx;
}

const char* san_kind_name(int kind) {
    switch (kind) {
        case SAN_K_TERM:    return "terme";
        case SAN_K_VARIANT: return "terme";
        case SAN_K_IP:      return "ip";
        case SAN_K_EMAIL:   return "email";
        case SAN_K_SECRET:  return "secret";
        default:            return "?";
    }
}

/* Table de correspondance en JSON pour le tableau de bord local. Les termes
 * du dictionnaire (réel = le terme) ne sont pas listés ; seules les valeurs
 * détectées (ip, email, secret, variantes). Les secrets ne montrent jamais
 * la valeur réelle en clair (aperçu masqué), même en local. */
static void jstr2(sbuf* out, const char* s, size_t n) { sb_putc(out, '"'); json_escape_into(out, s, n); sb_putc(out, '"'); }

void san_core_dump_mappings(sbuf* out) {
    sb_putc(out, '[');
    int n = 0;
    for (int i = 0; i < g_nent; i++) {
        entry* e = &g_ent[i];
        if (e->kind == SAN_K_TERM) continue;          /* substitut fixe du dico */
        if (n++) sb_putc(out, ',');
        sb_puts(out, "{\"kind\":\"");
        sb_puts(out, san_kind_name(e->kind));
        sb_puts(out, "\",\"fake\":");
        jstr2(out, e->fake, e->fl);
        sb_puts(out, ",\"real\":");
        if (e->kind == SAN_K_SECRET) {
            char m[48];
            unsigned char c0 = (unsigned char) e->real[0];
            snprintf(m, sizeof m, "%c... (%u car. masques)", (c0 >= 0x20 && c0 < 0x7f) ? c0 : '?', (unsigned) e->rl);
            jstr2(out, m, strlen(m));
        } else {
            jstr2(out, e->real, e->rl);
        }
        sb_putc(out, '}');
    }
    sb_putc(out, ']');
}

void san_core_init(int detect_flags) {
    for (int i = 0; i < g_nent; i++) { free(g_ent[i].real); free(g_ent[i].fake); }
    free(g_ent);
    g_ent = NULL;
    g_nent = g_capent = g_nterms = 0;
    for (int i = 0; i < 256; i++) {
        free(g_term_idx[i].v); g_term_idx[i].v = NULL; g_term_idx[i].n = g_term_idx[i].cap = 0;
        free(g_fake_idx[i].v); g_fake_idx[i].v = NULL; g_fake_idx[i].n = g_fake_idx[i].cap = 0;
    }
    for (size_t b = 0; b < g_hcap; b++) {
        hnode* x = g_hash[b];
        while (x) { hnode* nx = x->next; free(x); x = nx; }
    }
    free(g_hash);
    g_hash = NULL;
    g_hcap = 0;
    g_max_fake = 0;
    g_next_alias = 1; g_next_ip = 0; g_next_email = 1; g_next_secret = 1;
    g_detect = detect_flags;
}

void san_core_set_audit(san_audit_fn fn) { g_audit = fn; }
int  san_core_term_count(void) { return g_nterms; }
int  san_core_mapping_count(void) { return g_nent - g_nterms; }

int san_core_add_term(const char* term, const char* replacement) {
    if (!term) return -1;
    while (is_sp((unsigned char) *term)) term++;
    size_t rl = strlen(term);
    while (rl > 0 && is_sp((unsigned char) term[rl - 1])) rl--;
    if (rl < 2) return -1;
    for (int i = 0; i < g_nent; i++)
        if (g_ent[i].kind == SAN_K_TERM && g_ent[i].rl == rl && ci_eq(g_ent[i].real, term, rl)) return 0;
    char auto_fake[32];
    const char* fake = replacement;
    size_t fl = 0;
    if (fake) {
        while (is_sp((unsigned char) *fake)) fake++;
        fl = strlen(fake);
        while (fl > 0 && is_sp((unsigned char) fake[fl - 1])) fl--;
    }
    if (!fake || fl == 0) {
        snprintf(auto_fake, sizeof auto_fake, "Alias%d", g_next_alias++);
        fake = auto_fake;
        fl = strlen(auto_fake);
    }
    entry_add(SAN_K_TERM, term, rl, fake, fl, 1);
    return 1;
}

int san_core_load_rules(const char* path, char* err, int errlen) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        if (err) snprintf(err, (size_t) errlen, "fichier de règles introuvable : %s", path);
        return -1;
    }
    char line[4096];
    int count = 0, lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char* s = line;
        if (lineno == 1 && (unsigned char) s[0] == 0xEF && (unsigned char) s[1] == 0xBB && (unsigned char) s[2] == 0xBF) s += 3;
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || is_sp((unsigned char) s[n - 1]))) s[--n] = 0;
        while (is_sp((unsigned char) *s)) s++;
        if (!*s || *s == '#') continue;
        char* arrow = strstr(s, "=>");
        const char* repl = NULL;
        if (arrow) { *arrow = 0; repl = arrow + 2; }
        int r = san_core_add_term(s, repl);
        if (r < 0) {
            if (err) snprintf(err, (size_t) errlen, "%s, ligne %d : terme trop court (2 caractères minimum)", path, lineno);
            fclose(f);
            return -1;
        }
        count += r;
    }
    fclose(f);
    return count;
}

/* ── Détection ───────────────────────────────────────── */

typedef struct { size_t s, e; int kind, aux; } span;
typedef struct { span* v; int n, cap; } spans;

static void sp_add(spans* l, size_t s, size_t e, int kind, int aux) {
    if (e <= s) return;
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 16;
        l->v = (span*) realloc(l->v, sizeof(span) * (size_t) l->cap);
        if (!l->v) abort();
    }
    span* x = &l->v[l->n++];
    x->s = s; x->e = e; x->kind = kind; x->aux = aux;
}

static int sp_cmp(const void* a, const void* b) {
    const span* x = (const span*) a;
    const span* y = (const span*) b;
    if (x->s != y->s) return x->s < y->s ? -1 : 1;
    /* À position égale, un secret l'emporte (mot de passe d'URL pris pour un e-mail…). */
    if ((x->kind == SAN_K_SECRET) != (y->kind == SAN_K_SECRET)) return x->kind == SAN_K_SECRET ? -1 : 1;
    size_t lx = x->e - x->s, ly = y->e - y->s;
    if (lx != ly) return lx > ly ? -1 : 1;
    return 0;
}

static void detect_terms(const char* s, size_t n, spans* out) {
    size_t i = 0;
    while (i < n) {
        ilist* l = &g_term_idx[lc((unsigned char) s[i])];
        int hit = 0;
        for (int k = 0; k < l->n; k++) {
            entry* e = &g_ent[l->v[k]];
            if (e->rl <= n - i && ci_eq(s + i, e->real, e->rl)) {
                sp_add(out, i, i + e->rl, SAN_K_TERM, l->v[k]);
                i += e->rl;
                hit = 1;
                break;
            }
        }
        if (!hit) i++;
    }
}

static void detect_ips(const char* s, size_t n, spans* out) {
    for (size_t i = 0; i < n; i++) {
        if (!is_d((unsigned char) s[i])) continue;
        if (i > 0 && (is_an((unsigned char) s[i - 1]) || s[i - 1] == '.' || s[i - 1] == '_')) continue;
        size_t j = i;
        int oct[4], ok = 1;
        for (int p = 0; p < 4 && ok; p++) {
            int v = 0, digits = 0;
            while (j < n && is_d((unsigned char) s[j]) && digits < 4) { v = v * 10 + (s[j] - '0'); j++; digits++; }
            if (digits == 0 || digits > 3 || v > 255) ok = 0;
            oct[p] = v;
            if (ok && p < 3) { if (j < n && s[j] == '.') j++; else ok = 0; }
        }
        if (!ok) continue;
        if (j < n && (is_an((unsigned char) s[j]) || s[j] == '_')) continue;
        if (j + 1 < n && s[j] == '.' && is_d((unsigned char) s[j + 1])) continue;
        /* Adresses sans valeur d'identification : non-adresse, boucle locale, multicast, masques. */
        if (oct[0] == 0 || oct[0] == 127 || oct[0] >= 224) { i = j - 1; continue; }
        sp_add(out, i, j, SAN_K_IP, 0);
        i = j - 1;
    }
}

static int email_local_ch(int c) { return is_an(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'; }
static int email_dom_ch(int c) { return is_an(c) || c == '.' || c == '-'; }

static void detect_emails(const char* s, size_t n, spans* out) {
    for (size_t k = 1; k + 1 < n; k++) {
        if (s[k] != '@') continue;
        size_t ls = k;
        while (ls > 0 && email_local_ch((unsigned char) s[ls - 1])) ls--;
        while (ls < k && (s[ls] == '.' || s[ls] == '-')) ls++;
        if (ls >= k) continue;
        size_t de = k + 1;
        while (de < n && email_dom_ch((unsigned char) s[de])) de++;
        while (de > k + 1 && (s[de - 1] == '.' || s[de - 1] == '-')) de--;
        if (de <= k + 1 || !is_an((unsigned char) s[k + 1])) continue;
        /* Dernier label : au moins 2 lettres. */
        size_t dot = de;
        while (dot > k + 1 && s[dot - 1] != '.') dot--;
        if (dot <= k + 1) continue;
        size_t tld = de - dot;
        int alpha = tld >= 2;
        for (size_t t = dot; t < de && alpha; t++) if (!is_a((unsigned char) s[t])) alpha = 0;
        if (!alpha) continue;
        const char* dom = s + k + 1;
        size_t dl = de - k - 1;
        /* Domaines de documentation (et de nos substituts), utilisateur « git » des URL SSH. */
        if ((dl >= 11 && ci_eq(dom + dl - 11, "example.com", 11)) ||
            (dl >= 11 && ci_eq(dom + dl - 11, "example.org", 11)) ||
            (dl >= 11 && ci_eq(dom + dl - 11, "example.net", 11)) ||
            (k - ls == 3 && ci_eq(s + ls, "git", 3))) {
            k = de;
            continue;
        }
        sp_add(out, ls, de, SAN_K_EMAIL, 0);
        k = de;
    }
}

/* Valeur de secret plausible (et non une expression de code). */
static int secret_value_ok(const char* v, size_t n, int quoted) {
    if (n < (size_t) (quoted ? 3 : 4)) return 0;
    if (v[0] == '$' || v[0] == '{' || v[0] == '<' || v[0] == '%' || v[0] == '[' || v[0] == '(') return 0;
    int same = 1, digits = 1, ident = is_a((unsigned char) v[0]) || v[0] == '_', has_digit = 0, has_dot = 0;
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char) v[i];
        if (c != (unsigned char) v[0]) same = 0;
        if (!is_d(c)) digits = 0; else has_digit = 1;
        if (c == '.') has_dot = 1;
        if (!(is_an(c) || c == '_' || c == '.')) ident = 0;
        if (c == '{' && i + 1 < n && v[i + 1] == '{') return 0;
        if (!quoted && (c == '(' || c == '[')) return 0;
    }
    if (same) return 0;
    static const char* placeholders[] = { "password", "secret", "token", "string", "null", "none", "true",
                                          "false", "undefined", "changeme", "xxx", "***", "your_password",
                                          "your-password", "required", "optional", NULL };
    for (int i = 0; placeholders[i]; i++) if (ci_streq(v, n, placeholders[i])) return 0;
    if (ci_eq(v, "your", n < 4 ? n : 4) && n >= 4) return 0;
    if (!quoted) {
        if (digits) return 0;                       /* port, compteur… */
        if (ident && (has_dot || !has_digit)) return 0;   /* variable, champ d'objet */
    }
    return 1;
}

static const char* SECRET_KEYS[] = {
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key",
    "accesskey", "access_key", "privatekey", "private_key", "passphrase", "credentials", NULL
};

static void detect_kv_secrets(const char* s, size_t n, spans* out) {
    for (size_t i = 0; i < n; i++) {
        int c0 = lc((unsigned char) s[i]);
        if (c0 != 'p' && c0 != 's' && c0 != 't' && c0 != 'a' && c0 != 'c') continue;
        for (int k = 0; SECRET_KEYS[k]; k++) {
            size_t kl = strlen(SECRET_KEYS[k]);
            if (kl > n - i || !ci_eq(s + i, SECRET_KEYS[k], kl)) continue;
            size_t j = i + kl;
            if (j < n && (is_an((unsigned char) s[j]) || s[j] == '_' || s[j] == '-')) break;
            int xml = i > 0 && s[i - 1] == '<';
            if (j < n && (s[j] == '"' || s[j] == '\'')) j++;
            while (j < n && is_sp((unsigned char) s[j])) j++;
            if (j >= n) break;
            if (xml && s[j] == '>') {
                size_t vs = j + 1, ve = vs;
                while (ve < n && s[ve] != '<' && s[ve] != '\n') ve++;
                if (ve < n && s[ve] == '<' && secret_value_ok(s + vs, ve - vs, 1)) sp_add(out, vs, ve, SAN_K_SECRET, 0);
                break;
            }
            if (s[j] == ':' && j + 1 < n && s[j + 1] == '=') j += 2;
            else if (s[j] == '=' && j + 1 < n && s[j + 1] == '>') j += 2;
            else if (s[j] == '=' && j + 1 < n && s[j + 1] == '=') break;
            else if (s[j] == ':' || s[j] == '=') j++;
            else break;
            while (j < n && is_sp((unsigned char) s[j])) j++;
            if (j >= n) break;
            char q = s[j];
            if (q == '"' || q == '\'' || q == '`') {
                size_t vs = j + 1, ve = vs;
                while (ve < n && s[ve] != q && s[ve] != '\n') { if (s[ve] == '\\') ve++; ve++; }
                if (ve < n && s[ve] == q && secret_value_ok(s + vs, ve - vs, 1)) sp_add(out, vs, ve, SAN_K_SECRET, 0);
            } else {
                size_t vs = j, ve = vs;
                while (ve < n && !strchr(" \t\r\n;,'\"`)]}><&", s[ve])) ve++;
                if (secret_value_ok(s + vs, ve - vs, 0)) sp_add(out, vs, ve, SAN_K_SECRET, 0);
            }
            break;
        }
    }
}

static int tok_ch(int c) { return is_an(c) || c == '_' || c == '-'; }

/* Préfixe connu suivi d'au moins `min` caractères de jeton. */
static size_t token_at(const char* s, size_t n, size_t i, const char* prefix, size_t min, int upper_only) {
    size_t pl = strlen(prefix);
    if (pl > n - i || memcmp(s + i, prefix, pl) != 0) return 0;
    if (i > 0 && is_an((unsigned char) s[i - 1])) return 0;
    size_t j = i + pl;
    while (j < n && (upper_only ? ((s[j] >= 'A' && s[j] <= 'Z') || is_d((unsigned char) s[j])) : tok_ch((unsigned char) s[j]))) j++;
    if (j - i - pl < min) return 0;
    return j;
}

static void detect_tokens(const char* s, size_t n, spans* out) {
    static const struct { const char* p; size_t min; int up; } T[] = {
        { "sk-ant-", 20, 0 }, { "sk-proj-", 20, 0 }, { "sk-", 32, 0 },
        { "ghp_", 30, 0 }, { "gho_", 30, 0 }, { "ghu_", 30, 0 }, { "ghs_", 30, 0 }, { "ghr_", 30, 0 },
        { "github_pat_", 30, 0 }, { "glpat-", 20, 0 },
        { "xoxb-", 10, 0 }, { "xoxa-", 10, 0 }, { "xoxp-", 10, 0 }, { "xoxr-", 10, 0 },
        { "AKIA", 16, 1 }, { "ASIA", 16, 1 }, { "AIza", 30, 0 },
        { NULL, 0, 0 }
    };
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        /* Bloc de clé privée PEM */
        if (c == '-' && n - i > 30 && memcmp(s + i, "-----BEGIN ", 11) == 0) {
            const char* eol = memchr(s + i, '\n', n - i);
            size_t le = eol ? (size_t) (eol - s) : n;
            const char* pk = NULL;
            for (size_t t = i; t + 16 <= le; t++) if (memcmp(s + t, "PRIVATE KEY-----", 16) == 0) { pk = s + t; break; }
            if (pk) {
                for (size_t t = le; t + 9 <= n; t++) {
                    if (memcmp(s + t, "-----END ", 9) == 0) {
                        size_t e = t + 9;
                        while (e + 5 <= n && memcmp(s + e, "-----", 5) != 0 && s[e] != '\n') e++;
                        if (e + 5 <= n && memcmp(s + e, "-----", 5) == 0) {
                            sp_add(out, i, e + 5, SAN_K_SECRET, 0);
                            i = e + 4;
                        }
                        break;
                    }
                }
                continue;
            }
        }
        /* JWT : eyJ….eyJ….signature */
        if (c == 'e' && n - i > 30 && memcmp(s + i, "eyJ", 3) == 0 && (i == 0 || !tok_ch((unsigned char) s[i - 1]))) {
            size_t j = i, parts = 0, seg = 0;
            while (j < n && (tok_ch((unsigned char) s[j]) || s[j] == '.')) {
                if (s[j] == '.') { if (seg < 8) break; parts++; seg = 0; } else seg++;
                j++;
            }
            if (parts == 2 && seg >= 8 && j - i > 40 && memcmp(s + i + 0, "eyJ", 3) == 0) {
                sp_add(out, i, j, SAN_K_SECRET, 0);
                i = j - 1;
                continue;
            }
        }
        /* Authorization: Bearer <jeton> */
        if (c == 'B' && n - i > 24 && memcmp(s + i, "Bearer ", 7) == 0) {
            size_t j = i + 7;
            while (j < n && (tok_ch((unsigned char) s[j]) || strchr("._~+/=", s[j]))) j++;
            if (j - i - 7 >= 16 && secret_value_ok(s + i + 7, j - i - 7, 1)) {
                sp_add(out, i + 7, j, SAN_K_SECRET, 0);
                i = j - 1;
                continue;
            }
        }
        /* Identifiants dans une URL : scheme://user:motdepasse@hôte */
        if (c == ':' && n - i > 3 && s[i + 1] == '/' && s[i + 2] == '/') {
            size_t j = i + 3, colon = 0;
            while (j < n && !strchr("@/ \t\r\n\"'<>", s[j])) { if (s[j] == ':' && !colon) colon = j; j++; }
            if (j < n && s[j] == '@' && colon && j - colon - 1 >= 3 && secret_value_ok(s + colon + 1, j - colon - 1, 1)) {
                sp_add(out, colon + 1, j, SAN_K_SECRET, 0);
                i = j;
                continue;
            }
        }
        for (int k = 0; T[k].p; k++) {
            if ((unsigned char) T[k].p[0] != c) continue;
            size_t e = token_at(s, n, i, T[k].p, T[k].min, T[k].up);
            if (e) {
                sp_add(out, i, e, SAN_K_SECRET, 0);
                i = e - 1;
                break;
            }
        }
    }
}

/* Substitut (créé au besoin) pour le texte réel d'un span. */
static void emit_fake(sbuf* out, const char* v, size_t n, const span* sp, san_stats* st) {
    if (sp->kind == SAN_K_TERM) {
        entry* r = &g_ent[sp->aux];
        if (st) st->terms++;
        if (n == r->rl && memcmp(v, r->real, n) == 0) { sb_put(out, r->fake, r->fl); return; }
        int style = case_style(v, n);
        if (style) {
            /* La variante MAJUSCULE/minuscule doit rester distincte du substitut exact. */
            sbuf t; sb_init(&t);
            put_styled(&t, r->fake, r->fl, style);
            int clash = t.n == r->fl && memcmp(t.p, r->fake, r->fl) == 0;
            if (!clash) { sb_put(out, t.p, t.n); sb_free(&t); return; }
            sb_free(&t);
        }
        int idx = hash_find(SAN_K_VARIANT, v, n);
        if (idx < 0) {
            char f[256];
            int fl = snprintf(f, sizeof f, "%.*sv%d", (int) (r->fl > 200 ? 200 : r->fl), r->fake, ++r->nvariants);
            idx = entry_add(SAN_K_VARIANT, v, n, f, (size_t) fl, 0);
            audit_new(idx);
        }
        sb_put(out, g_ent[idx].fake, g_ent[idx].fl);
        return;
    }
    if (st) {
        if (sp->kind == SAN_K_IP) st->ips++;
        if (sp->kind == SAN_K_EMAIL) st->emails++;
        if (sp->kind == SAN_K_SECRET) st->secrets++;
    }
    int idx = hash_find(sp->kind, v, n);
    if (idx < 0) {
        char f[64];
        if (sp->kind == SAN_K_IP) {
            int k = g_next_ip++;
            int third = k / 254, fourth = k % 254 + 1;
            snprintf(f, sizeof f, "198.%d.%d.%d", 18 + third / 256, third % 256, fourth);
        } else if (sp->kind == SAN_K_EMAIL) {
            snprintf(f, sizeof f, "contact%d@example.com", g_next_email++);
        } else {
            snprintf(f, sizeof f, "SECRET_REDACTED_%d", g_next_secret++);
        }
        idx = entry_add(sp->kind, v, n, f, strlen(f), 0);
        audit_new(idx);
    }
    sb_put(out, g_ent[idx].fake, g_ent[idx].fl);
}

/* Renvoie le nombre de remplacements (0 : out inchangé). */
static int pseudo_into(const char* s, size_t n, sbuf* out, san_stats* st) {
    if (n == 0) return 0;
    spans l = { NULL, 0, 0 };
    if (g_nterms) detect_terms(s, n, &l);
    if (g_detect & SAN_DET_SECRET) { detect_kv_secrets(s, n, &l); detect_tokens(s, n, &l); }
    if (g_detect & SAN_DET_EMAIL) detect_emails(s, n, &l);
    if (g_detect & SAN_DET_IP) detect_ips(s, n, &l);
    if (l.n == 0) { free(l.v); return 0; }
    qsort(l.v, (size_t) l.n, sizeof(span), sp_cmp);
    size_t pos = 0;
    int count = 0;
    for (int k = 0; k < l.n; k++) {
        span* x = &l.v[k];
        if (x->s < pos) continue;            /* chevauche un span déjà retenu */
        sb_put(out, s + pos, x->s - pos);
        emit_fake(out, s + x->s, x->e - x->s, x, st);
        pos = x->e;
        count++;
    }
    sb_put(out, s + pos, n - pos);
    free(l.v);
    return count;
}

void san_pseudo_text(const char* in, size_t n, sbuf* out, san_stats* st) {
    if (!pseudo_into(in, n, out, st)) sb_put(out, in, n);
}

/* ── Restauration ────────────────────────────────────── */

/* Substitut présent en s[i] ? (le plus long d'abord) */
static int fake_at(const char* s, size_t n, size_t i, size_t* len) {
    ilist* l = &g_fake_idx[lc((unsigned char) s[i])];
    for (int k = 0; k < l->n; k++) {
        entry* e = &g_ent[l->v[k]];
        if (e->fl > n - i) continue;
        if (e->ci ? !ci_eq(s + i, e->fake, e->fl) : memcmp(s + i, e->fake, e->fl) != 0) continue;
        size_t j = i + e->fl;
        if (is_d((unsigned char) e->fake[e->fl - 1]) && j < n && is_d((unsigned char) s[j])) continue;
        if (e->kind == SAN_K_IP) {
            if (i > 0 && (is_d((unsigned char) s[i - 1]) || s[i - 1] == '.')) continue;
            if (j + 1 < n && s[j] == '.' && is_d((unsigned char) s[j + 1])) continue;
        }
        *len = e->fl;
        return l->v[k];
    }
    return -1;
}

static void put_real(sbuf* out, const char* m, size_t ml, int idx, int json_escape) {
    entry* e = &g_ent[idx];
    sbuf t; sb_init(&t);
    if (e->kind == SAN_K_TERM && !(ml == e->fl && memcmp(m, e->fake, ml) == 0)) {
        put_styled(&t, e->real, e->rl, case_style(m, ml));
    } else {
        sb_put(&t, e->real, e->rl);
    }
    if (json_escape) json_escape_into(out, t.p, t.n);
    else sb_put(out, t.p, t.n);
    sb_free(&t);
}

static int restore_into(const char* s, size_t n, sbuf* out, int json_escape) {
    size_t pos = 0, i = 0;
    int count = 0;
    while (i < n) {
        size_t fl;
        int idx = g_fake_idx[lc((unsigned char) s[i])].n ? fake_at(s, n, i, &fl) : -1;
        if (idx < 0) { i++; continue; }
        sb_put(out, s + pos, i - pos);
        put_real(out, s + i, fl, idx, json_escape);
        i += fl;
        pos = i;
        count++;
    }
    if (count) sb_put(out, s + pos, n - pos);
    return count;
}

void san_restore_text(const char* in, size_t n, sbuf* out, int json_escape) {
    if (!restore_into(in, n, out, json_escape)) sb_put(out, in, n);
}

/* Position à partir de laquelle il faut retenir le texte : sa fin peut
 * être le début d'un substitut qui se complétera au fragment suivant. */
static size_t hold_from(const char* s, size_t n) {
    size_t lo = n > g_max_fake ? n - g_max_fake : 0;
    for (size_t i = lo; i < n; i++) {
        ilist* l = &g_fake_idx[lc((unsigned char) s[i])];
        size_t rem = n - i;
        for (int k = 0; k < l->n; k++) {
            entry* e = &g_ent[l->v[k]];
            if (rem < e->fl) { if (ci_eq(s + i, e->fake, rem)) return i; }
            else if (rem == e->fl && is_d((unsigned char) e->fake[e->fl - 1]) && ci_eq(s + i, e->fake, rem)) return i;
        }
    }
    return n;
}

/* ── JSON ────────────────────────────────────────────── */

void json_escape_into(sbuf* out, const char* s, size_t n) {
    static const char* H = "0123456789abcdef";
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        const char* rep = NULL;
        char u[7];
        switch (c) {
            case '"':  rep = "\\\""; break;
            case '\\': rep = "\\\\"; break;
            case '\n': rep = "\\n"; break;
            case '\r': rep = "\\r"; break;
            case '\t': rep = "\\t"; break;
            case '\b': rep = "\\b"; break;
            case '\f': rep = "\\f"; break;
            default:
                if (c < 0x20) {
                    u[0] = '\\'; u[1] = 'u'; u[2] = '0'; u[3] = '0'; u[4] = H[c >> 4]; u[5] = H[c & 15]; u[6] = 0;
                    rep = u;
                }
        }
        if (rep) {
            sb_put(out, s + run, i - run);
            sb_puts(out, rep);
            run = i + 1;
        }
    }
    sb_put(out, s + run, n - run);
}

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void put_utf8(sbuf* out, uint32_t cp) {
    if (cp < 0x80) sb_putc(out, (char) cp);
    else if (cp < 0x800) { sb_putc(out, (char) (0xC0 | (cp >> 6))); sb_putc(out, (char) (0x80 | (cp & 0x3F))); }
    else if (cp < 0x10000) {
        sb_putc(out, (char) (0xE0 | (cp >> 12)));
        sb_putc(out, (char) (0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(out, (char) (0x80 | (cp & 0x3F)));
    } else {
        sb_putc(out, (char) (0xF0 | (cp >> 18)));
        sb_putc(out, (char) (0x80 | ((cp >> 12) & 0x3F)));
        sb_putc(out, (char) (0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(out, (char) (0x80 | (cp & 0x3F)));
    }
}

static int hex4(const char* s, size_t n, size_t i, uint32_t* v) {
    if (i + 4 > n) return 0;
    uint32_t r = 0;
    for (int k = 0; k < 4; k++) { int h = hexv((unsigned char) s[i + k]); if (h < 0) return 0; r = r * 16 + (uint32_t) h; }
    *v = r;
    return 1;
}

int json_unescape_into(sbuf* out, const char* s, size_t n) {
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '\\') continue;
        sb_put(out, s + run, i - run);
        if (i + 1 >= n) return -1;
        char c = s[++i];
        switch (c) {
            case '"': sb_putc(out, '"'); break;
            case '\\': sb_putc(out, '\\'); break;
            case '/': sb_putc(out, '/'); break;
            case 'b': sb_putc(out, '\b'); break;
            case 'f': sb_putc(out, '\f'); break;
            case 'n': sb_putc(out, '\n'); break;
            case 'r': sb_putc(out, '\r'); break;
            case 't': sb_putc(out, '\t'); break;
            case 'u': {
                uint32_t cp;
                if (!hex4(s, n, i + 1, &cp)) return -1;
                i += 4;
                if (cp >= 0xD800 && cp < 0xDC00 && i + 6 < n + 0 && s[i + 1] == '\\' && s[i + 2] == 'u') {
                    uint32_t lo;
                    if (hex4(s, n, i + 3, &lo) && lo >= 0xDC00 && lo < 0xE000) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        i += 6;
                    }
                }
                put_utf8(out, cp);
                break;
            }
            default: return -1;
        }
        run = i + 1;
    }
    sb_put(out, s + run, n - run);
    return 0;
}

typedef int (*str_xform)(const char* s, size_t n, sbuf* out, void* ctx);

#define JW_DEPTH 256
#define JW_KEY   40

static int in_list(const char* k, const char** list) {
    if (!list) return 0;
    for (int i = 0; list[i]; i++) if (strcmp(k, list[i]) == 0) return 1;
    return 0;
}

/* Parcourt un document JSON et réécrit les chaînes (valeurs, pas les clés)
 * que fn modifie. Les champs dont la clé figure dans `exempt` (y compris
 * les éléments d'un tableau rangé sous cette clé) sont recopiés tels quels. */
static int json_walk(const char* in, size_t n, sbuf* out, str_xform fn, void* ctx, const char** exempt) {
    static char ctype[JW_DEPTH];
    static int  expect_key[JW_DEPTH];
    static char key[JW_DEPTH][JW_KEY];
    size_t start_n = out->n;
    size_t i = 0;
    while (i < n && (in[i] == ' ' || in[i] == '\t' || in[i] == '\r' || in[i] == '\n')) i++;
    if (i >= n || (in[i] != '{' && in[i] != '[')) return -1;
    sbuf tmp, res;
    sb_init(&tmp);
    sb_init(&res);
    int d = 0, closed = 0;
    i = 0;
    while (i < n) {
        char c = in[i];
        if (c == '"') {
            size_t j = i + 1;
            while (j < n && in[j] != '"') { if (in[j] == '\\') j++; j++; }
            if (j >= n || d == 0) goto bad;
            int is_key = ctype[d - 1] == 'o' && expect_key[d - 1];
            if (is_key) {
                size_t kl = j - i - 1;
                if (kl >= JW_KEY) kl = JW_KEY - 1;
                memcpy(key[d - 1], in + i + 1, kl);
                key[d - 1][kl] = 0;
                sb_put(out, in + i, j + 1 - i);
            } else if (in_list(key[d - 1], exempt)) {
                sb_put(out, in + i, j + 1 - i);
            } else {
                sb_reset(&tmp);
                sb_reset(&res);
                if (json_unescape_into(&tmp, in + i + 1, j - i - 1) == 0 && fn(tmp.p ? tmp.p : "", tmp.n, &res, ctx)) {
                    sb_putc(out, '"');
                    json_escape_into(out, res.p ? res.p : "", res.n);
                    sb_putc(out, '"');
                } else {
                    sb_put(out, in + i, j + 1 - i);
                }
            }
            i = j + 1;
            continue;
        }
        if (c == '{' || c == '[') {
            if (d >= JW_DEPTH || closed) goto bad;
            ctype[d] = c == '{' ? 'o' : 'a';
            expect_key[d] = c == '{';
            if (c == '[') strcpy(key[d], d > 0 ? key[d - 1] : "");
            else key[d][0] = 0;
            d++;
            sb_putc(out, c);
            i++;
            continue;
        }
        if (c == '}' || c == ']') {
            if (d == 0 || ctype[d - 1] != (c == '}' ? 'o' : 'a')) goto bad;
            d--;
            if (d == 0) closed = 1;
            sb_putc(out, c);
            i++;
            continue;
        }
        if (c == ':' && d > 0) expect_key[d - 1] = 0;
        if (c == ',' && d > 0 && ctype[d - 1] == 'o') expect_key[d - 1] = 1;
        /* Recopie groupée jusqu'au prochain caractère structurant. */
        size_t j = i + 1;
        while (j < n && !strchr("\"{}[]:,", in[j])) j++;
        sb_put(out, in + i, j - i);
        i = j;
    }
    if (d != 0 || !closed) goto bad;
    sb_free(&tmp);
    sb_free(&res);
    return 0;
bad:
    sb_free(&tmp);
    sb_free(&res);
    out->n = start_n;
    if (out->p) out->p[out->n] = 0;
    return -1;
}

static int xf_pseudo(const char* s, size_t n, sbuf* out, void* ctx) {
    return pseudo_into(s, n, out, (san_stats*) ctx) > 0;
}

static int xf_restore(const char* s, size_t n, sbuf* out, void* ctx) {
    (void) ctx;
    return restore_into(s, n, out, 0) > 0;
}

static const char* EXEMPT_OUT[] = { "type", "role", "model", "id", "tool_use_id", "signature", "data",
                                    "media_type", "stop_reason", "stop_sequence", NULL };
static const char* EXEMPT_IN[] = { "signature", "data", "id", NULL };

int san_pseudo_json(const char* in, size_t n, sbuf* out, san_stats* st) {
    return json_walk(in, n, out, xf_pseudo, st, EXEMPT_OUT);
}

int san_restore_json(const char* in, size_t n, sbuf* out) {
    if (g_nent == 0) { sb_put(out, in, n); return 0; }
    return json_walk(in, n, out, xf_restore, NULL, EXEMPT_IN);
}

/* ── Lecture ponctuelle de JSON (événements SSE) ─────── */

static size_t skip_ws(const char* s, size_t i, size_t n) {
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    return i;
}

static size_t skip_str(const char* s, size_t i, size_t n) {
    i++;
    while (i < n && s[i] != '"') { if (s[i] == '\\') i++; i++; }
    return i < n ? i + 1 : n;
}

static size_t skip_val(const char* s, size_t i, size_t n) {
    if (i >= n) return n;
    if (s[i] == '"') return skip_str(s, i, n);
    if (s[i] == '{' || s[i] == '[') {
        int depth = 0;
        while (i < n) {
            if (s[i] == '"') { i = skip_str(s, i, n); continue; }
            if (s[i] == '{' || s[i] == '[') depth++;
            if (s[i] == '}' || s[i] == ']') { depth--; if (depth == 0) return i + 1; }
            i++;
        }
        return n;
    }
    while (i < n && !strchr(",}] \t\r\n", s[i])) i++;
    return i;
}

/* Valeur du membre `key` de l'objet de premier niveau : [*vs, *ve). */
static int json_find(const char* s, size_t n, const char* key, size_t* vs, size_t* ve) {
    size_t kl = strlen(key);
    size_t i = skip_ws(s, 0, n);
    if (i >= n || s[i] != '{') return 0;
    i++;
    for (;;) {
        i = skip_ws(s, i, n);
        if (i >= n || s[i] != '"') return 0;
        size_t ks = i + 1, kend = skip_str(s, i, n);
        if (kend >= n) return 0;
        size_t klen = kend - 1 - ks;
        i = skip_ws(s, kend, n);
        if (i >= n || s[i] != ':') return 0;
        i = skip_ws(s, i + 1, n);
        size_t v0 = i, v1 = skip_val(s, i, n);
        if (klen == kl && memcmp(s + ks, key, kl) == 0) { *vs = v0; *ve = v1; return 1; }
        i = skip_ws(s, v1, n);
        if (i >= n || s[i] != ',') return 0;
        i++;
    }
}

static int json_find_str(const char* s, size_t n, const char* key, sbuf* out) {
    size_t vs, ve;
    if (!json_find(s, n, key, &vs, &ve) || ve - vs < 2 || s[vs] != '"') return 0;
    return json_unescape_into(out, s + vs + 1, ve - vs - 2) == 0;
}

static int json_find_raw_is(const char* s, size_t n, const char* key, const char* want) {
    size_t vs, ve;
    if (!json_find(s, n, key, &vs, &ve)) return 0;
    size_t wl = strlen(want);
    return ve - vs == wl + 2 && s[vs] == '"' && memcmp(s + vs + 1, want, wl) == 0;
}

/* ── SSE ─────────────────────────────────────────────── */

typedef struct { int dtype; sbuf pend; } sse_blk;

struct san_sse {
    sbuf     in;        /* octets reçus, pas encore découpés en lignes */
    sbuf     name;      /* « event: » de l'événement en cours */
    sbuf     data;      /* « data: » (lignes jointes par \n) */
    sbuf     other;     /* autres lignes (commentaires, id:, retry:) */
    int      has_name, has_data;
    sse_blk* blk;
    int      nblk;
};

static const char* DTYPE_NAME[] = { "", "text_delta", "thinking_delta", "input_json_delta" };
static const char* DTYPE_FIELD[] = { "", "text", "thinking", "partial_json" };

san_sse* san_sse_new(void) {
    san_sse* s = (san_sse*) calloc(1, sizeof *s);
    if (!s) abort();
    return s;
}

void san_sse_free(san_sse* s) {
    if (!s) return;
    sb_free(&s->in); sb_free(&s->name); sb_free(&s->data); sb_free(&s->other);
    for (int i = 0; i < s->nblk; i++) sb_free(&s->blk[i].pend);
    free(s->blk);
    free(s);
}

static sse_blk* sse_block(san_sse* s, int idx) {
    if (idx < 0 || idx > 4096) return NULL;
    if (idx >= s->nblk) {
        int nn = idx + 8;
        s->blk = (sse_blk*) realloc(s->blk, sizeof(sse_blk) * (size_t) nn);
        if (!s->blk) abort();
        for (int i = s->nblk; i < nn; i++) { s->blk[i].dtype = 0; sb_init(&s->blk[i].pend); }
        s->nblk = nn;
    }
    return &s->blk[idx];
}

static void emit_data_lines(sbuf* out, const char* d, size_t n) {
    size_t a = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i == n || d[i] == '\n') {
            sb_puts(out, "data: ");
            sb_put(out, d + a, i - a);
            sb_putc(out, '\n');
            a = i + 1;
        }
    }
}

static void emit_delta(sbuf* out, int index, int dtype, const char* text, size_t n) {
    sb_printf(out, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,"
                   "\"delta\":{\"type\":\"%s\",\"%s\":\"", index, DTYPE_NAME[dtype], DTYPE_FIELD[dtype]);
    json_escape_into(out, text, n);
    sb_puts(out, "\"}}\n\n");
}

/* Émet la partie sûre (ou tout, si `all`) du texte retenu d'un bloc. */
static void sse_release(san_sse* s, int index, int all, sbuf* out) {
    sse_blk* b = sse_block(s, index);
    if (!b || b->pend.n == 0 || b->dtype == 0) return;
    size_t h = all ? b->pend.n : hold_from(b->pend.p, b->pend.n);
    if (h == 0) return;
    sbuf t; sb_init(&t);
    /* partial_json : le texte est lui-même du JSON, les valeurs réelles y sont échappées. */
    san_restore_text(b->pend.p, h, &t, b->dtype == 3);
    emit_delta(out, index, b->dtype, t.p ? t.p : "", t.n);
    sb_free(&t);
    sb_drop(&b->pend, h);
}

static void sse_flush_all(san_sse* s, sbuf* out) {
    for (int i = 0; i < s->nblk; i++) sse_release(s, i, 1, out);
}

static int json_int(const char* s, size_t n, const char* key) {
    size_t vs, ve;
    if (!json_find(s, n, key, &vs, &ve)) return -1;
    int v = 0;
    for (size_t i = vs; i < ve; i++) { if (!is_d((unsigned char) s[i])) return -1; v = v * 10 + (s[i] - '0'); }
    return v;
}

static void sse_dispatch(san_sse* s, sbuf* out) {
    if (!s->has_data) {
        if (s->other.n || s->has_name) {
            sb_put(out, s->other.p, s->other.n);
            if (s->has_name) { sb_puts(out, "event: "); sb_put(out, s->name.p, s->name.n); sb_putc(out, '\n'); }
            sb_putc(out, '\n');
        }
        goto reset;
    }
    const char* d = s->data.p;
    size_t dn = s->data.n;
    if (json_find_raw_is(d, dn, "type", "content_block_delta")) {
        int index = json_int(d, dn, "index");
        size_t vs, ve;
        if (index >= 0 && json_find(d, dn, "delta", &vs, &ve)) {
            const char* dl = d + vs;
            size_t dll = ve - vs;
            int dtype = 0;
            for (int t = 1; t <= 3; t++) if (json_find_raw_is(dl, dll, "type", DTYPE_NAME[t])) dtype = t;
            sse_blk* b = sse_block(s, index);
            if (dtype && b) {
                if (b->dtype && b->dtype != dtype) sse_release(s, index, 1, out);
                b->dtype = dtype;
                if (json_find_str(dl, dll, DTYPE_FIELD[dtype], &b->pend)) {
                    sb_put(out, s->other.p, s->other.n);
                    sse_release(s, index, 0, out);
                    goto reset;
                }
            }
        }
    } else if (json_find_raw_is(d, dn, "type", "content_block_stop")) {
        sse_release(s, json_int(d, dn, "index"), 1, out);
    } else if (json_find_raw_is(d, dn, "type", "message_delta") || json_find_raw_is(d, dn, "type", "message_stop")) {
        sse_flush_all(s, out);
    }
    /* Événement générique : restauration de ses chaînes, s'il s'agit de JSON. */
    sb_put(out, s->other.p, s->other.n);
    if (s->has_name) { sb_puts(out, "event: "); sb_put(out, s->name.p, s->name.n); sb_putc(out, '\n'); }
    {
        sbuf t; sb_init(&t);
        if (san_restore_json(d, dn, &t) == 0) emit_data_lines(out, t.p ? t.p : "", t.n);
        else { sbuf u; sb_init(&u); san_restore_text(d, dn, &u, 0); emit_data_lines(out, u.p ? u.p : "", u.n); sb_free(&u); }
        sb_free(&t);
    }
    sb_putc(out, '\n');
reset:
    sb_reset(&s->name); sb_reset(&s->data); sb_reset(&s->other);
    s->has_name = s->has_data = 0;
}

static void sse_line(san_sse* s, const char* l, size_t n, sbuf* out) {
    if (n == 0) { sse_dispatch(s, out); return; }
    if (n >= 5 && memcmp(l, "data:", 5) == 0) {
        size_t a = 5;
        if (a < n && l[a] == ' ') a++;
        if (s->has_data) sb_putc(&s->data, '\n');
        sb_put(&s->data, l + a, n - a);
        s->has_data = 1;
        return;
    }
    if (n >= 6 && memcmp(l, "event:", 6) == 0) {
        size_t a = 6;
        if (a < n && l[a] == ' ') a++;
        sb_reset(&s->name);
        sb_put(&s->name, l + a, n - a);
        s->has_name = 1;
        return;
    }
    sb_put(&s->other, l, n);
    sb_putc(&s->other, '\n');
}

void san_sse_feed(san_sse* s, const char* in, size_t n, sbuf* out) {
    sb_put(&s->in, in, n);
    size_t a = 0;
    for (size_t i = 0; i < s->in.n; i++) {
        if (s->in.p[i] != '\n') continue;
        size_t e = i;
        if (e > a && s->in.p[e - 1] == '\r') e--;
        sse_line(s, s->in.p + a, e - a, out);
        a = i + 1;
    }
    sb_drop(&s->in, a);
}

void san_sse_finish(san_sse* s, sbuf* out) {
    if (s->in.n) {
        sse_line(s, s->in.p, s->in.n, out);
        sb_reset(&s->in);
    }
    if (s->has_data || s->has_name || s->other.n) sse_dispatch(s, out);
    sse_flush_all(s, out);
}
