/* Tests unitaires du moteur de pseudonymisation (src/native/san_core.c).
 *
 *   gcc -O1 -Wall -Isrc/native tests/san_core_test.c src/native/san_core.c -o build/san_core_test
 *   build/san_core_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "san_core.h"

static int failures = 0;

static void check(const char* name, int cond, const char* detail) {
    if (cond) printf("[PASS] %s\n", name);
    else { failures++; printf("[FAIL] %s %s\n", name, detail ? detail : ""); }
}

static int contains(const char* h, const char* n) { return h && strstr(h, n) != NULL; }

static char* pseudo_text(const char* s) {
    sbuf o; sb_init(&o);
    san_pseudo_text(s, strlen(s), &o, NULL);
    return o.p ? o.p : strdup("");
}

static char* restore_text(const char* s, int esc) {
    sbuf o; sb_init(&o);
    san_restore_text(s, strlen(s), &o, esc);
    return o.p ? o.p : strdup("");
}

static void roundtrip(const char* name, const char* s) {
    char* p = pseudo_text(s);
    char* r = restore_text(p, 0);
    check(name, strcmp(r, s) == 0, r);
    free(p); free(r);
}

/* Réassemble le texte d'un flux SSE restauré (tous les text_delta). */
static void collect_deltas(const char* sse, const char* field, sbuf* text) {
    char key[32];
    snprintf(key, sizeof key, "\"%s\":\"", field);
    const char* p = sse;
    while ((p = strstr(p, key)) != NULL) {
        p += strlen(key);
        const char* e = p;
        while (*e && *e != '"') { if (*e == '\\') e++; e++; }
        json_unescape_into(text, p, (size_t) (e - p));
        p = e;
    }
}

int main(void) {
    san_core_init(SAN_DET_ALL);
    san_core_add_term("Acme", NULL);
    san_core_add_term("Projet Hermes", "Projet P1");
    san_core_add_term("bmouget", "user1");

    /* ── Termes ── */
    char* p = pseudo_text("Le client Acme (ACME, acme) finance le Projet Hermes.");
    check("termes remplacés", !contains(p, "Acme") && !contains(p, "ACME") && !contains(p, "acme") && !contains(p, "Hermes"), p);
    check("variantes de casse", contains(p, "Alias1") && contains(p, "ALIAS1") && contains(p, "alias1"), p);
    free(p);
    roundtrip("aller-retour termes", "Le client Acme (ACME, acme, AcMe) finance le Projet Hermes : AcmeBillingService.");
    p = pseudo_text("class AcmeBillingService {}");
    check("terme dans un identifiant", contains(p, "Alias1BillingService"), p);
    free(p);
    p = pseudo_text("C:\\Users\\bmouget\\src");
    check("chemin utilisateur", contains(p, "C:\\Users\\user1\\src"), p);
    free(p);

    /* ── IP ── */
    p = pseudo_text("serveur 10.12.4.8 et 10.12.4.80, boucle 127.0.0.1, masque 255.255.255.0, version v1.2.3.4");
    check("IP remplacées", !contains(p, "10.12.4.8 ") && !contains(p, "10.12.4.80"), p);
    check("IP non sensibles gardées", contains(p, "127.0.0.1") && contains(p, "255.255.255.0") && contains(p, "v1.2.3.4"), p);
    free(p);
    roundtrip("aller-retour IP", "a=10.12.4.8 b=10.12.4.80 c=192.168.1.1");
    p = pseudo_text("x 10.12.4.8");
    char* r = restore_text("198.18.0.12 n'est pas un substitut, 198.18.0.1 si", 0);
    check("IP : pas de restauration partielle", contains(r, "198.18.0.12") && contains(r, "10.12.4.8 si"), r);
    free(p); free(r);

    /* ── E-mails ── */
    p = pseudo_text("contact jean.dupont@acme-industrie.fr ; doc user@example.com ; git@github.com:org/r.git");
    check("e-mail remplacé", !contains(p, "jean.dupont") && contains(p, "@example.com"), p);
    check("e-mails de doc et git gardés", contains(p, "user@example.com") && contains(p, "git@github.com"), p);
    free(p);

    /* ── Secrets ── */
    p = pseudo_text("DB_PASSWORD=Sup3rS3cret!\napi_key: \"abcd-1234-efgh\"\nServer=db;Password=Xy12zz;\n"
                    "token = request.headers['x']\npassword = None\nmax_tokens: 1024\n"
                    "url = postgres://admin:hunter22@db.local/app\n");
    check("secret .env", !contains(p, "Sup3rS3cret!"), p);
    check("secret yaml/json", !contains(p, "abcd-1234-efgh"), p);
    check("secret chaîne de connexion", !contains(p, "Xy12zz"), p);
    check("secret dans une URL", !contains(p, "hunter22") && contains(p, "admin:SECRET_REDACTED_"), p);
    check("code non pris pour un secret", contains(p, "request.headers['x']") && contains(p, "password = None") && contains(p, "max_tokens: 1024"), p);
    free(p);
    p = pseudo_text("key AKIAIOSFODNN7EXAMPLE and sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123 and ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    check("jetons connus", !contains(p, "AKIAIOSFODNN7EXAMPLE") && !contains(p, "sk-ant-api03") && !contains(p, "ghp_abc"), p);
    free(p);
    p = pseudo_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----\nfin");
    check("clé privée PEM", !contains(p, "MIIEow") && contains(p, "fin"), p);
    free(p);
    roundtrip("aller-retour secrets", "DB_PASSWORD=Sup3rS3cret!\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");

    /* ── JSON (requête Messages) ── */
    const char* req =
        "{\"model\":\"claude-x\",\"system\":\"cwd C:\\\\Users\\\\bmouget\\\\Acme\",\"messages\":[{\"role\":\"user\",\"content\":["
        "{\"type\":\"tool_result\",\"tool_use_id\":\"toolu_1\",\"content\":\"host 10.12.4.8\\npassword=\\\"P@ss\\\\word9\\\"\"},"
        "{\"type\":\"image\",\"source\":{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"AcmeAcme\"}}]}],"
        "\"max_tokens\":1024}";
    sbuf o; sb_init(&o);
    san_stats st = {0, 0, 0, 0};
    int rc = san_pseudo_json(req, strlen(req), &o, &st);
    check("JSON valide accepté", rc == 0, NULL);
    check("JSON : valeurs pseudonymisées", !contains(o.p, "bmouget") && !contains(o.p, "10.12.4.8") && !contains(o.p, "P@ss"), o.p);
    check("JSON : champs exemptés intacts", contains(o.p, "\"model\":\"claude-x\"") && contains(o.p, "\"data\":\"AcmeAcme\"")
          && contains(o.p, "\"tool_use_id\":\"toolu_1\""), o.p);
    check("JSON : statistiques", st.secrets == 1 && st.ips == 1 && st.terms >= 2, NULL);
    sbuf back; sb_init(&back);
    rc = san_restore_json(o.p, o.n, &back);
    check("JSON : restauration = original", rc == 0 && strcmp(back.p, req) == 0, back.p);
    sb_free(&o); sb_free(&back);
    sb_init(&o);
    check("JSON invalide refusé", san_pseudo_json("{\"a\":\"x", 7, &o, NULL) == -1 && o.n == 0, NULL);
    check("JSON : texte brut refusé", san_pseudo_json("bonjour", 7, &o, NULL) == -1, NULL);
    sb_free(&o);

    /* ── SSE découpé : substituts coupés entre fragments ── */
    {
        /* Le modèle « écrit » des substituts ; le flux arrive par 1 à 7 octets. */
        const char* fake_text = "Voici Alias1Service sur 198.18.0.1 pour ALIAS1, mot de passe SECRET_REDACTED_1.";
        const char* fake_json = "{\"path\":\"C:\\\\Users\\\\user1\\\\Alias1.cs\",\"pw\":\"SECRET_REDACTED_1\"}";
        sbuf stream; sb_init(&stream);
        sb_puts(&stream, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n");
        sb_puts(&stream, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n");
        for (size_t i = 0; i < strlen(fake_text); i += 3) {
            sb_puts(&stream, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"");
            json_escape_into(&stream, fake_text + i, strlen(fake_text + i) < 3 ? strlen(fake_text + i) : 3);
            sb_puts(&stream, "\"}}\n\n");
        }
        sb_puts(&stream, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n");
        sb_puts(&stream, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_9\",\"name\":\"Write\",\"input\":{}}}\n\n");
        for (size_t i = 0; i < strlen(fake_json); i += 5) {
            sb_puts(&stream, "event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"");
            json_escape_into(&stream, fake_json + i, strlen(fake_json + i) < 5 ? strlen(fake_json + i) : 5);
            sb_puts(&stream, "\"}}\r\n\r\n");
        }
        sb_puts(&stream, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n");
        sb_puts(&stream, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");

        san_sse* sse = san_sse_new();
        sbuf out; sb_init(&out);
        for (size_t i = 0; i < stream.n; ) {
            size_t k = 1 + (i * 7919) % 7;
            if (k > stream.n - i) k = stream.n - i;
            san_sse_feed(sse, stream.p + i, k, &out);
            i += k;
        }
        san_sse_finish(sse, &out);
        san_sse_free(sse);

        sbuf text; sb_init(&text);
        collect_deltas(out.p, "text", &text);
        char* expect = restore_text(fake_text, 0);
        check("SSE text_delta : texte restauré", text.p && strcmp(text.p, expect) == 0, text.p);
        check("SSE : plus aucun substitut", !contains(text.p, "Alias1") && !contains(text.p, "198.18.") && !contains(text.p, "SECRET_REDACTED"), text.p);
        free(expect);
        sbuf pj; sb_init(&pj);
        collect_deltas(out.p, "partial_json", &pj);
        check("SSE input_json_delta : JSON restauré", pj.p && strstr(pj.p, "\\\\Users\\\\bmouget\\\\Acme.cs") && strstr(pj.p, "Sup3rS3cret!")
              && !contains(pj.p, "SECRET_REDACTED"), pj.p);
        check("SSE : événements conservés", contains(out.p, "message_start") && contains(out.p, "\"id\":\"toolu_9\"")
              && contains(out.p, "message_stop"), NULL);
        int stop_after = 0;
        const char* last_delta0 = NULL;
        for (const char* q = out.p; (q = strstr(q, "\"index\":0,\"delta\"")) != NULL; q++) last_delta0 = q;
        const char* stop0 = strstr(out.p, "{\"type\":\"content_block_stop\",\"index\":0}");
        stop_after = last_delta0 && stop0 && stop0 > last_delta0;
        check("SSE : dernier delta avant content_block_stop", stop_after, NULL);
        sb_free(&text); sb_free(&pj); sb_free(&out); sb_free(&stream);
    }

    /* ── Restauration : JSON échappé dans partial_json ── */
    r = restore_text("\"pw\":\"SECRET_REDACTED_1\"", 1);
    check("échappement JSON des valeurs restaurées", contains(r, "Sup3rS3cret!"), r);
    free(r);

    printf("\n%s — %d échec(s), %d correspondances, %d termes\n", failures ? "ÉCHEC" : "OK", failures,
           san_core_mapping_count(), san_core_term_count());
    return failures ? 1 : 0;
}
