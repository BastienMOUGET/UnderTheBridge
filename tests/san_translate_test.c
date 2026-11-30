/* Tests de traduction Anthropic ↔ OpenAI (san_translate.c).
 *   gcc -O1 -Wall -Isrc/native tests/san_translate_test.c src/native/san_translate.c src/native/san_core.c -o build/san_translate_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "san_translate.h"

static int failures = 0;
static void check(const char* name, int cond, const char* detail) {
    if (cond) printf("[PASS] %s\n", name);
    else { failures++; printf("[FAIL] %s  %s\n", name, detail ? detail : ""); }
}
static int has(const char* h, const char* n) { return h && strstr(h, n) != NULL; }

int main(void) {
    /* ── Requête Anthropic → OpenAI ── */
    const char* areq =
        "{\"model\":\"claude-x\",\"max_tokens\":256,\"temperature\":0.7,\"stream\":true,"
        "\"system\":[{\"type\":\"text\",\"text\":\"Tu es utile.\"}],"
        "\"tools\":[{\"name\":\"get_weather\",\"description\":\"Météo\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"ville\":{\"type\":\"string\"}}}}],"
        "\"tool_choice\":{\"type\":\"auto\"},"
        "\"messages\":["
        "{\"role\":\"user\",\"content\":\"Quel temps à Lyon ?\"},"
        "{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"Je regarde.\"},{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_weather\",\"input\":{\"ville\":\"Lyon\"}}]},"
        "{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"toolu_1\",\"content\":\"18°C\"}]}"
        "]}";
    sbuf o; sb_init(&o);
    int rc = san_tr_request(areq, strlen(areq), &o);
    check("requête : traduite", rc == 0, NULL);
    check("requête : system → message system", has(o.p, "\"role\":\"system\",\"content\":\"Tu es utile.\""), o.p);
    check("requête : texte user", has(o.p, "\"role\":\"user\",\"content\":\"Quel temps à Lyon ?\""), o.p);
    check("requête : tool_use → tool_calls (arguments = chaîne JSON)",
          has(o.p, "\"tool_calls\":[{\"id\":\"toolu_1\"") && has(o.p, "\"arguments\":\"{\\\"ville\\\":\\\"Lyon\\\"}\""), o.p);
    check("requête : tool_result → message role=tool", has(o.p, "\"role\":\"tool\",\"tool_call_id\":\"toolu_1\",\"content\":\"18°C\""), o.p);
    check("requête : tools → function", has(o.p, "\"type\":\"function\",\"function\":{\"name\":\"get_weather\"") && has(o.p, "\"parameters\":{\"type\":\"object\""), o.p);
    check("requête : tool_choice auto", has(o.p, "\"tool_choice\":\"auto\""), o.p);
    check("requête : params", has(o.p, "\"max_tokens\":256") && has(o.p, "\"temperature\":0.7") && has(o.p, "\"stream\":true"), o.p);
    check("requête : pas de fuite de champs Anthropic", !has(o.p, "input_schema") && !has(o.p, "tool_use_id"), o.p);
    sb_free(&o);

    /* content en chaîne simple */
    sb_init(&o);
    const char* simple = "{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"salut\"}]}";
    san_tr_request(simple, strlen(simple), &o);
    check("requête : content chaîne simple", has(o.p, "\"messages\":[{\"role\":\"user\",\"content\":\"salut\"}]"), o.p);
    sb_free(&o);

    /* JSON invalide refusé */
    sb_init(&o);
    check("requête : JSON invalide → -1", san_tr_request("{\"a\":", 5, &o) == -1 && o.n == 0, NULL);
    sb_free(&o);

    /* ── Réponse OpenAI → Anthropic (non-streaming) ── */
    const char* oresp =
        "{\"id\":\"chatcmpl-9\",\"object\":\"chat.completion\",\"model\":\"qwen2.5\",\"choices\":[{\"index\":0,"
        "\"message\":{\"role\":\"assistant\",\"content\":\"Il fait 18°C à Lyon.\"},\"finish_reason\":\"stop\"}],"
        "\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":9}}";
    sb_init(&o);
    rc = san_tr_response(oresp, strlen(oresp), &o);
    check("réponse : traduite", rc == 0, NULL);
    check("réponse : enveloppe Anthropic", has(o.p, "\"type\":\"message\",\"role\":\"assistant\"") && has(o.p, "\"model\":\"qwen2.5\""), o.p);
    check("réponse : bloc texte", has(o.p, "\"content\":[{\"type\":\"text\",\"text\":\"Il fait 18°C à Lyon.\"}]"), o.p);
    check("réponse : stop_reason end_turn", has(o.p, "\"stop_reason\":\"end_turn\""), o.p);
    check("réponse : usage remappé", has(o.p, "\"input_tokens\":42,\"output_tokens\":9"), o.p);
    sb_free(&o);

    /* réponse avec tool_calls */
    const char* otool =
        "{\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":null,"
        "\"tool_calls\":[{\"id\":\"call_7\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"ville\\\":\\\"Lyon\\\"}\"}}]},"
        "\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":12}}";
    sb_init(&o);
    rc = san_tr_response(otool, strlen(otool), &o);
    check("réponse outil : tool_use reconstruit", rc == 0 && has(o.p, "\"type\":\"tool_use\",\"id\":\"call_7\",\"name\":\"get_weather\""), o.p);
    check("réponse outil : input = objet (pas chaîne)", has(o.p, "\"input\":{\"ville\":\"Lyon\"}"), o.p);
    check("réponse outil : stop_reason tool_use", has(o.p, "\"stop_reason\":\"tool_use\""), o.p);
    sb_free(&o);

    /* ── Flux SSE OpenAI → Anthropic ── */
    {
        sbuf stream; sb_init(&stream);
        /* texte "Bonjour Lyon" en 3 morceaux, puis un appel d'outil, puis finish */
        sb_puts(&stream, "data: {\"id\":\"chatcmpl-s\",\"model\":\"qwen2.5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Bonjour \"}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Lyon\"}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"ville\\\":\"}}]}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Lyon\\\"}\"}}]}}]}\n\n");
        sb_puts(&stream, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"completion_tokens\":7}}\n\n");
        sb_puts(&stream, "data: [DONE]\n\n");

        san_otr* st = san_otr_new("qwen2.5");
        sbuf a; sb_init(&a);
        for (size_t i = 0; i < stream.n; ) {              /* par morceaux de 1..5 octets */
            size_t k = 1 + (i * 2654435761u) % 5;
            if (k > stream.n - i) k = stream.n - i;
            san_otr_feed(st, stream.p + i, k, &a);
            i += k;
        }
        san_otr_finish(st, &a);
        san_otr_free(st);

        check("flux : message_start puis message_stop", has(a.p, "event: message_start") && has(a.p, "event: message_stop"), NULL);
        check("flux : bloc texte ouvert index 0", has(a.p, "\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\""), a.p);
        /* reconstitution du texte */
        sbuf txt; sb_init(&txt);
        const char* key = "\"text_delta\",\"text\":\"";
        for (const char* q = a.p; (q = strstr(q, key)); ) { q += strlen(key); const char* e = q; while (*e && *e != '"') { if (*e=='\\') e++; e++; } json_unescape_into(&txt, q, (size_t)(e-q)); q = e; }
        check("flux : texte reconstitué = « Bonjour Lyon »", txt.p && strcmp(txt.p, "Bonjour Lyon") == 0, txt.p);
        check("flux : bloc outil tool_use", has(a.p, "\"type\":\"tool_use\",\"id\":\"call_9\",\"name\":\"get_weather\""), NULL);
        /* reconstitution des arguments (input_json_delta) */
        sbuf js; sb_init(&js);
        const char* jk = "\"input_json_delta\",\"partial_json\":\"";
        for (const char* q = a.p; (q = strstr(q, jk)); ) { q += strlen(jk); const char* e = q; while (*e && *e != '"') { if (*e=='\\') e++; e++; } json_unescape_into(&js, q, (size_t)(e-q)); q = e; }
        check("flux : arguments reconstitués = {\"ville\":\"Lyon\"}", js.p && strcmp(js.p, "{\"ville\":\"Lyon\"}") == 0, js.p);
        check("flux : stop_reason tool_use", has(a.p, "\"stop_reason\":\"tool_use\""), a.p);
        check("flux : deux content_block_stop (texte + outil)",
              strstr(a.p, "content_block_stop") && strstr(strstr(a.p, "content_block_stop") + 1, "content_block_stop"), NULL);
        sb_free(&txt); sb_free(&js); sb_free(&a); sb_free(&stream);
    }

    printf("\n%s — %d échec(s)\n", failures ? "ÉCHEC" : "OK", failures);
    return failures ? 1 : 0;
}
