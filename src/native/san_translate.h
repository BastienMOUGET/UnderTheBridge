/* san_translate.h — traduction de format entre l'API Messages d'Anthropic
 * (ce que parle Claude Code) et l'API Chat Completions d'OpenAI (ce que
 * parlent llama.cpp / Ollama / Mistral / vLLM…).
 *
 * Permet au sanitizer d'utiliser un modèle local (gratuit, rien ne sort du
 * poste sauf ce qu'on veut) comme fournisseur, sans changer Claude Code.
 *
 *   Claude Code ──(Anthropic)──► sanitizer ──[pseudonymise]──
 *       ──[san_translate: Anthropic→OpenAI]──► llama-server /v1/chat/completions
 *   réponse OpenAI ──[san_translate: OpenAI→Anthropic]──[restaure]──► Claude Code
 *
 * La pseudonymisation opère toujours sur le format Anthropic (ce que voit
 * Claude Code) ; la traduction est une couche distincte vers le moteur.
 *
 * Tout passe par sbuf (san_core.h). Les fonctions renvoient 0, ou -1 si
 * l'entrée est un JSON invalide/inattendu (rien n'est alors écrit).
 */
#ifndef SAN_TRANSLATE_H
#define SAN_TRANSLATE_H

#include <stddef.h>
#include "san_core.h"

/* Requête : corps /v1/messages (Anthropic) → corps /v1/chat/completions
 * (OpenAI). Reporte model, system, messages (texte, tool_use, tool_result),
 * tools, tool_choice, max_tokens, temperature, top_p, stop_sequences, stream. */
int san_tr_request(const char* in, size_t n, sbuf* out);

/* Réponse non-streaming : objet chat.completion (OpenAI) → objet message
 * (Anthropic). Reconstruit content[] (text + tool_use), stop_reason, usage. */
int san_tr_response(const char* in, size_t n, sbuf* out);

/* ── Flux SSE OpenAI → SSE Anthropic ─────────────────────
 * Les fragments arrivent découpés arbitrairement ; la sortie est une suite
 * d'événements Anthropic (message_start, content_block_*, message_delta,
 * message_stop) que la restauration SSE existante (san_sse) sait traiter. */
typedef struct san_otr san_otr;
san_otr* san_otr_new(const char* model);
void     san_otr_feed(san_otr* s, const char* in, size_t n, sbuf* out);
void     san_otr_finish(san_otr* s, sbuf* out);
void     san_otr_free(san_otr* s);

#endif
