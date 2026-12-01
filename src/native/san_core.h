/* san_core.h — moteur de pseudonymisation (sans réseau, sans GC).
 *
 * Sortant (vers le fournisseur d'IA) : les données sensibles sont
 * remplacées par des valeurs de substitution stables (« Acme » → « Alias1 »,
 * 10.12.4.8 → 198.18.0.1, jean@acme.fr → contact1@example.com, secrets →
 * SECRET_REDACTED_1). Entrant : l'opération inverse, y compris au fil d'un
 * flux SSE découpé arbitrairement.
 *
 * La table de correspondance vit le temps du processus : une même valeur
 * reçoit toujours le même substitut, ce qui garde l'historique d'une
 * conversation cohérent (et le cache de prompt du fournisseur efficace).
 *
 * Mono-thread, comme le reste du bridge.
 */
#ifndef SAN_CORE_H
#define SAN_CORE_H

#include <stddef.h>
#include <stdint.h>

/* ── Tampon d'octets extensible ─────────────────────── */
typedef struct {
    char*  p;
    size_t n;
    size_t cap;
} sbuf;

void sb_init(sbuf* b);
void sb_free(sbuf* b);
void sb_reset(sbuf* b);
void sb_put(sbuf* b, const char* s, size_t n);
void sb_puts(sbuf* b, const char* s);
void sb_putc(sbuf* b, char c);
void sb_printf(sbuf* b, const char* fmt, ...);
void sb_drop(sbuf* b, size_t n);           /* retire n octets en tête */

/* ── Détecteurs ─────────────────────────────────────── */
#define SAN_DET_IP      1
#define SAN_DET_EMAIL   2
#define SAN_DET_SECRET  4
#define SAN_DET_ALL     7

enum { SAN_K_TERM = 1, SAN_K_VARIANT, SAN_K_IP, SAN_K_EMAIL, SAN_K_SECRET };

typedef struct {
    int terms;
    int ips;
    int emails;
    int secrets;
} san_stats;

/* Journal d'audit : appelé à chaque nouvelle correspondance. `masked`
 * ne contient jamais la valeur réelle complète. */
typedef void (*san_audit_fn)(int kind, const char* fake, const char* masked);

void        san_core_init(int detect_flags);
void        san_core_set_audit(san_audit_fn fn);
/* Ajoute un terme du dictionnaire ; replacement NULL/"" → « AliasN ». */
int         san_core_add_term(const char* term, const char* replacement);
/* Fichier de règles : un terme par ligne, « terme => remplacement »
 * optionnel, « # » commente. Renvoie le nombre de termes, -1 si erreur. */
int         san_core_load_rules(const char* path, char* err, int errlen);
int         san_core_term_count(void);
int         san_core_mapping_count(void);
const char* san_kind_name(int kind);
/* Table de correspondance détectée (ip/email/secret…) en JSON, pour le
 * tableau de bord local. Secrets masqués. */
void        san_core_dump_mappings(sbuf* out);

/* ── Transformations ────────────────────────────────── */
/* Corps JSON sortant : toutes les chaînes (hors clés et champs exemptés :
 * type, role, model, id, signature, data…) passent par les détecteurs.
 * Renvoie 0, ou -1 si le JSON est invalide (rien n'est alors écrit). */
int  san_pseudo_json(const char* in, size_t n, sbuf* out, san_stats* st);
void san_pseudo_text(const char* in, size_t n, sbuf* out, san_stats* st);

/* Corps entrant : substituts → valeurs réelles. */
int  san_restore_json(const char* in, size_t n, sbuf* out);
/* json_escape : les valeurs réelles sont échappées pour une chaîne JSON
 * (texte d'un partial_json, par exemple). */
void san_restore_text(const char* in, size_t n, sbuf* out, int json_escape);

/* ── Flux SSE (format Messages d'Anthropic) ──────────── */
typedef struct san_sse san_sse;
san_sse* san_sse_new(void);
void     san_sse_feed(san_sse* s, const char* in, size_t n, sbuf* out);
void     san_sse_finish(san_sse* s, sbuf* out);
void     san_sse_free(san_sse* s);

/* ── Utilitaires JSON (exposés pour les tests) ──────── */
void json_escape_into(sbuf* out, const char* s, size_t n);
int  json_unescape_into(sbuf* out, const char* s, size_t n);   /* s sans guillemets */

#endif
