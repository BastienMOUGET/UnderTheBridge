#!/usr/bin/env python3
"""Test bout en bout de la traduction de format (phase 3), en --selftest.

  client ──(Anthropic)──► bridge 127.0.0.1:<port+1> ── pseudonymise ── TRADUIT
      ──(OpenAI)──► faux fournisseur lwIP 10.255.0.1:8080 /v1/chat/completions
      ──(OpenAI)──► TRADUIT ── restaure ──► client (Anthropic)

Vérifie que Claude Code (format Anthropic) peut parler à un moteur au format
OpenAI (llama.cpp / Ollama) via le sanitizer, en JSON et en flux, avec
pseudonymisation+restauration intactes.

Usage : sanitizer_openai_e2e.py <chemin/bridge>
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

BRIDGE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "build", "bridge")
failures = 0


def check(name, cond, detail=""):
    global failures
    if cond:
        print(f"[PASS] {name}")
    else:
        failures += 1
        print(f"[FAIL] {name} {detail}")


def post(port, body):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    data = json.dumps(body, ensure_ascii=False).encode()
    c.request("POST", "/v1/messages", body=data,
              headers={"Content-Type": "application/json", "x-api-key": "sk-test", "anthropic-version": "2023-06-01"})
    r = c.getresponse()
    out = r.read()
    c.close()
    return r.status, out


def sse_text(raw):
    txt = ""
    types = []
    for block in raw.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(l[5:].lstrip(" ") for l in block.split("\n") if l.startswith("data:"))
        if not data:
            continue
        try:
            ev = json.loads(data)
        except ValueError:
            continue
        types.append(ev.get("type"))
        if ev.get("type") == "content_block_delta" and ev["delta"].get("type") == "text_delta":
            txt += ev["delta"]["text"]
    return txt, types


def main():
    socks_port = 14080
    port = socks_port + 1
    logf = tempfile.TemporaryFile()
    proc = subprocess.Popen([BRIDGE, "--selftest", "--port", str(socks_port), "--sanitizer-openai"],
                            stdout=logf, stderr=subprocess.STDOUT)
    log = ""
    try:
        ok = False
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                ok = True
                break
            except OSError:
                time.sleep(0.1)
        check("écoute du sanitizer (mode OpenAI)", ok)

        secret_text = "Résume en une ligne : serveur 10.12.4.8, contact jean@acme-industrie.fr"

        # 1. Non-streaming : réponse Anthropic traduite depuis OpenAI
        st, out = post(port, {"model": "claude-x", "max_tokens": 64,
                              "messages": [{"role": "user", "content": secret_text}]})
        resp = json.loads(out)
        check("JSON : statut 200", st == 200, f"{st} {out[:200]}")
        check("JSON : réponse au format Anthropic (pas OpenAI brut)",
              resp.get("type") == "message" and "choices" not in resp and isinstance(resp.get("content"), list), out[:200])
        txt = "".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text")
        check("JSON : texte restauré = message d'origine (pseudonymisation+traduction+restauration)",
              txt == secret_text, f"recu={txt!r}")
        check("JSON : stop_reason présent", resp.get("stop_reason") in ("end_turn", "tool_use", "max_tokens"), str(resp.get("stop_reason")))
        check("JSON : aucune donnée sensible fuitée au client sous forme masquée",
              "198.18." not in out.decode() and "contact1@example.com" not in out.decode(), out[:200])

        # 2. Streaming : flux OpenAI → flux Anthropic
        st, out = post(port, {"model": "claude-x", "max_tokens": 64, "stream": True,
                              "messages": [{"role": "user", "content": secret_text}]})
        txt, types = sse_text(out)
        check("SSE : statut 200", st == 200)
        check("SSE : séquence d'événements Anthropic",
              types[0] == "message_start" and "content_block_delta" in types and types[-1] == "message_stop", str(types[:5]))
        check("SSE : texte restauré = message d'origine", txt == secret_text, f"recu={txt!r}")
        check("SSE : pas de fuite de substitut", "198.18." not in out.decode(), out[:200])

        # 3. Appel d'outil : Anthropic tools → OpenAI functions → retour (le mock ne
        #    renvoie pas d'outil, on vérifie juste que la requête passe sans erreur).
        st, out = post(port, {"model": "claude-x", "max_tokens": 64,
                              "tools": [{"name": "search", "description": "Cherche", "input_schema": {"type": "object", "properties": {}}}],
                              "messages": [{"role": "user", "content": "bonjour"}]})
        check("outils : requête avec tools acceptée (200)", st == 200, f"{st} {out[:150]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        logf.seek(0)
        log = logf.read().decode("utf-8", errors="replace")
        logf.close()

    check("journal : traduction active signalée", "format OpenAI" in log, "")
    check("journal : pseudonymisation effective (IP masquée en vol)", "correspondance ip" in log or "IP" in log, "")

    if failures:
        print("── journal du bridge ──")
        print(log[-3500:])
    print(f"\n{'OK' if failures == 0 else 'ÉCHEC'} — {failures} échec(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
