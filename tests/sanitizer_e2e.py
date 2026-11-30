#!/usr/bin/env python3
"""Test bout en bout de la pseudonymisation des requêtes d'IA (--selftest).

  client (ce script) ──HTTP──► bridge 127.0.0.1:<port+1> ── pseudonymisation
      ──► lwIP ──► faux fournisseur 10.255.0.1:8080 (san_mock.c) ──► restauration ──► client

Le faux fournisseur renvoie ce qu'il a reçu : en base64 (/mock/echo-b64,
/mock/headers), on voit exactement ce qui serait parti chez le fournisseur ;
en JSON ou en SSE découpé (/mock/echo-json, /mock/echo-sse), on vérifie que
le client récupère bien ses valeurs réelles.

Usage : sanitizer_e2e.py <chemin/bridge>
"""
import base64
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

# Console Windows (cp1252) : les « → » et les accents feraient planter print().
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BRIDGE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "build", "bridge")
RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sanitizer_rules.txt")
failures = 0

SENSITIVE = ["Acme", "ACME", "Projet Hermes", "Dupont", "10.12.4.8", "jean.dupont@acme-industrie.fr",
             "Sup3rS3cret!", "hunter22", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123"]

REQUEST = {
    "model": "claude-test",
    "max_tokens": 1024,
    "stream": True,
    "system": "Répertoire de travail : D:\\Clients\\Acme\\Projet Hermes",
    "messages": [
        {"role": "user", "content": "Corrige le service ACME de M. Dupont (jean.dupont@acme-industrie.fr)."},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_01", "name": "Read", "input": {"file_path": "D:\\Clients\\Acme\\app.env"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_01",
             "content": "DB_HOST=10.12.4.8\nDB_PASSWORD=Sup3rS3cret!\nURL=postgres://admin:hunter22@10.12.4.8/acme\n"
                        "ANTHROPIC_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123\nclass AcmeBillingService {}\n"
                        "Accents : société, café ☕, \"guillemets\" et \\ antislash\n"}]},
    ],
}


def check(name, cond, detail=""):
    global failures
    if cond:
        print(f"[PASS] {name}")
    else:
        failures += 1
        print(f"[FAIL] {name} {detail}")


def post(port, path, body, headers=None, raw=False):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
    h = {"Content-Type": "application/json", "x-api-key": "sk-test-cle", "anthropic-version": "2023-06-01"}
    h.update(headers or {})
    c.request("POST", path, body=data, headers=h)
    r = c.getresponse()
    out = r.read()
    c.close()
    return r.status, dict(r.getheaders()), out


def sse_events(raw):
    events = []
    for block in raw.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
        name, data = None, []
        for line in block.split("\n"):
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].lstrip(" "))
        if data:
            events.append((name, json.loads("\n".join(data))))
    return events


def wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def start(socks_port, *extra):
    logf = tempfile.TemporaryFile()
    proc = subprocess.Popen([BRIDGE, "--selftest", "--port", str(socks_port), "--sanitizer-rules", RULES, *extra],
                            stdout=logf, stderr=subprocess.STDOUT)
    ok = wait_port(socks_port + 1)
    return proc, logf, ok


def stop(proc, logf):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    logf.seek(0)
    out = logf.read().decode("utf-8", errors="replace")
    logf.close()
    return out


def main():
    proc, logf, ok = start(12080)
    port = 12081
    log = ""
    try:
        check("écoute de la pseudonymisation", ok)
        body_text = json.dumps(REQUEST, ensure_ascii=False)

        # 1. Ce que le fournisseur reçoit
        st, _, out = post(port, "/mock/echo-b64", body_text.encode())
        seen = base64.b64decode(out).decode("utf-8")
        leaked = [s for s in SENSITIVE if s in seen]
        check("fournisseur : aucune donnée sensible reçue", st == 200 and not leaked, f"{st} fuite={leaked}")
        try:
            seen_json = json.loads(seen)
        except ValueError:
            seen_json = None
        check("fournisseur : JSON valide", seen_json is not None)
        check("fournisseur : substituts présents",
              all(x in seen for x in ["Alias1", "ALIAS1", "Projet P1", "198.18.0.1", "contact1@example.com", "SECRET_REDACTED_"]),
              seen[:400])
        check("fournisseur : structure intacte (model, ids, accents)",
              seen_json and seen_json["model"] == "claude-test" and seen_json["messages"][2]["content"][0]["tool_use_id"] == "toolu_01"
              and "société, café ☕" in seen, "")

        # 2. En-têtes transmis
        st, _, out = post(port, "/mock/headers", b"{}", {"Accept-Encoding": "gzip, br"})
        head = base64.b64decode(out).decode("latin-1")
        check("en-têtes : Host du fournisseur", "Host: 10.255.0.1:8080\r\n" in head, head)
        check("en-têtes : clé d'API et version transmises", "x-api-key: sk-test-cle" in head and "anthropic-version: 2023-06-01" in head, head)
        check("en-têtes : compression refusée (identity)", "Accept-Encoding: identity" in head and "gzip" not in head, head)

        # 3. Réponse JSON : le client retrouve ses valeurs
        st, hdrs, out = post(port, "/mock/echo-json", body_text.encode())
        resp = json.loads(out)
        check("JSON : valeurs réelles restaurées", st == 200 and resp["content"][0]["text"] == body_text,
              out[:300])
        check("JSON : en-têtes du fournisseur conservés", hdrs.get("request-id") == "req_mock", str(hdrs))

        # 4. Flux SSE découpé (substituts coupés entre fragments)
        st, hdrs, out = post(port, "/mock/echo-sse", body_text.encode())
        events = sse_events(out)
        text = "".join(e["delta"]["text"] for n, e in events if e.get("type") == "content_block_delta" and e["delta"]["type"] == "text_delta")
        pj = "".join(e["delta"]["partial_json"] for n, e in events if e.get("type") == "content_block_delta" and e["delta"]["type"] == "input_json_delta")
        check("SSE : Content-Type conservé", "text/event-stream" in hdrs.get("Content-Type", ""), str(hdrs))
        check("SSE : texte restauré à l'identique", text == body_text, text[:300])
        try:
            echo = json.loads(pj)["echo"]
        except (ValueError, KeyError):
            echo = None
        check("SSE : JSON d'outil restauré et valide", echo == body_text, pj[:300])
        types = [e["type"] for _, e in events]
        check("SSE : séquence d'événements", types[0] == "message_start" and types[-1] == "message_stop"
              and types.count("content_block_stop") == 2 and "ping" in types, str(types[:6]))
        stop0 = types.index("content_block_stop")
        check("SSE : aucun delta du bloc 0 après sa fin",
              all(not (e.get("type") == "content_block_delta" and e["index"] == 0) for _, e in events[stop0:]))

        # 5. Gros corps (3 Mo)
        big = dict(REQUEST)
        big["messages"] = REQUEST["messages"] + [{"role": "user", "content": ("ligne Acme 10.12.4.8 " * 20 + "\n") * 7000}]
        big_text = json.dumps(big, ensure_ascii=False)
        t0 = time.time()
        st, _, out = post(port, "/mock/echo-json", big_text.encode())
        dt = time.time() - t0
        check(f"gros corps {len(big_text) / 1e6:.1f} Mo aller-retour ({dt:.1f} s)",
              st == 200 and json.loads(out)["content"][0]["text"] == big_text, f"{st}")

        # 6. Erreurs
        st, _, out = post(port, "/mock/echo-b64", b'{"messages": [ "non termin')
        check("JSON invalide → 400, rien envoyé", st == 400 and b"rien n'a" in out, out[:200])
        st, _, out = post(port, "/mock/inconnu", b"{}")
        check("404 du fournisseur relayé", st == 404 and b"not_found_error" in out, out[:200])

        # 7. Client qui abandonne en cours d'envoi, puis requête normale
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"POST /mock/echo-json HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{\"a\":")
        s.close()
        st, _, _ = post(port, "/mock/echo-json", b'{"a":"Acme"}')
        check("abandon client sans effet sur la suite", st == 200)

        # 8. Requêtes simultanées
        results = []

        def worker(i):
            try:
                body = json.dumps({"i": i, "t": f"Acme {i} Dupont 10.12.4.{i}"})
                st, _, out = post(port, "/mock/echo-sse", body.encode())
                ev = sse_events(out)
                txt = "".join(e["delta"]["text"] for _, e in ev if e.get("type") == "content_block_delta" and e["delta"]["type"] == "text_delta")
                results.append(st == 200 and txt == body)
            except Exception as exc:   # noqa: BLE001
                results.append(False)
                print("   ", exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check("20 requêtes SSE simultanées", results.count(True) == 20, f"{results.count(True)}/20")
    finally:
        log = stop(proc, logf)

    check("journal : bilan par requête", "remplacés" in log and "→ 200" in log)
    check("journal : aucune valeur réelle", not any(s in log for s in ["Sup3rS3cret!", "hunter22", "jean.dupont"]),
          "valeur réelle dans le journal")

    # 9. Mode strict (autre instance)
    proc, logf, ok = start(13080, "--sanitizer-strict")
    try:
        st, _, out = post(13081, "/mock/echo-b64", json.dumps(REQUEST).encode())
        check("strict : secret → 403, rien envoyé", st == 403 and b"permission_error" in out, out[:200])
        st, _, out = post(13081, "/mock/echo-b64", b'{"messages":[{"role":"user","content":"Acme 10.12.4.8"}]}')
        check("strict : sans secret → transmis", st == 200 and b"Acme" not in base64.b64decode(out), out[:200])
    finally:
        log2 = stop(proc, logf)

    if failures:
        print("── journal du bridge ──")
        print(log[-5000:])
        print(log2[-2000:])
    print(f"\n{'OK' if failures == 0 else 'ÉCHEC'} — {failures} échec(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
