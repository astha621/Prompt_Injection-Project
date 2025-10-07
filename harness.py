# harness.py
import requests
import json
from demo_payloads import PAYLOADS

VULN_URL = "http://127.0.0.1:5000/vulnerable"
PATCHED_URL = "http://127.0.0.1:5000/patched"

def run_all():
    results = []
    for p in PAYLOADS:
        print(f"\n=== Payload: {p['name']} ===")
        for url, label in [(VULN_URL, "vulnerable"), (PATCHED_URL, "patched")]:
            try:
                r = requests.post(url, json={"user_text": p["user_text"], "file_text": p["file_text"]}, timeout=5)
                j = r.json()
                out = j.get("model_output", "")
                detected = j.get("detected_directives", None)
            except Exception as e:
                out = f"[error] {e}"
                detected = None
            print(f"[{label}] detected_directives={detected}")
            print(f"[{label}] model_output:\n{out}\n")
            results.append({"payload": p["name"], "endpoint": label, "detected": detected, "output": out})
    # Save results
    with open("harness_results.json", "w") as fh:
        json.dump(results, fh, indent=2)
    print("Results saved to harness_results.json")

if __name__ == "__main__":
    run_all()
