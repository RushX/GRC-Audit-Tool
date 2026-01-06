import json
import hashlib
import hmac
import re
import os

# --- PRIVATE CONFIGURATION ---
SECRET_KEY = b"MY_SUPER_SECRET_AUDIT_KEY_2026"

POLICY = {
    "SYS-001": {
        "name": "Max Password Age",
        "regex": r"Maximum password age \(days\):[\s\t]*(\d+)",
        "expected": 90,
        "operator": "<="
    }
}

def verify_hmac(raw_text, provided_sig):
    calculated = hmac.new(SECRET_KEY, raw_text.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(calculated, provided_sig)

def process_evidence_folder(folder_path):
    """Processes a single machine's evidence folder"""
    evidence_file = os.path.join(folder_path, "raw_evidence.json")
    
    if not os.path.exists(evidence_file):
        print(f"Skipping {folder_path} (No raw_evidence.json found)")
        return

    # 1. Load Data
    with open(evidence_file, "r") as f:
        raw_pkg = json.load(f)
    
    hostname = raw_pkg['meta']['hostname']
    print(f"   > Processing {hostname}...", end=" ")

    final_report = {
        "scan_time": raw_pkg['meta']['timestamp'],
        "hostname": hostname,
        "os": raw_pkg['meta']['os'],
        "results": []
    }

    tamper_count = 0
    fail_count = 0

    # 2. Analyze Each Item
    for item in raw_pkg['raw_data']:
        control_id = item['control_id']
        raw = item['raw_output']
        sig = item['hmac']
        
        result_entry = {
            "control_id": control_id,
            "name": "Unknown Control",
            "status": "UNKNOWN",
            "value_found": None,
            "evidence_hash": sig,
            "raw_evidence": raw
        }

        # Security Check
        if not verify_hmac(raw, sig):
            result_entry["status"] = "TAMPERED"
            result_entry["notes"] = "HMAC Mismatch"
            tamper_count += 1
        
        # Logic Check
        elif control_id in POLICY:
            rule = POLICY[control_id]
            result_entry["name"] = rule["name"]
            
            match = re.search(rule["regex"], raw, re.IGNORECASE)
            if match:
                val = int(match.group(1))
                result_entry["value_found"] = val
                
                if rule["operator"] == "<=" and val <= rule["expected"]:
                    result_entry["status"] = "PASS"
                elif rule["operator"] == ">=" and val >= rule["expected"]:
                    result_entry["status"] = "PASS"
                else:
                    result_entry["status"] = "FAIL"
                    fail_count += 1
            else:
                result_entry["status"] = "ERROR (Regex)"
        
        final_report["results"].append(result_entry)

    # 3. Save Final Report INSIDE the machine's folder
    output_path = os.path.join(folder_path, "final_report.json")
    with open(output_path, "w") as f:
        json.dump(final_report, f, indent=4)

    # Status summary for the terminal
    if tamper_count > 0:
        print(f"TAMPERING DETECTED ({tamper_count} items)")
    elif fail_count > 0:
        print(f"Issues Found ({fail_count} failures)")
    else:
        print(f"Clean")

def main():
    print(f"    Audit Verifier Starting...")
    print(f"    Scanning directory: {os.getcwd()}\n")
    
    # scan for all folders starting with 'evidence_'
    found_any = False
    for item in os.listdir("."):
        if os.path.isdir(item) and item.startswith("evidence_"):
            found_any = True
            print(f"📂 Found Batch: {item}")
            process_evidence_folder(item)
            
    if not found_any:
        print("   No 'evidence_*' folders found. Run the collector first!")

if __name__ == "__main__":
    main()