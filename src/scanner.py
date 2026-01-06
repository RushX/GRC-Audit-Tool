import platform
import subprocess
import re
import yaml
import os
import sys
import hashlib
import json
from datetime import datetime

# --- HELPER: Hashing ---
def generate_evidence_hash(evidence_text):
    return hashlib.sha256(evidence_text.encode('utf-8')).hexdigest()

# --- HELPER: Save Report ---
def save_json_report(results):
    # Ensure artifacts folder exists
    if not os.path.exists("artifacts"):
        os.makedirs("artifacts")

    # Create a filename with a timestamp (e.g., audit_report_2023-10-25.json)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"artifacts/audit_report_{timestamp}.json"
    
    report_data = {
        "scan_time": datetime.now().isoformat(),
        "hostname": platform.node(),
        "os": platform.system(),
        "results": results
    }

    with open(filename, 'w') as f:
        json.dump(report_data, f, indent=4)
    
    print(f"\n📄 Report saved to: {filename}")

# 1. Detect OS
def get_os_type():
    return platform.system()

# 2. Load Config
def load_policy(filepath):
    try:
        with open(filepath, 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print(f"❌ Error: Config file not found at {filepath}")
        sys.exit(1)

# 3. Run the Audit (Updated to RETURN data, not just print)
def run_audit(control, current_os):
    result_data = {
        "control_id": control['id'],
        "name": control['name'],
        "status": "SKIPPED",
        "value_found": None,
        "evidence_hash": None,
        "raw_evidence": None
    }

    if current_os not in control['platforms']:
        print(f"⚠️  Skipping {control['id']} (Not for {current_os})")
        return result_data

    os_config = control['platforms'][current_os]
    cmd = os_config['command']
    pattern = os_config['regex']
    
    print(f"Checking {control['id']}...", end=" ")

    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        output = proc.stdout.strip()
        
        # Hash the raw evidence immediately
        evidence_hash = generate_evidence_hash(output)
        result_data["evidence_hash"] = evidence_hash
        result_data["raw_evidence"] = output # Store raw text for the record

        match = re.search(pattern, output)
        if match:
            actual_value = int(match.group(1))
            expected = control['expected_value']
            operator = control['operator']
            
            result_data["value_found"] = actual_value
            
            # Compliance Logic
            passed = False
            if operator == "<=" and actual_value <= expected: passed = True
            elif operator == ">=" and actual_value >= expected: passed = True
            elif operator == "==" and actual_value == expected: passed = True
                
            result_data["status"] = "PASS" if passed else "FAIL"
            print(f"{result_data['status']}")
            
        else:
            result_data["status"] = "ERROR (Regex No Match)"
            print("❌ Regex Failed")

    except Exception as e:
        result_data["status"] = f"ERROR ({str(e)})"
        print("❌ Script Error")
    
    return result_data

# --- Main Entry Point ---
if __name__ == "__main__":
    print(f"🚀 Starting Compliance Scan on {platform.node()}...\n")
    
    config_path = os.path.join("config", "policy.yaml")
    current_os = get_os_type()
    policy = load_policy(config_path)
    
    # List to hold all our findings
    scan_results = []

    for control in policy['controls']:
        # Run the audit and append the result dictionary to our list
        finding = run_audit(control, current_os)
        scan_results.append(finding)
    
    # Save the final file
    save_json_report(scan_results)