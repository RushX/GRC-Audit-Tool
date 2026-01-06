import platform
import subprocess
import re
import yaml
import os
import sys

# 1. Detect OS
def get_os_type():
    os_name = platform.system()
    print(f"🖥️  Detected OS: {os_name}")
    return os_name

# 2. Load Config
def load_policy(filepath):
    try:
        with open(filepath, 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print(f"❌ Error: Config file not found at {filepath}")
        sys.exit(1)

# 3. Run the Audit
def run_audit(control, current_os):
    # Check if this control exists for this OS
    if current_os not in control['platforms']:
        print(f"⚠️  Skipping {control['id']}: No logic defined for {current_os}")
        return

    # Extract command and regex
    os_config = control['platforms'][current_os]
    cmd = os_config['command']
    pattern = os_config['regex']
    
    print(f"\n--- Checking Control: {control['id']} ({control['name']}) ---")
    print(f"Running command: {cmd}")

    try:
        # Run the command
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode != 0:
            print(f"❌ Command failed: {result.stderr.strip()}")
            return

        output = result.stdout.strip()
        print(f"📝 Raw Output:\n{output}")
        
        # Verify using Regex
        match = re.search(pattern, output)
        if match:
            actual_value = int(match.group(1))
            expected = control['expected_value']
            operator = control['operator']
            
            # Simple logic check
            passed = False
            if operator == "<=" and actual_value <= expected:
                passed = True
            elif operator == ">=" and actual_value >= expected:
                passed = True
            elif operator == "==" and actual_value == expected:
                passed = True
                
            status = "✅ PASS" if passed else "❌ FAIL"
            print(f"Result: {status} (Found: {actual_value}, Expected: {operator} {expected})")
        else:
            print(f"⚠️  Could not find value using regex: {pattern}")

    except Exception as e:
        print(f"Error execution: {e}")

# --- Entry Point ---
if __name__ == "__main__":
    # Ensure we look for config relative to this script or root
    config_path = os.path.join("config", "policy.yaml")
    
    current_os = get_os_type()
    policy = load_policy(config_path)
    
    for control in policy['controls']:
        run_audit(control, current_os)