import time
import random

def monitor_traffic(source_ip):
    """Simulates monitoring of traffic for the given source IP.
    Returns True if anomaly persists, otherwise False."""
    return random.choice([True, False])

def install_rule(source_ip, rule_type="DROP"):
    """Simulate installation of a flow rule at the SDN controller."""
    print(f"[Controller] Installing {rule_type} rule for Source IP: {source_ip}")

def remove_rule(source_ip):
    """Simulate removal of a flow rule from the SDN controller."""
    print(f"[Controller] Removing flow rule for Source IP: {source_ip}")

def mitigation_process(source_ip, label, timeout_period=10):
    """Handles malicious traffic mitigation using SDN-like logic."""
    print(f"\n[Monitor] Evaluating Source IP: {source_ip} | Label: {label}")

    if label == "Malicious":
        install_rule(source_ip, "DROP")
        print(f"[Timer] Starting timeout period: {timeout_period} seconds")
        start_time = time.time()

        while time.time() - start_time < timeout_period:
            time.sleep(2)
            print(f"[Monitor] Checking traffic for {source_ip}...")
        
        print("[Timer] Timeout expired. Re-evaluating Source IP...")
        anomaly_persists = monitor_traffic(source_ip)

        if anomaly_persists:
            print("[Action] Anomaly persists. Extending timeout or maintaining rule.")
            mitigation_process(source_ip, "Malicious", timeout_period + 5)
        else:
            print("[Action] No anomaly detected. Removing flow rule.")
            remove_rule(source_ip)

    else:
        print("[Info] Source IP behavior is benign. No action required.")

# Example usage
if __name__ == "__main__":
    source_ip = "192.168.1.10"
    label = random.choice(["Benign", "Malicious"])
    mitigation_process(source_ip, label)
