
import time
import math
from collections import Counter
from scapy.all import sniff, IP, ICMP

def Lightweight_ML_Classifier(packet_buffer):
    
    A placeholder function for lightweight machine learning classification.
    In real implementation, it would load a trained model and predict labels.
   
    print("[ML] Classifier Invoked: Analyzing Packet Buffer...")
    # Example decision (replace with ML model logic)
    decision = "Malicious"
    if decision == "Malicious":
        print("[Controller] Installing DROP/RATE-LIMIT rule for source IPs.")
    else:
        print("[Controller] Normal traffic detected.")
    return decision

def compute_entropy(source_ips):
    """Compute Shannon entropy of source IP distribution."""
    total = len(source_ips)
    if total == 0:
        return 0.0
    freq = Counter(source_ips)
    entropy = 0.0
    for count in freq.values():
        p_i = count / total
        entropy -= p_i * math.log2(p_i)
    return entropy


def Entropy_Based_Traffic_Monitoring(delta_T=5, Eth=2.0):
   
     
    print("Starting Entropy-Based Traffic Monitoring...")
    while True:
        packet_buffer = []

      
        print(f"\n[Monitoring] Capturing packets for {delta_T} seconds...")
        packets = sniff(filter="icmp", timeout=delta_T)

    
        for pkt in packets:
            if IP in pkt and ICMP in pkt:
                packet_buffer.append(pkt[IP].src)

      
        H = compute_entropy(packet_buffer)
        print(f"[Entropy] Computed Shannon Entropy: {H:.4f}")

     
        if H < Eth:
            Anomaly_Flag = True
            print("[Alert] Low entropy detected — possible ICMP flood attack!")
            Lightweight_ML_Classifier(packet_buffer)
        else:
            Anomaly_Flag = False
            print("[Status] Normal traffic pattern observed.")

     
        packet_buffer.clear()
        time.sleep(1)  # short delay before next monitoring window
if __name__ == "__main__":
    Entropy_Based_Traffic_Monitoring(delta_T=10, Eth=1.5)
