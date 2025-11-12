
import numpy as np
import joblib
import random
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
def train_lightweight_model():
  
    Train a lightweight ML model using simulated traffic data.
    Features: [ICMP_Count, Entropy_Value, Inter_Arrival_Time, Unique_Sources]
    Labels: 0 = Benign, 1 = Malicious
    """
    X = []
    y = []

       for _ in range(500):
        ICMP_Count = random.randint(10, 2000)
        Entropy_Value = round(random.uniform(0.1, 4.0), 2)
        Inter_Arrival_Time = round(random.uniform(0.001, 0.5), 3)
        Unique_Sources = random.randint(1, 50)

       
        Label = 1 if (ICMP_Count > 1000 and Entropy_Value < 1.5) else 0

        X.append([ICMP_Count, Entropy_Value, Inter_Arrival_Time, Unique_Sources])
        y.append(Label)

    model = RandomForestClassifier(n_estimators=25, random_state=42)
    model.fit(X, y)
    joblib.dump(model, "lightweight_ml_model.pkl")
    print("[INFO] Lightweight ML model trained and saved as 'lightweight_ml_model.pkl'.")


def Notify_Controller(Predict_Label, Source_IP):
    print(f"[Controller] Action: DROP or RATE-LIMIT traffic from {Source_IP}")


def Forward_Packet_To_Controller():
    print("[Controller] Forwarding packet to controller (normal operation).")

def Lightweight_ML_Traffic_Classifier(Traffic_Features, Source_IP):
   
    Classifies traffic as Benign or Malicious using a pre-trained ML model.
    Input: Traffic_Features = [ICMP_Count, Entropy_Value, Inter_Arrival_Time, Unique_Sources]
    Output: Label (Benign or Malicious)
 
  
    model = joblib.load("lightweight_ml_model.pkl")

  
    Predict_Label = model.predict([Traffic_Features])[0]

 
    if Predict_Label == 1:
        print(f"[ALERT] Malicious traffic detected from {Source_IP}")
        Notify_Controller(Predict_Label, Source_IP)
    else:
        print(f"[INFO] Benign traffic detected from {Source_IP}")
        Forward_Packet_To_Controller()


if __name__ == "__main__":
    try:
      
        model = joblib.load("lightweight_ml_model.pkl")
        print("[INFO] Loaded existing ML model.")
    except:
      
        train_lightweight_model()

 
    # Format: [ICMP_Count, Entropy_Value, Inter_Arrival_Time, Unique_Sources]
    sample_traffic = [1450, 1.2, 0.01, 10]
    Source_IP = "192.168.1.50"

    print("\n[TEST] Evaluating Sample Traffic:")
    Lightweight_ML_Traffic_Classifier(sample_traffic, Source_IP)
