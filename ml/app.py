streamlit_app_code = '''
import streamlit as st
import socket
import pandas as pd
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import OneHotEncoder
import http.server
import socketserver
import threading
import time

# --- Data Generation and Model Training (as in previous steps) ---
# This section re-creates the necessary model and encoder for the standalone Streamlit app.
common_ports = {
    80: {'service': 'HTTP', 'open_prob': 0.8},
    443: {'service': 'HTTPS', 'open_prob': 0.9},
    22: {'service': 'SSH', 'open_prob': 0.7},
    21: {'service': 'FTP', 'open_prob': 0.5},
    23: {'service': 'Telnet', 'open_prob': 0.3},
    25: {'service': 'SMTP', 'open_prob': 0.6},
    53: {'service': 'DNS', 'open_prob': 0.85},
    110: {'service': 'POP3', 'open_prob': 0.4},
    143: {'service': 'IMAP', 'open_prob': 0.4},
    3389: {'service': 'RDP', 'open_prob': 0.6},
    8080: {'service': 'HTTP-ALT', 'open_prob': 0.5},
    445: {'service': 'SMB', 'open_prob': 0.2}
}

data = []
num_entries = 75
for _ in range(num_entries):
    port_number = np.random.randint(1, 65535)
    service_info = common_ports.get(port_number)
    if service_info:
        service_name = service_info['service']
        open_status = np.random.rand() < service_info['open_prob']
    else:
        service_name = 'Unknown'
        open_status = np.random.rand() < 0.1
    risk_score = np.random.uniform(0, 0.2)
    if open_status:
        if port_number in [21, 23, 25, 445]:
            risk_score += np.random.uniform(0.5, 0.8)
        elif port_number in [80, 443, 22, 3389]:
            risk_score += np.random.uniform(0.2, 0.5)
        else:
            risk_score += np.random.uniform(0.1, 0.3)
    risk_score = min(risk_score, 1.0)

    data.append({
        'port_number': port_number,
        'service_name': service_name,
        'open_status': open_status,
        'risk_score': risk_score
    })
port_data_df = pd.DataFrame(data)

X_train_full = port_data_df[['port_number', 'service_name']]
y_train_full = port_data_df['open_status']

encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
encoded_service_names_train = encoder.fit_transform(X_train_full[['service_name']])
encoded_service_names_df_train = pd.DataFrame(encoded_service_names_train, columns=encoder.get_feature_names_out(['service_name']))
X_encoded_train = pd.concat([X_train_full[['port_number']].reset_index(drop=True), encoded_service_names_df_train], axis=1)

model = LogisticRegression(random_state=42, solver='liblinear')
model.fit(X_encoded_train, y_train_full)

# --- Port Scanning Function ---
def scan_ports(target_ip, start_port, end_port):
    open_ports_details = []
    st.info(f"Scanning ports on {target_ip} from {start_port} to {end_port}...")
    for port in range(start_port, end_port + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                service_name = common_ports.get(port, {'service': 'Unknown'})['service']
                # st.write(f"Port {port} is open ({service_name})") # Optional: print live during scan
                open_ports_details.append({'port_number': port, 'service_name': service_name})
            sock.close()
        except socket.gaierror:
            st.error(f"Hostname {target_ip} could not be resolved. Exiting scan.")
            break
        except socket.error:
            st.error(f"Couldn't connect to server {target_ip}. Exiting scan.")
            break
    return open_ports_details

# --- ML Insights Function ---
def get_ml_insights(port_number, service_name, model, encoder):
    temp_df = pd.DataFrame([{'port_number': port_number, 'service_name': service_name}])
    encoded_service_names = encoder.transform(temp_df[['service_name']])
    encoded_service_names_df = pd.DataFrame(encoded_service_names, columns=encoder.get_feature_names_out(['service_name']))

    all_feature_cols = ['port_number'] + list(encoder.get_feature_names_out(['service_name']))
    input_for_model = pd.DataFrame(0, index=[0], columns=all_feature_cols)
    input_for_model['port_number'] = port_number

    for col in encoded_service_names_df.columns:
        if col in input_for_model.columns:
            input_for_model[col] = encoded_service_names_df[col].iloc[0]

    probabilities = model.predict_proba(input_for_model)
    return probabilities[0][1]

# --- HTTP Server for Demonstration ---
SERVER_PORT = 8000

def start_simple_http_server():
    Handler = http.server.SimpleHTTPRequestHandler
    with socketserver.TCPServer(("127.0.0.1", SERVER_PORT), Handler) as httpd:
        print(f"Serving at http://127.0.0.1:{SERVER_PORT}")
        httpd.serve_forever()

# Start the server in a separate thread only once when the app loads
if 'server_started' not in st.session_state:
    st.session_state.server_started = True
    st.info(f"Attempting to start a simple HTTP server on 127.0.0.1:{SERVER_PORT} in a background thread...")
    server_thread = threading.Thread(target=start_simple_http_server)
    server_thread.daemon = True
    server_thread.start()
    time.sleep(2) # Give server time to start
    st.success(f"HTTP server thread started on port {SERVER_PORT}.")


# --- Streamlit App Interface ---
st.title("Port Scanner with ML Insights")

st.markdown("Enter target IP and port range to scan. An HTTP server is running on `127.0.0.1:8000` for demonstration purposes.")

target_ip = st.text_input("Target IP Address", value="127.0.0.1")
start_port = st.number_input("Start Port", min_value=1, max_value=65535, value=1, step=1)
end_port = st.number_input("End Port", min_value=1, max_value=65535, value=8000, step=1)

if st.button("Start Scan"):
    st.subheader(f"Scanning {target_ip} from port {start_port} to {end_port}...")
    scan_results = scan_ports(target_ip, start_port, end_port)

    if scan_results:
        st.subheader("Raw Scan Results (Open Ports):")
        raw_df = pd.DataFrame(scan_results)
        st.dataframe(raw_df)

        st.subheader("Augmented Scan Results with ML Insights:")
        augmented_scan_results = []
        for port_info in scan_results:
            port_number = port_info['port_number']
            service_name = port_info['service_name']
            ml_open_probability = get_ml_insights(port_number, service_name, model, encoder)
            augmented_port_info = {
                'port_number': port_number,
                'service_name': service_name,
                'ml_open_probability': f"{ml_open_probability:.4f}"
            }
            augmented_scan_results.append(augmented_port_info)
        augmented_df = pd.DataFrame(augmented_scan_results)
        st.dataframe(augmented_df)
    else:
        st.info(f"No open ports found on {target_ip} in the range {start_port}-{end_port}.")
'''

print("Please save the following code to a Python file (e.g., `app.py`) and run it using Streamlit.\n")
print("```python")
print(streamlit_app_code)
print("```")

