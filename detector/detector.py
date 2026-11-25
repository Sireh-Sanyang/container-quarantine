# Detector: watches the protected app's logs, detects a flood attack,
# alerts the system manager, and labels the attacker for quarantine.
import re                               # regular expressions, to find IP addresses
import time                             # for waiting between checks
from datetime import datetime           # for the time in alerts
from kubernetes import client, config   # official Kubernetes library for Python

# ---------- Settings (the detection rule) ----------
PROTECTED_POD = "protected"   # the pod being watched
NAMESPACE = "default"         # where the pods live
WINDOW = 10                   # check the last 10 seconds of logs each time
THRESHOLD = 50                # more requests than this from one IP = attack

# Finds the IP address at the start of each log line, e.g. "10.42.0.15 - - "
IP_PATTERN = re.compile(r"^(\d+\.\d+\.\d+\.\d+) - - ")

# Connect to Kubernetes using the detector's identity and permissions
config.load_incluster_config()
v1 = client.CoreV1Api()

# Remembers attackers already caught, so we don't alert twice
quarantined = set()


# Turn an IP address into a pod name
def find_pod_by_ip(ip):
    for pod in v1.list_namespaced_pod(NAMESPACE).items:
        if pod.status.pod_ip == ip:
            return pod.metadata.name
    return None


# Add the quarantine=true label to a pod (the firewall uses this label)
def quarantine(pod_name):
    v1.patch_namespaced_pod(
        pod_name, NAMESPACE, {"metadata": {"labels": {"quarantine": "true"}}}
    )


print(f"Detector started. Watching '{PROTECTED_POD}'. "
      f"Rule: more than {THRESHOLD} requests in {WINDOW}s = attack.", flush=True)

# ---------- Main loop: runs every 10 seconds ----------
while True:
    # 1. Read the last 10 seconds of the protected app's logs
    try:
        logs = v1.read_namespaced_pod_log(
            name=PROTECTED_POD, namespace=NAMESPACE, since_seconds=WINDOW
        )
    except Exception as error:
        print(f"Could not read logs: {error}", flush=True)
        time.sleep(WINDOW)
        continue

    # 2. Count requests per IP address
    counts = {}
    for line in logs.splitlines():
        match = IP_PATTERN.match(line)
        if match:
            ip = match.group(1)
            counts[ip] = counts.get(ip, 0) + 1

    # 3. Check each IP against the rule
    for ip, count in counts.items():
        if count > THRESHOLD and ip not in quarantined:
            pod_name = find_pod_by_ip(ip)
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            # 4. Alert the system manager
            print("=" * 55, flush=True)
            print(f"[{now}] ALERT: ATTACK DETECTED on '{PROTECTED_POD}'", flush=True)
            print(f"  {count} requests in {WINDOW}s from {ip} (pod: {pod_name})", flush=True)
            # 5. Label the attacker for quarantine
            if pod_name:
                quarantine(pod_name)
                print(f"  ACTION: pod '{pod_name}' labeled quarantine=true", flush=True)
            print("=" * 55, flush=True)
            quarantined.add(ip)

    # Wait, then check again
    time.sleep(WINDOW)
