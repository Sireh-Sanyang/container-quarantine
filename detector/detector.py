# Detector: measures packets per second (PPS) on the protected app every second.
# If PPS is too high, it finds the attacker from the logs, alerts the system
# manager, and labels the attacker for quarantine (the firewall then blocks it).
import re
import time
from datetime import datetime
from kubernetes import client, config
from kubernetes.stream import stream   # lets us run a command inside a pod

# ---------- Settings (the detection rule) ----------
PROTECTED_POD = "protected"
NAMESPACE = "default"
PPS_THRESHOLD = 100   # more packets per second than this = network attack
CHECK_EVERY = 1       # check every 1 second
COUNTER_FILE = "/sys/class/net/eth0/statistics/rx_packets"

# Finds the IP address at the start of each log line
IP_PATTERN = re.compile(r"^(\d+\.\d+\.\d+\.\d+) - - ")

config.load_incluster_config()
v1 = client.CoreV1Api()
quarantined = set()


# Read the "packets received" counter inside the protected pod
def read_packet_counter():
    output = stream(
        v1.connect_get_namespaced_pod_exec, PROTECTED_POD, NAMESPACE,
        command=["cat", COUNTER_FILE],
        stdout=True, stderr=False, stdin=False, tty=False,
    )
    return int(output.strip())


# Find the IP that sent the most requests in the last 2 seconds
def find_top_sender():
    logs = v1.read_namespaced_pod_log(
        name=PROTECTED_POD, namespace=NAMESPACE, since_seconds=2
    )
    counts = {}
    for line in logs.splitlines():
        match = IP_PATTERN.match(line)
        if match:
            ip = match.group(1)
            counts[ip] = counts.get(ip, 0) + 1
    if not counts:
        return None, 0
    top_ip = max(counts, key=counts.get)
    return top_ip, counts[top_ip]


# Turn an IP address into a pod name
def find_pod_by_ip(ip):
    for pod in v1.list_namespaced_pod(NAMESPACE).items:
        if pod.status.pod_ip == ip:
            return pod.metadata.name
    return None


# Add the quarantine=true label (the firewall blocks pods with it)
def quarantine(pod_name):
    v1.patch_namespaced_pod(
        pod_name, NAMESPACE, {"metadata": {"labels": {"quarantine": "true"}}}
    )


print(f"Detector started. Watching '{PROTECTED_POD}' every {CHECK_EVERY}s. "
      f"Rule: more than {PPS_THRESHOLD} packets/second = attack.", flush=True)

# First reading, so we have something to compare with
previous_count = read_packet_counter()
previous_time = time.time()

# ---------- Main loop: runs every second ----------
while True:
    time.sleep(CHECK_EVERY)

    # 1. Read the counter again and calculate packets per second
    try:
        current_count = read_packet_counter()
    except Exception as error:
        print(f"Could not read packet counter: {error}", flush=True)
        continue
    current_time = time.time()
    pps = int((current_count - previous_count) / (current_time - previous_time))
    previous_count, previous_time = current_count, current_time

    now = datetime.now().strftime("%H:%M:%S")
    print(f"[{now}] PPS: {pps}", flush=True)

    # 2. Too many packets? Then it's a network attack
    if pps > PPS_THRESHOLD:
        ip, requests = find_top_sender()
        if ip and ip not in quarantined:
            pod_name = find_pod_by_ip(ip)
            # 3. Alert the system manager
            print("=" * 55, flush=True)
            print(f"[{now}] ALERT: NETWORK ATTACK on '{PROTECTED_POD}'", flush=True)
            print(f"  {pps} packets/second (limit {PPS_THRESHOLD})", flush=True)
            print(f"  Source: {ip} (pod: {pod_name}), "
                  f"{requests} requests in the last 2s", flush=True)
            # 4. Quarantine the attacker
            if pod_name:
                quarantine(pod_name)
                print(f"  ACTION: pod '{pod_name}' labeled quarantine=true", flush=True)
            print("=" * 55, flush=True)
            quarantined.add(ip)
