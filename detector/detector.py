import re
import time
from datetime import datetime
from kubernetes import client, config

PROTECTED_POD = "protected"
NAMESPACE = "default"
WINDOW = 10        # seconds of logs to check each time
THRESHOLD = 50     # more requests than this from one IP = attack

IP_PATTERN = re.compile(r"^(\d+\.\d+\.\d+\.\d+) - - ")

config.load_incluster_config()
v1 = client.CoreV1Api()
quarantined = set()


def find_pod_by_ip(ip):
    for pod in v1.list_namespaced_pod(NAMESPACE).items:
        if pod.status.pod_ip == ip:
            return pod.metadata.name
    return None


def quarantine(pod_name):
    v1.patch_namespaced_pod(
        pod_name, NAMESPACE, {"metadata": {"labels": {"quarantine": "true"}}}
    )


print(f"Detector started. Watching '{PROTECTED_POD}'. "
      f"Rule: more than {THRESHOLD} requests in {WINDOW}s = attack.", flush=True)

while True:
    try:
        logs = v1.read_namespaced_pod_log(
            name=PROTECTED_POD, namespace=NAMESPACE, since_seconds=WINDOW
        )
    except Exception as error:
        print(f"Could not read logs: {error}", flush=True)
        time.sleep(WINDOW)
        continue

    counts = {}
    for line in logs.splitlines():
        match = IP_PATTERN.match(line)
        if match:
            ip = match.group(1)
            counts[ip] = counts.get(ip, 0) + 1

    for ip, count in counts.items():
        if count > THRESHOLD and ip not in quarantined:
            pod_name = find_pod_by_ip(ip)
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print("=" * 55, flush=True)
            print(f"[{now}] ALERT: ATTACK DETECTED on '{PROTECTED_POD}'", flush=True)
            print(f"  {count} requests in {WINDOW}s from {ip} (pod: {pod_name})", flush=True)
            if pod_name:
                quarantine(pod_name)
                print(f"  ACTION: pod '{pod_name}' labeled quarantine=true", flush=True)
            print("=" * 55, flush=True)
            quarantined.add(ip)

    time.sleep(WINDOW)
