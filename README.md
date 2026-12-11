# container-quarantine

**Automatic attack detection and isolation on Kubernetes.**

A detector watches a protected web service every second. When traffic suddenly spikes, it finds the attacking pod, alerts the system manager, and puts the attacker in quarantine. A Kubernetes firewall then cuts the attacker off completely, and the protected service keeps running.

> Final-year Computer Engineering project, Atatürk University (2026–2027), by Sireh Sanyang.

---

## How it works

```mermaid
flowchart LR
    A[attacker pod] -- "flood of HTTP requests" --> P[protected pod<br/>Flask API :5000]
    D[detector pod] -- "1. reads packet counter every 1s" --> P
    D -- "2. reads access logs, finds top sender IP" --> P
    D -- "3. ALERT" --> M[System manager<br/>detector logs]
    D -- "4. labels quarantine=true" --> A
    F[quarantine-firewall<br/>NetworkPolicy] -. "blocks all traffic in and out" .-> A
```

1. **Measure.** Every second, the detector reads the protected pod's received-packets counter (`/sys/class/net/eth0/statistics/rx_packets`) and works out **packets per second (PPS)**.
2. **Detect.** If PPS goes above **100**, it treats this as a network attack. The rule is simple and written by hand, with no AI model, so every decision can be explained.
3. **Identify.** It reads the protected app's access logs from the last 2 seconds, finds the IP address that sent the most requests, and matches that IP to a pod.
4. **Alert.** It prints an alert for the system manager with the PPS, the limit, the source IP and the pod name.
5. **Isolate.** It adds the label `quarantine=true` to the attacker pod. The `quarantine-firewall` NetworkPolicy applies to every pod with that label and allows **no** traffic in or out, so the attack stops straight away.

### Real output

From [`notes/pps-run1.txt`](notes/pps-run1.txt):

```
[12:58:39] PPS: 0
[12:58:40] PPS: 112
=======================================================
[12:58:40] ALERT: NETWORK ATTACK on 'protected'
  112 packets/second (limit 100)
  Source: 10.42.0.12 (pod: attacker), 18 requests in the last 2s
  ACTION: pod 'attacker' labeled quarantine=true
=======================================================
[12:58:41] PPS: 40
[12:58:42] PPS: 0
```

The attack was detected and the attacker quarantined within the first second of the spike. Traffic dropped to zero one second later.

---

## Project structure

```
container-quarantine/
├── protected-system/api/   # The protected service: Flask API (/, /health, /login)
├── attacker/               # Flood attacker: about 50 requests/second to http://protected:5000/
├── detector/               # The detector: PPS rule, alert, quarantine
├── k8s/
│   ├── protected.yaml          # Protected pod
│   ├── protected-service.yaml  # Service: fixed address http://protected:5000
│   ├── attacker.yaml           # Attacker pod
│   ├── detector.yaml           # Detector pod (runs as the "detector" service account)
│   ├── permissions.yaml        # RBAC: only the permissions the detector needs
│   └── firewall.yaml           # NetworkPolicy that isolates quarantine=true pods
├── scripts/setup.sh        # Rebuilds the cluster and images from scratch
└── notes/                  # Test run logs
```

### Least-privilege permissions

The detector doesn't run as an admin. [`k8s/permissions.yaml`](k8s/permissions.yaml) gives its service account only what it needs:

| Permission | Why |
| --- | --- |
| `pods`: get, list, patch | Find the attacker pod by IP, and add the quarantine label |
| `pods/log`: get | Read the protected app's access logs |
| `pods/exec`: create, get | Read the packet counter inside the protected pod |

---

## Tech stack

- **Python 3.12**: Flask (protected API), the Kubernetes Python client (detector), and the standard library only (attacker)
- **k3s via k3d**: lightweight Kubernetes running inside Docker
- **Docker**: one image per component
- **Kubernetes NetworkPolicy + RBAC**: firewall and permissions
- Developed and tested in **GitHub Codespaces**

---

## Run it yourself

### Requirements

- Docker
- [k3d](https://k3d.io/)
- `kubectl`

### 1. Build the cluster and images

```bash
bash scripts/setup.sh
```

This deletes any old `fyp` cluster, creates a new one, builds the three images and imports them into the cluster. In Codespaces, run it every time the codespace starts.

### 2. Start the protected service, firewall and detector

Order matters: the detector needs its permissions first, and the protected pod has to be running before the detector starts watching it.

```bash
kubectl apply -f k8s/permissions.yaml -f k8s/firewall.yaml \
              -f k8s/protected.yaml -f k8s/protected-service.yaml
kubectl wait --for=condition=Ready pod/protected --timeout=60s

kubectl apply -f k8s/detector.yaml
kubectl logs -f detector
```

You should see `PPS: 0` every second.

### 3. Launch the attack (second terminal)

```bash
kubectl apply -f k8s/attacker.yaml
```

The attacker waits 10 seconds, then floods the protected app. Watch the detector's terminal for the alert.

### 4. Confirm the attacker is isolated

```bash
kubectl get pods --show-labels     # attacker now has quarantine=true
kubectl logs attacker              # "Request failed: ..." = blocked by the firewall
```

### Clean up

```bash
k3d cluster delete fyp
```

---

## Settings

The detection rule is at the top of [`detector/detector.py`](detector/detector.py):

| Setting | Value | Meaning |
| --- | --- | --- |
| `PPS_THRESHOLD` | `100` | More packets per second than this counts as an attack |
| `CHECK_EVERY` | `1` | Seconds between checks |
| `since_seconds` in `find_top_sender()` | `2` | How far back the logs are searched for the attacker's IP |

---

## Known limitations

- PPS counts **all** packets arriving at the protected pod, so heavy legitimate traffic could also cross the limit.
- The attacker is identified as the single IP with the most requests. An attack spread across many pods (DDoS) would only have its top sender quarantined each second.
- Quarantine is permanent until someone removes the label by hand: `kubectl label pod attacker quarantine-`.

---

## Status and roadmap

**Done**

- [x] Protected API, attacker and detector running in k3s
- [x] Per-second packet (PPS) detection of a flood attack
- [x] Attacker identified from access logs and matched to its pod
- [x] Alert to the system manager
- [x] Automatic isolation with a NetworkPolicy firewall
- [x] Least-privilege RBAC for the detector
- [x] `/login` route on the protected API

**Next**

- [ ] Brute-force (password-guessing) attacker and a detection rule for repeated failed logins on `/login`
- [ ] Dashboard for the system manager
- [ ] More attack types and detection rules

---

## Author

**Sireh Sanyang**, Computer Engineering, Atatürk University
