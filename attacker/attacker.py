import time
import urllib.request

TARGET = "http://protected:5000/"

print("Attacker starting in 10 seconds...", flush=True)
time.sleep(10)

count = 0
while True:
    try:
        urllib.request.urlopen(TARGET, timeout=2).read()
        count += 1
        if count % 50 == 0:
            print(f"Sent {count} requests to {TARGET}", flush=True)
    except Exception as error:
        print(f"Request failed: {error}", flush=True)
        time.sleep(1)
    time.sleep(0.02)
