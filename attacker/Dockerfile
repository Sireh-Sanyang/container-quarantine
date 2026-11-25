# Start from Python. No libraries to install: the attacker only uses built-in tools.
FROM python:3.12-slim
WORKDIR /app
COPY attacker.py .
# Start the attack when the container starts
CMD ["python", "attacker.py"]
