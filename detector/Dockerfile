# Start from Python
FROM python:3.12-slim
WORKDIR /app
# Install the Kubernetes library (happens once, at build time)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Copy the detector code
COPY detector.py .
# Start watching when the container starts
CMD ["python", "detector.py"]
