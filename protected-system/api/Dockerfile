# Start from an official image that already has Python (slim = smaller)
FROM python:3.12-slim

# Work inside the /app folder
WORKDIR /app

# Copy the library list and install it (happens once, at build time)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the code after installing, so code changes rebuild faster
COPY app.py .

# The app uses port 5000
EXPOSE 5000

# Command that runs every time a container starts
CMD ["python", "app.py"]
