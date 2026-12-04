# Local-use image for the Content Synchronization Service admin panel.
# Runs the Flask app; intended to be published ONLY to the host loopback.
FROM python:3.12-slim

WORKDIR /app

# Install runtime dependencies first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code (the .env and archive folders are NOT copied in — see .dockerignore;
# they are provided at runtime via env_file and volume mounts)
COPY . .

# Listen on all interfaces INSIDE the container; the host publishes this port
# only to 127.0.0.1, so it is not exposed to the network.
ENV PANEL_HOST=0.0.0.0
EXPOSE 8000

CMD ["python3", "app.py"]
