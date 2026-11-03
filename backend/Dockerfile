# Backend Dockerfile
FROM python:3.12-slim

WORKDIR /app

# Install system dependencies
# curl is used by container health checks (e.g. a --health-cmd hitting /api/health) and is
# handy for in-container debugging.
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Run as an unprivileged user
RUN useradd --system --uid 10001 --no-create-home app
USER app

# Expose port
EXPOSE 8000

# Run the application
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
