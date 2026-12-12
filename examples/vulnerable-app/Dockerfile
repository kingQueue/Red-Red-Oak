FROM python:3.11-slim-bookworm
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools>=78.1.1 wheel>=0.46.2 && pip install --no-cache-dir -r requirements.txt && python -m pip uninstall -y pip
COPY app.py .
EXPOSE 8000
CMD ["python", "app.py"]
