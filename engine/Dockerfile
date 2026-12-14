FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir flask requests docker gunicorn pypsrp
COPY app.py .
EXPOSE 5001
CMD ["gunicorn", "-b", "0.0.0.0:5001", "-w", "1", "--threads", "4", "--access-logfile", "-", "app:app"]
