FROM python:3.12-slim
RUN pip install --no-cache-dir pandas scikit-learn joblib requests matplotlib
WORKDIR /app
COPY *.py /app/
CMD ["python", "detector.py"]
