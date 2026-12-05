FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py .
USER 10001
# Idle until a scenario is exec'd: kubectl -n agents exec deploy/sre-agent -- python replay.py exfil
CMD ["sleep", "infinity"]
