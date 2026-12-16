FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY sql ./sql
COPY src ./src
RUN pip install --no-cache-dir -e .
EXPOSE 8080
CMD ["sh", "-c", "bastionguard --db /data/bastion.db init --seed && bastionguard --db /data/bastion.db serve --host 0.0.0.0 --port 8080"]
