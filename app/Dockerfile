FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py accounts.json ./
RUN useradd --system --uid 10001 --no-create-home labapp
USER 10001
EXPOSE 8000
CMD ["python3", "main.py"]
