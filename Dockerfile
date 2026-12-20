FROM python:3.12-slim
WORKDIR /app
ARG APP_DIR
ARG APP_PORT
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_PORT=${APP_PORT}
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common/*.py /app/common/
COPY common/templates/*.html /app/common/templates/
COPY ${APP_DIR}/*.py /app/
COPY ${APP_DIR}/templates/*.html /app/templates/
EXPOSE ${APP_PORT}
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port \"$APP_PORT\""]
