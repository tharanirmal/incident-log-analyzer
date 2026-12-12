FROM python:3.12-slim

# Run as a normal user, not root.
RUN useradd --create-home appuser
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static
USER appuser

# API keys are NOT in the image. The hosting site passes them in as
# environment variables (ANTHROPIC_API_KEY or GEMINI_API_KEY).
ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers"]
