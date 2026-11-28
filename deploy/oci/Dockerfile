# Multi-arch (linux/arm64 + linux/amd64) isolated demo portal image
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY deploy/oci/requirements-demo.txt /app/deploy/oci/requirements-demo.txt
RUN pip install --no-cache-dir -r /app/deploy/oci/requirements-demo.txt

# Copy only the minimal engine/reporting code + anonymized sample fixtures
COPY src /app/src
COPY tests/fixtures /app/tests/fixtures
COPY deploy/__init__.py /app/deploy/__init__.py
COPY deploy/oci /app/deploy/oci

# Build static sanitized demo assets at image build time (zero client data)
RUN python /app/deploy/oci/build_demo_assets.py && \
    adduser --disabled-password --gecos "" demouser && \
    chown -R demouser:demouser /app

USER demouser

EXPOSE 8088

CMD ["uvicorn", "deploy.oci.app:app", "--host", "0.0.0.0", "--port", "8088"]
