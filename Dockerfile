# AppGlance: status board for the apps on a NAS.
FROM python:3.15.3-alpine3.25

LABEL org.opencontainers.image.title="AppGlance" \
      org.opencontainers.image.description="Status board and outage alerts for the apps on your NAS" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/xietoutou/appglance"

RUN apk add --no-cache tzdata \
 && mkdir -p /data /login \
 && chown 1000:1000 /data /login

COPY --chown=0:0 app/ /app/
RUN python -m compileall -q /app

ENV APPGLANCE_DATA=/data \
    APPGLANCE_LOGIN=/login \
    APPGLANCE_PORT=8080 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 1000:1000
WORKDIR /app
EXPOSE 8080
VOLUME ["/data", "/login"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status == 200 else 1)"
CMD ["python", "/app/server.py"]
